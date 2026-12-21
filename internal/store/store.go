// Package store keeps the session's secrets: the refresh token of a person, the personal access token of an agent,
// and the access tokens until they expire.
//
// The system keyring is used when there is one (macOS Keychain, Secret Service on Linux, Windows Credential
// Manager). Without one, or with KUBNID_KEYRING=file, a file readable by its owner only (0600) holds them, and
// the CLI says so once (spec kubnid-access, ACC-070). Values never reach a log or an error message.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/zalando/go-keyring"

	"github.com/kubnid/cli/internal/config"
)

// Store is a small secret map scoped to one issuer.
type Store interface {
	Get(key string) (string, bool, error)
	Set(key, value string) error
	Delete(key string) error
	// Keys lists the stored keys (not the values).
	Keys() ([]string, error)
	// Kind names the backend, for messages: "keyring" or "file".
	Kind() string
}

// Open picks the backend. warn receives a one-line notice when the file fallback is used.
func Open(issuer string, warn io.Writer) (Store, error) {
	service := "kubnid " + issuer
	dir, err := config.ConfigDir()
	if err != nil {
		return nil, err
	}
	f := &fileStore{path: filepath.Join(dir, "secrets.json")}
	if os.Getenv("KUBNID_KEYRING") == "file" {
		return f, nil
	}
	k := &keyringStore{service: service}
	if err := k.probe(); err != nil {
		if warn != nil && !f.exists() {
			fmt.Fprintf(warn, "warning: no system keyring (%v); secrets go to %s, readable by you only\n", short(err), f.path)
		}
		return f, nil
	}
	return k, nil
}

func short(err error) string {
	s := err.Error()
	if len(s) > 80 {
		s = s[:80] + "..."
	}
	return s
}

// ---------------------------------------------------------------------------------------------- keyring

// The keyring has no listing: an index entry keeps the key names.
//
// Keyrings limit the size of one entry (Windows Credential Manager: 2560 bytes; macOS: a 4 KiB command line), and
// an access token with its claims comes close. Values over chunkSize are split: the entry holds a header naming
// the number of parts, the parts go under KEY#1, KEY#2...
type keyringStore struct {
	service   string
	chunkSize int // 0: defaultChunk
}

const (
	indexKey     = "_index"
	defaultChunk = 2000
	chunkHeader  = "kubnid-chunks:v1:"
)

func (k *keyringStore) size() int {
	if k.chunkSize > 0 {
		return k.chunkSize
	}
	return defaultChunk
}

func (k *keyringStore) probe() error {
	if _, err := keyring.Get(k.service, indexKey); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return err
	}
	return nil
}

func (k *keyringStore) Kind() string { return "keyring" }

// raw reads one entry as stored.
func (k *keyringStore) raw(key string) (string, bool, error) {
	v, err := keyring.Get(k.service, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", false, nil
	}
	if err != nil {
		return "", false, fmt.Errorf("keyring: %s", short(err))
	}
	return v, true, nil
}

// parts is the number of parts of a split entry, 0 for a plain one.
func parts(v string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(v, chunkHeader))
	if !strings.HasPrefix(v, chunkHeader) || err != nil || n < 1 {
		return 0
	}
	return n
}

func partKey(key string, i int) string { return key + "#" + strconv.Itoa(i) }

func (k *keyringStore) Get(key string) (string, bool, error) {
	v, ok, err := k.raw(key)
	if err != nil || !ok {
		return "", ok, err
	}
	n := parts(v)
	if n == 0 {
		return v, true, nil
	}
	var b strings.Builder
	for i := 1; i <= n; i++ {
		p, ok, err := k.raw(partKey(key, i))
		if err != nil {
			return "", false, err
		}
		if !ok {
			return "", false, nil // a part is missing: as if the entry were gone
		}
		b.WriteString(p)
	}
	return b.String(), true, nil
}

func (k *keyringStore) put(key, value string) error {
	old, _, err := k.raw(key)
	if err != nil {
		return err
	}
	size := k.size()
	n := 0
	if len(value) > size {
		n = (len(value) + size - 1) / size
		for i := 1; i <= n; i++ {
			end := i * size
			if end > len(value) {
				end = len(value)
			}
			if err := keyring.Set(k.service, partKey(key, i), value[(i-1)*size:end]); err != nil {
				return fmt.Errorf("keyring: %s", short(err))
			}
		}
		value = chunkHeader + strconv.Itoa(n)
	}
	if err := keyring.Set(k.service, key, value); err != nil {
		return fmt.Errorf("keyring: %s", short(err))
	}
	for i := n + 1; i <= parts(old); i++ { // parts of a longer former value
		_ = keyring.Delete(k.service, partKey(key, i))
	}
	return nil
}

func (k *keyringStore) remove(key string) error {
	old, ok, err := k.raw(key)
	if err != nil || !ok {
		return err
	}
	for i := 1; i <= parts(old); i++ {
		_ = keyring.Delete(k.service, partKey(key, i))
	}
	if err := keyring.Delete(k.service, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
		return fmt.Errorf("keyring: %s", short(err))
	}
	return nil
}

func (k *keyringStore) Set(key, value string) error {
	if err := k.put(key, value); err != nil {
		return err
	}
	return k.index(func(m map[string]bool) { m[key] = true })
}

func (k *keyringStore) Delete(key string) error {
	if err := k.remove(key); err != nil {
		return err
	}
	return k.index(func(m map[string]bool) { delete(m, key) })
}

func (k *keyringStore) Keys() ([]string, error) {
	m, err := k.readIndex()
	if err != nil {
		return nil, err
	}
	return sortedKeys(m), nil
}

func (k *keyringStore) readIndex() (map[string]bool, error) {
	m := map[string]bool{}
	v, ok, err := k.Get(indexKey)
	if err != nil || !ok {
		return m, err
	}
	for _, s := range strings.Split(v, "\n") {
		if s != "" {
			m[s] = true
		}
	}
	return m, nil
}

func (k *keyringStore) index(change func(map[string]bool)) error {
	m, err := k.readIndex()
	if err != nil {
		return err
	}
	change(m)
	if len(m) == 0 {
		return k.remove(indexKey)
	}
	return k.put(indexKey, strings.Join(sortedKeys(m), "\n"))
}

// ---------------------------------------------------------------------------------------------- file

type fileStore struct {
	path string
	mu   sync.Mutex
}

func (f *fileStore) Kind() string { return "file" }

func (f *fileStore) exists() bool {
	_, err := os.Stat(f.path)
	return err == nil
}

func (f *fileStore) read() (map[string]string, error) {
	m := map[string]string{}
	b, err := os.ReadFile(f.path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if len(b) == 0 {
		return m, nil
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s is not valid JSON", f.path)
	}
	return m, nil
}

func (f *fileStore) write(m map[string]string) error {
	if len(m) == 0 {
		if err := os.Remove(f.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return config.WriteFileAtomic(f.path, b, 0o600)
}

func (f *fileStore) Get(key string) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.read()
	if err != nil {
		return "", false, err
	}
	v, ok := m[key]
	return v, ok, nil
}

func (f *fileStore) Set(key, value string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.read()
	if err != nil {
		return err
	}
	m[key] = value
	return f.write(m)
}

func (f *fileStore) Delete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.read()
	if err != nil {
		return err
	}
	delete(m, key)
	return f.write(m)
}

func (f *fileStore) Keys() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m, err := f.read()
	if err != nil {
		return nil, err
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys, nil
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
