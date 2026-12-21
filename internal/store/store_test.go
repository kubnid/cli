package store

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/zalando/go-keyring"
)

func TestKeyringSplitsLargeValues(t *testing.T) {
	keyring.MockInit()
	k := &keyringStore{service: "kubnid test", chunkSize: 10}
	long := strings.Repeat("abcdefghij", 3) + "xyz" // 33 bytes: 4 parts
	if err := k.Set("at:x", long); err != nil {
		t.Fatal(err)
	}
	if v, ok, err := k.Get("at:x"); err != nil || !ok || v != long {
		t.Fatalf("round trip: %q %v %v", v, ok, err)
	}
	if raw, _ := keyring.Get(k.service, "at:x"); raw != chunkHeader+"4" {
		t.Fatalf("header: %q", raw)
	}
	for i := 1; i <= 4; i++ {
		if p, err := keyring.Get(k.service, partKey("at:x", i)); err != nil || len(p) > 10 {
			t.Fatalf("part %d: %q %v", i, p, err)
		}
	}
	// A shorter value removes the parts it no longer needs.
	if err := k.Set("at:x", "short"); err != nil {
		t.Fatal(err)
	}
	if v, _, _ := k.Get("at:x"); v != "short" {
		t.Fatalf("after shrink: %q", v)
	}
	if _, err := keyring.Get(k.service, partKey("at:x", 1)); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("a stale part was left")
	}
	if err := k.Set("refresh", long); err != nil {
		t.Fatal(err)
	}
	keys, _ := k.Keys()
	if strings.Join(keys, ",") != "at:x,refresh" {
		t.Fatalf("keys: %v", keys)
	}
	if err := k.Delete("refresh"); err != nil {
		t.Fatal(err)
	}
	if _, err := keyring.Get(k.service, partKey("refresh", 2)); !errors.Is(err, keyring.ErrNotFound) {
		t.Fatal("parts survived the deletion")
	}
	if _, ok, _ := k.Get("refresh"); ok {
		t.Fatal("deleted value still read")
	}
}

func TestKeyringDefaultChunkFitsWindows(t *testing.T) {
	if defaultChunk > 2560 {
		t.Fatalf("parts of %d bytes exceed the Windows Credential Manager limit", defaultChunk)
	}
}

func TestFileStore(t *testing.T) {
	dir := t.TempDir()
	f := &fileStore{path: filepath.Join(dir, "secrets.json")}
	if err := f.Set("refresh", "rt"); err != nil {
		t.Fatal(err)
	}
	if v, ok, _ := f.Get("refresh"); !ok || v != "rt" {
		t.Fatalf("got %q", v)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(f.path)
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	if err := f.Delete("refresh"); err != nil {
		t.Fatal(err)
	}
	if f.exists() {
		t.Fatal("an empty store leaves no file")
	}
}
