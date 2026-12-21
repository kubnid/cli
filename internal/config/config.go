// Package config holds the public endpoints of the platform, the local directories and the small state file.
//
// Everything here is public: URLs of the platform and OAuth client ids of native apps, which are public by nature
// (RFC 8252). Environment variables override them, for tests and for another deployment.
package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Endpoints are the platform addresses and the Logto applications the CLI uses.
type Endpoints struct {
	Access       string // the access service: registry, workspaces, agents
	Issuer       string // Logto's OIDC issuer
	CLIClient    string // Logto native app "kubnid CLI": authorization code with PKCE, loopback redirect
	DeviceClient string // Logto native app "kubnid CLI (device)": device flow
	AgentClient  string // Logto native app "kubnid agent": personal access token exchange (RFC 8693)
	Releases     string // GitHub API URL of the latest release, for kubnid update
}

func env(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// Load returns the endpoints, with KUBNID_* environment overrides.
func Load() Endpoints {
	return Endpoints{
		Access:       strings.TrimRight(env("KUBNID_ACCESS_URL", "https://access.kubnid.com"), "/"),
		Issuer:       strings.TrimRight(env("KUBNID_ISSUER", "https://auth.kubnid.com/oidc"), "/"),
		CLIClient:    env("KUBNID_CLI_CLIENT_ID", "bmhkjho27z5inuf5bxplg"),
		DeviceClient: env("KUBNID_DEVICE_CLIENT_ID", "69epruvtbppubuoabmhm2"),
		AgentClient:  env("KUBNID_AGENT_CLIENT_ID", "05wgwdoq0ijwv0emixyow"),
		Releases:     env("KUBNID_RELEASES_URL", "https://api.github.com/repos/kubnid/cli/releases/latest"),
	}
}

// ConfigDir is where the state file, the lock and (without a system keyring) the secrets file live.
func ConfigDir() (string, error) {
	if d := os.Getenv("KUBNID_CONFIG_DIR"); d != "" {
		return d, os.MkdirAll(d, 0o700)
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	d := filepath.Join(base, "kubnid")
	return d, os.MkdirAll(d, 0o700)
}

// CacheDir holds the registry and the OpenAPI descriptions (public documents, no secret).
func CacheDir() (string, error) {
	if d := os.Getenv("KUBNID_CACHE_DIR"); d != "" {
		return d, os.MkdirAll(d, 0o700)
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	d := filepath.Join(base, "kubnid")
	return d, os.MkdirAll(d, 0o700)
}

// State is the non-secret part of the session, kept in config.json.
type State struct {
	Kind        string `json:"kind,omitempty"`        // "person" or "agent"; empty when signed out
	Subject     string `json:"subject,omitempty"`     // Logto user id
	Name        string `json:"name,omitempty"`        // display name or e-mail, for messages
	Issuer      string `json:"issuer,omitempty"`      // the issuer this session belongs to
	Client      string `json:"client,omitempty"`      // the Logto app that issued the refresh token
	Fingerprint string `json:"fingerprint,omitempty"` // registry fingerprint at sign-in
	Workspace   string `json:"workspace,omitempty"`   // current workspace id (kubnid workspace use)
}

func statePath() (string, error) {
	d, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "config.json"), nil
}

// ReadState returns the state, empty when there is none.
func ReadState() (State, error) {
	var s State
	p, err := statePath()
	if err != nil {
		return s, err
	}
	b, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// WriteState replaces the state file atomically.
func WriteState(s State) error {
	p, err := statePath()
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(p, b, 0o600)
}

// WriteFileAtomic writes to a temporary file in the same directory, then renames it over the target.
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return renameRetry(tmp, path)
}

// renameRetry replaces path. On Windows a rename fails while another process has the target open (a parallel
// kubnid reading the cache or the secrets file): it is retried for up to about a second.
func renameRetry(from, to string) error {
	var err error
	for i := 0; i < 20; i++ {
		if err = os.Rename(from, to); err == nil || runtime.GOOS != "windows" {
			return err
		}
		time.Sleep(time.Duration(10*(i+1)) * time.Millisecond)
	}
	return err
}
