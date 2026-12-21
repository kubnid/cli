// Package registry reads the registry of services from access and each service's OpenAPI description, with a disk
// cache revalidated by ETag (spec kubnid-access, ACC-071). The documents are public; the cache holds no secret.
// When the network fails, the cached copy is used, so help and commands stay available offline.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/kubnid/cli/internal/config"
)

// Permission is one entry of a service's access.yml, as the registry publishes it.
type Permission struct {
	Desc         string `json:"desc"`
	Dynamic      bool   `json:"dynamic,omitempty"`
	Destructive  bool   `json:"destructive,omitempty"`
	PlatformOnly bool   `json:"platform_only,omitempty"`
}

// Service is one entry of the registry.
type Service struct {
	Name        string                `json:"name"`
	Resource    string                `json:"resource"` // the token audience: https://HOST/ (DEC-013)
	OpenAPI     string                `json:"openapi"`
	MCP         string                `json:"mcp,omitempty"`
	Agent       string                `json:"agent,omitempty"`
	Permissions map[string]Permission `json:"permissions"`
	Roles       map[string][]string   `json:"roles"`
	Operator    []string              `json:"operator"`
}

// Registry is GET /v1/services of access.
type Registry struct {
	Fingerprint string    `json:"fingerprint"`
	Services    []Service `json:"services"`
}

// Find returns the service by name.
func (r *Registry) Find(name string) (*Service, bool) {
	for i := range r.Services {
		if r.Services[i].Name == name {
			return &r.Services[i], true
		}
	}
	return nil, false
}

// Origin is the scheme and host of the service's resource: the only place a token for it may go (ACC-071).
func (s *Service) Origin() (string, error) {
	u, err := url.Parse(s.Resource)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("service %s: bad resource %q", s.Name, s.Resource)
	}
	if u.Scheme != "https" && !loopback(u.Hostname()) {
		return "", fmt.Errorf("service %s: resource %q is not https", s.Name, s.Resource)
	}
	return u.Scheme + "://" + u.Host, nil
}

func loopback(host string) bool { return host == "127.0.0.1" || host == "localhost" || host == "::1" }

// Client fetches and caches.
type Client struct {
	Endpoints config.Endpoints
	HTTP      *http.Client
	// Fresh is how long a cached document is used without asking the server; after it, the server is asked with
	// If-None-Match. Zero means always revalidate.
	Fresh time.Duration
	// Offline marks that the last fetch fell back to the cache.
	Offline bool
}

// New returns a client with the default freshness of five minutes.
func New(e config.Endpoints) *Client {
	return &Client{Endpoints: e, HTTP: &http.Client{Timeout: 15 * time.Second}, Fresh: 5 * time.Minute}
}

type entry struct {
	URL     string    `json:"url"`
	ETag    string    `json:"etag,omitempty"`
	Fetched time.Time `json:"fetched"`
	MaxAge  int       `json:"max_age,omitempty"`
	Body    []byte    `json:"body"`
}

func cachePath(u string) (string, error) {
	d, err := config.CacheDir()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256([]byte(u))
	return filepath.Join(d, hex.EncodeToString(h[:8])+".json"), nil
}

func readEntry(u string) (*entry, error) {
	p, err := cachePath(u)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var e entry
	if err := json.Unmarshal(b, &e); err != nil || e.URL != u {
		return nil, errors.New("bad cache entry")
	}
	return &e, nil
}

func writeEntry(e *entry) {
	p, err := cachePath(e.URL)
	if err != nil {
		return
	}
	if b, err := json.Marshal(e); err == nil {
		_ = config.WriteFileAtomic(p, b, 0o600)
	}
}

// Get returns the body of a public JSON document, from the cache when fresh, revalidated by ETag otherwise.
// With force, the cache freshness is ignored (the ETag is still sent).
func (c *Client) Get(ctx context.Context, u string, force bool) ([]byte, error) {
	cached, _ := readEntry(u)
	if cached != nil && !force {
		fresh := c.Fresh
		if cached.MaxAge > 0 && time.Duration(cached.MaxAge)*time.Second < fresh {
			fresh = time.Duration(cached.MaxAge) * time.Second
		}
		if time.Since(cached.Fetched) < fresh {
			return cached.Body, nil
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if cached != nil && cached.ETag != "" {
		req.Header.Set("If-None-Match", cached.ETag)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		if cached != nil {
			c.Offline = true
			return cached.Body, nil
		}
		return nil, fmt.Errorf("cannot reach %s: %w", hostOf(u), err)
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotModified && cached != nil:
		cached.Fetched = time.Now()
		cached.MaxAge = maxAge(res.Header.Get("Cache-Control"))
		writeEntry(cached)
		return cached.Body, nil
	case res.StatusCode == http.StatusOK:
		body, err := io.ReadAll(io.LimitReader(res.Body, 8<<20))
		if err != nil {
			return nil, err
		}
		writeEntry(&entry{URL: u, ETag: res.Header.Get("ETag"), Fetched: time.Now(), MaxAge: maxAge(res.Header.Get("Cache-Control")), Body: body})
		return body, nil
	default:
		if cached != nil {
			c.Offline = true
			return cached.Body, nil
		}
		return nil, fmt.Errorf("%s answered %d", u, res.StatusCode)
	}
}

func hostOf(u string) string {
	if p, err := url.Parse(u); err == nil {
		return p.Host
	}
	return u
}

func maxAge(cc string) int {
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(part)
		if v, ok := strings.CutPrefix(part, "max-age="); ok {
			if n, err := strconv.Atoi(v); err == nil {
				return n
			}
		}
	}
	return 0
}

// Registry returns the registry of services.
func (c *Client) Registry(ctx context.Context, force bool) (*Registry, error) {
	b, err := c.Get(ctx, c.Endpoints.Access+"/v1/services", force)
	if err != nil {
		return nil, err
	}
	var r Registry
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("the registry of services is not valid JSON")
	}
	for i := range r.Services {
		s := &r.Services[i]
		if _, err := s.Origin(); err != nil {
			return nil, err
		}
		if !sameOrigin(s.OpenAPI, s.Resource) {
			return nil, fmt.Errorf("service %s: its description %s is not on %s", s.Name, s.OpenAPI, s.Resource)
		}
	}
	return &r, nil
}

// OpenAPI returns the raw description of a service; it must be on the service's own origin.
func (c *Client) OpenAPI(ctx context.Context, s *Service, force bool) ([]byte, error) {
	if !sameOrigin(s.OpenAPI, s.Resource) {
		return nil, fmt.Errorf("service %s: its description is not on its own origin", s.Name)
	}
	return c.Get(ctx, s.OpenAPI, force)
}

func sameOrigin(a, b string) bool {
	ua, err1 := url.Parse(a)
	ub, err2 := url.Parse(b)
	return err1 == nil && err2 == nil && ua.Scheme == ub.Scheme && ua.Host == ub.Host && ua.Host != ""
}
