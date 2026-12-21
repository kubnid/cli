// Package auth holds the session of the CLI (spec kubnid-access, ACC-070, ACC-051).
//
//   - A person signs in once (authorization code with PKCE on the loopback, or the device flow). Logto returns a
//     refresh token for every resource of the registry; it rotates at each use, so an inter-process lock
//     serializes refreshes: two commands must never present the same refresh token (Logto would revoke the chain).
//   - An agent gives its personal access token (kubnid login --with-token, or KUBNID_TOKEN): it is exchanged for an
//     access token per service (RFC 8693, Logto app "kubnid agent").
//   - Access tokens (10 minutes, one per resource) are kept in memory and in the store until they expire.
//
// No token is ever printed, logged or put in an error message.
package auth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/gofrs/flock"

	"github.com/kubnid/cli/internal/config"
	"github.com/kubnid/cli/internal/store"
)

// ErrSignedOut means there is no usable session.
var ErrSignedOut = errors.New("not signed in: run kubnid login")

// ErrExpired means the session was refused by Logto (expired, revoked, account suspended).
var ErrExpired = errors.New("the session has expired or was revoked: run kubnid login")

// ErrAgentRefused: Logto refused the agent's personal access token (revoked, expired, or its account removed).
var ErrAgentRefused = errors.New("the agent token was refused (revoked, expired or its account removed)")

// OAuthError is an error answer of Logto's token endpoints. Its message never contains a token.
type OAuthError struct {
	Status      int
	Code        string
	Description string
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("Logto refused: %s (%s)", e.Code, e.Description)
	}
	return "Logto refused: " + e.Code
}

const (
	keyRefresh = "refresh"
	keyPAT     = "pat"
	prefixAT   = "at:"
	skew       = 60 * time.Second
)

// Session is the signed-in identity of this machine, or none.
type Session struct {
	E     config.Endpoints
	Store store.Store
	State config.State
	HTTP  *http.Client
	Now   func() time.Time
	// envPAT comes from KUBNID_TOKEN: an agent's personal access token for CI, never stored.
	envPAT string
	mem    map[string]Token
}

// Token is an access token and its expiry.
type Token struct {
	Value  string    `json:"t"`
	Expiry time.Time `json:"exp"`
}

// Open loads the session of this machine. A session signed in against another issuer counts as signed out.
func Open(e config.Endpoints, warn io.Writer) (*Session, error) {
	st, err := config.ReadState()
	if err != nil {
		return nil, err
	}
	sto, err := store.Open(e.Issuer, warn)
	if err != nil {
		return nil, err
	}
	s := &Session{E: e, Store: sto, State: st, HTTP: &http.Client{Timeout: 30 * time.Second}, Now: time.Now, mem: map[string]Token{}}
	if st.Issuer != "" && st.Issuer != e.Issuer {
		s.State = config.State{Workspace: st.Workspace}
	}
	s.envPAT = strings.TrimSpace(os.Getenv("KUBNID_TOKEN"))
	return s, nil
}

// Kind is "agent" for KUBNID_TOKEN or a stored agent token, "person", or "" when signed out.
func (s *Session) Kind() string {
	if s.envPAT != "" {
		return "agent"
	}
	return s.State.Kind
}

// SignedIn reports whether a session (or KUBNID_TOKEN) exists.
func (s *Session) SignedIn() bool { return s.Kind() != "" }

// ------------------------------------------------------------------------------------------------ tokens

// AccessToken returns a valid access token for one resource. scopes are the permissions of that service, asked
// for an agent's exchange (Logto grants only those its roles allow).
func (s *Session) AccessToken(ctx context.Context, resource string, scopes []string) (string, error) {
	if t, ok := s.mem[resource]; ok && s.valid(t) {
		return t.Value, nil
	}
	if s.envPAT != "" {
		t, err := s.exchange(ctx, s.envPAT, resource, scopes)
		if err != nil {
			return "", err
		}
		s.mem[resource] = t
		return t.Value, nil
	}
	switch s.State.Kind {
	case "agent":
		if t, ok := s.cached(resource); ok {
			return t.Value, nil
		}
		pat, ok, err := s.Store.Get(keyPAT)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", ErrSignedOut
		}
		t, err := s.exchange(ctx, pat, resource, scopes)
		if err != nil {
			return "", err
		}
		s.keep(resource, t)
		return t.Value, nil
	case "person":
		if t, ok := s.cached(resource); ok {
			return t.Value, nil
		}
		return s.refresh(ctx, resource)
	default:
		return "", ErrSignedOut
	}
}

func (s *Session) valid(t Token) bool { return t.Value != "" && s.Now().Add(skew).Before(t.Expiry) }

func (s *Session) cached(resource string) (Token, bool) {
	v, ok, err := s.Store.Get(prefixAT + resource)
	if err != nil || !ok {
		return Token{}, false
	}
	var t Token
	if json.Unmarshal([]byte(v), &t) != nil || !s.valid(t) {
		return Token{}, false
	}
	s.mem[resource] = t
	return t, true
}

func (s *Session) keep(resource string, t Token) {
	s.mem[resource] = t
	if b, err := json.Marshal(t); err == nil {
		_ = s.Store.Set(prefixAT+resource, string(b))
	}
}

// refresh trades the refresh token for an access token of one resource, under the inter-process lock.
func (s *Session) refresh(ctx context.Context, resource string) (string, error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return "", err
	}
	defer unlock()
	// Another process may have refreshed while this one waited.
	if t, ok := s.cached(resource); ok {
		return t.Value, nil
	}
	rt, ok, err := s.Store.Get(keyRefresh)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrSignedOut
	}
	client := s.State.Client
	if client == "" {
		client = s.E.CLIClient
	}
	res, err := s.post(ctx, "/token", url.Values{"grant_type": {"refresh_token"}, "refresh_token": {rt}, "client_id": {client}, "resource": {resource}})
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) && oe.Code == "invalid_grant" {
			return "", ErrExpired
		}
		return "", err
	}
	if res.RefreshToken != "" {
		if err := s.Store.Set(keyRefresh, res.RefreshToken); err != nil {
			return "", err
		}
	}
	t := s.tokenOf(res)
	s.keep(resource, t)
	return t.Value, nil
}

func (s *Session) exchange(ctx context.Context, pat, resource string, scopes []string) (Token, error) {
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"client_id":          {s.E.AgentClient},
		"subject_token":      {pat},
		"subject_token_type": {"urn:logto:token-type:personal_access_token"},
		"resource":           {resource},
	}
	if len(scopes) > 0 {
		form.Set("scope", strings.Join(scopes, " "))
	}
	res, err := s.post(ctx, "/token", form)
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) && oe.Code == "invalid_grant" {
			return Token{}, ErrAgentRefused
		}
		return Token{}, err
	}
	return s.tokenOf(res), nil
}

func (s *Session) tokenOf(r *tokenResponse) Token {
	exp := s.Now().Add(time.Duration(r.ExpiresIn) * time.Second)
	if c, err := Claims(r.AccessToken); err == nil {
		if v, ok := c["exp"].(float64); ok {
			exp = time.Unix(int64(v), 0)
		}
	}
	return Token{Value: r.AccessToken, Expiry: exp}
}

// CachedClaims returns the claims of any valid access token at hand (memory or store), without network.
func (s *Session) CachedClaims() (map[string]any, bool) {
	for _, t := range s.mem {
		if s.valid(t) {
			if c, err := Claims(t.Value); err == nil {
				return c, true
			}
		}
	}
	keys, err := s.Store.Keys()
	if err != nil {
		return nil, false
	}
	for _, k := range keys {
		if r, ok := strings.CutPrefix(k, prefixAT); ok {
			if t, ok := s.cached(r); ok {
				if c, err := Claims(t.Value); err == nil {
					return c, true
				}
			}
		}
	}
	return nil, false
}

// Claims decodes a JWT payload without verifying it: for display and help only; services verify.
func Claims(jwt string) (map[string]any, error) {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("not a JWT")
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, errors.New("not a JWT")
	}
	return c, nil
}

// ------------------------------------------------------------------------------------------------ plumbing

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	IDToken      string `json:"id_token"`
	ExpiresIn    int    `json:"expires_in"`
	Scope        string `json:"scope"`
	// device authorization
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	Interval                int    `json:"interval"`
}

func (s *Session) post(ctx context.Context, path string, form url.Values) (*tokenResponse, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.E.Issuer+path, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := s.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cannot reach Logto: %w", stripURL(err))
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode/100 != 2 {
		var e struct {
			Error       string `json:"error"`
			Description string `json:"error_description"`
		}
		_ = json.Unmarshal(body, &e)
		if e.Error == "" {
			e.Error = fmt.Sprintf("HTTP %d", res.StatusCode)
		}
		return nil, &OAuthError{Status: res.StatusCode, Code: e.Error, Description: e.Description}
	}
	var r tokenResponse
	if len(body) > 0 {
		if err := json.Unmarshal(body, &r); err != nil {
			return nil, errors.New("Logto answered with invalid JSON")
		}
	}
	return &r, nil
}

// stripURL keeps the transport error but drops the request URL, which may carry a form in some errors.
func stripURL(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}

// lock takes the inter-process lock of this machine's session, waiting up to 30 seconds.
func (s *Session) lock(ctx context.Context) (func(), error) {
	dir, err := config.ConfigDir()
	if err != nil {
		return nil, err
	}
	l := flock.New(filepath.Join(dir, "session.lock"))
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ok, err := l.TryLockContext(ctx, 50*time.Millisecond)
	if err != nil || !ok {
		return nil, errors.New("another kubnid command holds the session lock; try again")
	}
	return func() { _ = l.Unlock() }, nil
}

// clear removes every secret of the session and resets the state, keeping the current workspace.
func (s *Session) clear() error {
	keys, err := s.Store.Keys()
	if err != nil {
		return err
	}
	for _, k := range keys {
		if k == keyRefresh || k == keyPAT || strings.HasPrefix(k, prefixAT) {
			if err := s.Store.Delete(k); err != nil {
				return err
			}
		}
	}
	s.mem = map[string]Token{}
	s.State = config.State{Workspace: s.State.Workspace}
	return config.WriteState(s.State)
}
