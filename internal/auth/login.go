package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"golang.org/x/oauth2"

	"github.com/kubnid/cli/internal/config"
)

// Request is what a sign-in asks Logto for: every resource of the registry and the union of their permissions.
type Request struct {
	Resources   []string
	Scopes      []string // permissions; openid, profile and offline_access are added
	Fingerprint string   // registry fingerprint, kept to notice a change later
}

func (r Request) scope() string {
	all := append([]string{"openid", "profile", "email", "offline_access"}, r.Scopes...)
	return strings.Join(dedupe(all), " ")
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Browser options.
type Browser struct {
	Open bool      // open the system browser (false: only print the address)
	Out  io.Writer // where the address and messages go
	// Timeout bounds the wait for the browser; default 5 minutes.
	Timeout time.Duration
}

// LoginBrowser signs a person in: authorization code with PKCE, redirect to a free port on 127.0.0.1 (RFC 8252).
func (s *Session) LoginBrowser(ctx context.Context, req Request, b Browser) error {
	if b.Timeout == 0 {
		b.Timeout = 5 * time.Minute
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("cannot listen on the loopback for the sign-in: %w", err)
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	verifier := oauth2.GenerateVerifier()
	state := randomString()

	q := url.Values{
		"client_id":             {s.E.CLIClient},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"scope":                 {req.scope()},
		"state":                 {state},
		"prompt":                {"consent"},
		"code_challenge":        {oauth2.S256ChallengeFromVerifier(verifier)},
		"code_challenge_method": {"S256"},
	}
	for _, r := range req.Resources {
		q.Add("resource", r)
	}
	authURL := s.E.Issuer + "/auth?" + q.Encode()

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		v := r.URL.Query()
		var res result
		switch {
		case v.Get("state") != state:
			res.err = errors.New("the sign-in answer does not match this request (state)")
		case v.Get("error") != "":
			res.err = &OAuthError{Code: v.Get("error"), Description: v.Get("error_description")}
		case v.Get("code") == "":
			res.err = errors.New("the sign-in answer has no code")
		default:
			res.code = v.Get("code")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		msg := "You are signed in to kubnid. You can close this tab."
		if res.err != nil {
			msg = "Sign-in failed: " + res.err.Error()
		}
		fmt.Fprintf(w, "<!doctype html><meta charset=utf-8><title>kubnid</title><body style=\"font:16px system-ui;margin:4em\"><p>%s</p>", html.EscapeString(msg))
		select {
		case done <- res:
		default:
		}
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	fmt.Fprintf(b.Out, "Sign in to kubnid in your browser:\n  %s\n", authURL)
	if b.Open {
		if err := openBrowser(authURL); err != nil {
			fmt.Fprintln(b.Out, "(could not open a browser: open the address above yourself, or run kubnid login --device)")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, b.Timeout)
	defer cancel()
	var res result
	select {
	case res = <-done:
	case <-ctx.Done():
		return errors.New("no answer from the browser in time: run kubnid login again")
	}
	if res.err != nil {
		return res.err
	}
	tok, err := s.post(ctx, "/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {res.code}, "redirect_uri": {redirect},
		"client_id": {s.E.CLIClient}, "code_verifier": {verifier},
	})
	if err != nil {
		return err
	}
	return s.savePerson(tok, s.E.CLIClient, req.Fingerprint)
}

// LoginDevice signs a person in from a machine without a browser: the device flow (RFC 8628).
func (s *Session) LoginDevice(ctx context.Context, req Request, out io.Writer) error {
	form := url.Values{"client_id": {s.E.DeviceClient}, "scope": {req.scope()}}
	for _, r := range req.Resources {
		form.Add("resource", r)
	}
	d, err := s.post(ctx, "/device/auth", form)
	if err != nil {
		return err
	}
	if d.DeviceCode == "" || d.UserCode == "" {
		return errors.New("Logto did not start the device flow")
	}
	where := d.VerificationURIComplete
	if where == "" {
		where = d.VerificationURI
	}
	fmt.Fprintf(out, "On any device, open:\n  %s\nand enter the code %s\n", where, d.UserCode)
	interval := time.Duration(max(d.Interval, 5)) * time.Second
	deadline := time.Now().Add(time.Duration(max(d.ExpiresIn, 300)) * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		tok, err := s.post(ctx, "/token", url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {d.DeviceCode}, "client_id": {s.E.DeviceClient},
		})
		var oe *OAuthError
		switch {
		case err == nil:
			return s.savePerson(tok, s.E.DeviceClient, req.Fingerprint)
		case errors.As(err, &oe) && oe.Code == "authorization_pending":
			continue
		case errors.As(err, &oe) && oe.Code == "slow_down":
			interval += 5 * time.Second
			continue
		default:
			return err
		}
	}
	return errors.New("the code expired before it was used: run kubnid login --device again")
}

// LoginToken signs an agent in with its personal access token: checked by one exchange against the access
// service, then kept in the store (the token itself is the agent's credential).
func (s *Session) LoginToken(ctx context.Context, pat string, accessResource string, scopes []string, fingerprint string) error {
	pat = strings.TrimSpace(pat)
	if pat == "" {
		return errors.New("no token on standard input")
	}
	t, err := s.exchange(ctx, pat, accessResource, scopes)
	if err != nil {
		return err
	}
	unlock, err := s.lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.clear(); err != nil {
		return err
	}
	if err := s.Store.Set(keyPAT, pat); err != nil {
		return err
	}
	s.keep(accessResource, t)
	c, _ := Claims(t.Value)
	s.State = config.State{Kind: "agent", Subject: str(c, "sub"), Name: str(c, "sub"), Issuer: s.E.Issuer, Client: s.E.AgentClient, Fingerprint: fingerprint, Workspace: s.State.Workspace}
	return config.WriteState(s.State)
}

func (s *Session) savePerson(tok *tokenResponse, client, fingerprint string) error {
	if tok.RefreshToken == "" {
		return errors.New("Logto returned no refresh token (offline_access was not granted)")
	}
	unlock, err := s.lock(context.Background())
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.clear(); err != nil {
		return err
	}
	if err := s.Store.Set(keyRefresh, tok.RefreshToken); err != nil {
		return err
	}
	id, _ := Claims(tok.IDToken)
	name := str(id, "name")
	if name == "" {
		name = str(id, "email")
	}
	if name == "" {
		name = str(id, "username")
	}
	s.State = config.State{Kind: "person", Subject: str(id, "sub"), Name: name, Issuer: s.E.Issuer, Client: client, Fingerprint: fingerprint, Workspace: s.State.Workspace}
	return config.WriteState(s.State)
}

// Logout revokes a person's refresh token at Logto and erases the session from this machine (ACC-051).
// An agent's personal access token is only erased here: its owner revokes it in access.
func (s *Session) Logout(ctx context.Context) (revoked bool, err error) {
	unlock, err := s.lock(ctx)
	if err != nil {
		return false, err
	}
	defer unlock()
	if s.State.Kind == "person" {
		if rt, ok, _ := s.Store.Get(keyRefresh); ok {
			client := s.State.Client
			if client == "" {
				client = s.E.CLIClient
			}
			if _, err := s.post(ctx, "/token/revocation", url.Values{"token": {rt}, "token_type_hint": {"refresh_token"}, "client_id": {client}}); err != nil {
				return false, fmt.Errorf("could not revoke the session at Logto, nothing erased: %w", err)
			}
			revoked = true
		}
	}
	return revoked, s.clear()
}

// SetWorkspace changes the current workspace.
func (s *Session) SetWorkspace(id string) error {
	s.State.Workspace = id
	return config.WriteState(s.State)
}

// SetFingerprint records the registry fingerprint the session knows.
func (s *Session) SetFingerprint(f string) error {
	s.State.Fingerprint = f
	return config.WriteState(s.State)
}

func str(m map[string]any, k string) string {
	if v, ok := m[k].(string); ok {
		return v
	}
	return ""
}

func randomString() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func openBrowser(u string) error {
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", u).Start()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	default:
		// A Linux or BSD machine without a graphical session (a server, a container, SSH): nothing to open.
		if os.Getenv("DISPLAY") == "" && os.Getenv("WAYLAND_DISPLAY") == "" {
			return errors.New("no graphical session")
		}
		return exec.Command("xdg-open", u).Start()
	}
}
