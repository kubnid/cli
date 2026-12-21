//go:build e2e

// End-to-end tests of the kubnid binary against the disposable Logto of test/lab (same image as production,
// configured by infra's configure.sh): `test/lab/lab.sh up`, then `go test -tags e2e ./e2e`.
//
// A test service on the loopback stands in for the platform: it publishes the registry and an OpenAPI description,
// and verifies every token like a real service (Logto's signature, issuer, audience, permission). People sign in
// for real through Logto's experience API, which stands in for the browser.
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

const (
	servicePort = "3498"
	password    = "Lab-pass-2026-cli!"
)

var (
	L       string // Logto
	issuer  string
	res     = "http://127.0.0.1:" + servicePort + "/" // resource indicator, with its slash (DEC-013)
	base    = "http://127.0.0.1:" + servicePort
	bin     string
	labEnv  map[string]string
	admin   string
	apps    = map[string]string{}
	userIDs = map[string]string{}
	botPAT  string
)

// ------------------------------------------------------------------------------------------- Logto admin

func mgmt(method, path string, body any) (any, error) {
	if admin == "" {
		form := url.Values{"grant_type": {"client_credentials"}, "resource": {"https://default.logto.app/api"}, "scope": {"all"}}
		req, _ := http.NewRequest("POST", L+"/oidc/token", strings.NewReader(form.Encode()))
		req.SetBasicAuth(labEnv["LAB_ADMIN_ID"], labEnv["LAB_ADMIN_SECRET"])
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, err
		}
		var t struct {
			AccessToken string `json:"access_token"`
		}
		json.NewDecoder(r.Body).Decode(&t)
		r.Body.Close()
		admin = t.AccessToken
	}
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, L+"/api"+path, rd)
	req.Header.Set("Authorization", "Bearer "+admin)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	r, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	if r.StatusCode/100 != 2 {
		return nil, fmt.Errorf("%s %s: %d %s", method, path, r.StatusCode, b)
	}
	var v any
	if len(b) > 0 {
		_ = json.Unmarshal(b, &v)
	}
	return v, nil
}

func must(v any, err error) any {
	if err != nil {
		panic(err)
	}
	return v
}

func list(v any) []map[string]any {
	var out []map[string]any
	for _, x := range v.([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

// cliApps are the CLI's Logto applications, as infra's configure.sh declares them in production.
var cliApps = []map[string]any{
	{"name": "kubnid CLI", "type": "Native", "description": "e2e",
		"oidcClientMetadata":   map[string]any{"redirectUris": []string{"http://127.0.0.1/callback", "http://localhost/callback"}, "postLogoutRedirectUris": []string{}},
		"customClientMetadata": map[string]any{"rotateRefreshToken": true, "refreshTokenTtlInDays": 30}},
	{"name": "kubnid CLI (device)", "type": "Native", "description": "e2e",
		"oidcClientMetadata":   map[string]any{"redirectUris": []string{}, "postLogoutRedirectUris": []string{}},
		"customClientMetadata": map[string]any{"isDeviceFlow": true, "rotateRefreshToken": true, "refreshTokenTtlInDays": 30}},
	{"name": "kubnid agent", "type": "Native", "description": "e2e",
		"oidcClientMetadata":   map[string]any{"redirectUris": []string{"com.kubnid.agent:/no-redirect"}, "postLogoutRedirectUris": []string{}},
		"customClientMetadata": map[string]any{"allowTokenExchange": true}},
}

// setupLogto creates the CLI's apps when missing, the test resource, a reader role, a person and an agent account.
func setupLogto() {
	for _, a := range list(must(mgmt("GET", "/applications?page_size=100", nil))) {
		apps[a["name"].(string)] = a["id"].(string)
	}
	for _, a := range cliApps {
		if apps[a["name"].(string)] == "" {
			created := must(mgmt("POST", "/applications", a)).(map[string]any)
			apps[a["name"].(string)] = created["id"].(string)
		}
	}
	for _, u := range list(must(mgmt("GET", "/users?page_size=100", nil))) {
		if n, _ := u["username"].(string); strings.HasPrefix(n, "e2e") {
			must(mgmt("DELETE", "/users/"+u["id"].(string), nil))
		}
	}
	for _, r := range list(must(mgmt("GET", "/roles?page_size=100", nil))) {
		if r["name"] == "cli-e2e-reader" {
			must(mgmt("DELETE", "/roles/"+r["id"].(string), nil))
		}
	}
	for _, r := range list(must(mgmt("GET", "/resources?page_size=100", nil))) {
		if r["indicator"] == res {
			must(mgmt("DELETE", "/resources/"+r["id"].(string), nil))
		}
	}
	resource := must(mgmt("POST", "/resources", map[string]any{"name": "cli e2e", "indicator": res, "accessTokenTtl": 3600})).(map[string]any)
	scopes := map[string]string{}
	for _, s := range []string{"items:read", "items:write"} {
		sc := must(mgmt("POST", "/resources/"+resource["id"].(string)+"/scopes", map[string]any{"name": s, "description": s})).(map[string]any)
		scopes[s] = sc["id"].(string)
	}
	role := must(mgmt("POST", "/roles", map[string]any{"name": "cli-e2e-reader", "description": "e2e", "type": "User", "scopeIds": []string{scopes["items:read"]}})).(map[string]any)
	for _, name := range []string{"e2eperson", "e2ebot"} {
		u := must(mgmt("POST", "/users", map[string]any{"username": name, "password": password, "name": name})).(map[string]any)
		userIDs[name] = u["id"].(string)
		must(mgmt("POST", "/users/"+userIDs[name]+"/roles", map[string]any{"roleIds": []string{role["id"].(string)}}))
	}
	pat := must(mgmt("POST", "/users/"+userIDs["e2ebot"]+"/personal-access-tokens", map[string]any{"name": fmt.Sprintf("e2e-%d", time.Now().UnixNano()), "expiresAt": time.Now().Add(24 * time.Hour).UnixMilli()})).(map[string]any)
	botPAT = pat["value"].(string)
}

// ------------------------------------------------------------------------------------------- test service

type service struct {
	mu    sync.Mutex
	jwks  *jose.JSONWebKeySet
	calls int
}

func (s *service) keys() (*jose.JSONWebKeySet, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.jwks != nil {
		return s.jwks, nil
	}
	r, err := http.Get(issuer + "/jwks")
	if err != nil {
		return nil, err
	}
	defer r.Body.Close()
	var set jose.JSONWebKeySet
	if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
		return nil, err
	}
	s.jwks = &set
	return s.jwks, nil
}

// verify checks a bearer token like a service of the platform does; it returns the subject.
func (s *service) verify(r *http.Request, scope string) (string, int, string) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok {
		return "", 401, "invalid_token"
	}
	tok, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.ES384, jose.ES256, jose.RS256})
	if err != nil {
		return "", 401, "invalid_token"
	}
	keys, err := s.keys()
	if err != nil {
		return "", 500, "jwks"
	}
	var std jwt.Claims
	var extra struct {
		Scope string `json:"scope"`
	}
	if err := tok.Claims(keys, &std, &extra); err != nil {
		return "", 401, "invalid_token"
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Issuer: issuer, AnyAudience: jwt.Audience{res}, Time: time.Now()}, 30*time.Second); err != nil {
		return "", 401, "invalid_token"
	}
	if scope != "" && !contains(strings.Fields(extra.Scope), scope) {
		return std.Subject, 403, "insufficient_scope"
	}
	return std.Subject, 200, ""
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

const description = `{
 "openapi": "3.1.0",
 "paths": {
  "/v1/me":    {"get":  {"x-kubnid-cli": "whoami", "summary": "Who you are", "security": [{"logto": []}]}},
  "/v1/items": {"get":  {"x-kubnid-cli": "items list", "summary": "List items", "security": [{"logto": ["items:read"]}]},
                "post": {"x-kubnid-cli": "items create", "summary": "Create an item", "security": [{"logto": ["items:write"]}],
                         "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object",
                           "required": ["name"], "properties": {"name": {"type": "string"}}}}}}}},
  "/v1/services": {"get": {"x-kubnid-cli": "services", "summary": "The registry", "security": []}}
 }
}`

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	answer := func(scope string, body any) {
		s.mu.Lock()
		s.calls++
		s.mu.Unlock()
		sub, code, e := s.verify(r, scope)
		if code != 200 {
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(map[string]any{"error": e, "error_description": "the token was refused", "scope": scope})
			return
		}
		if body == nil {
			body = map[string]any{"sub": sub}
		}
		json.NewEncoder(w).Encode(body)
	}
	switch {
	case r.URL.Path == "/v1/services":
		json.NewEncoder(w).Encode(map[string]any{"fingerprint": "e2e1", "services": []any{map[string]any{
			"name": "access", "resource": res, "openapi": base + "/openapi.json",
			"permissions": map[string]any{"items:read": map[string]any{"desc": "Read items"}, "items:write": map[string]any{"desc": "Write items"}},
			"roles":       map[string]any{}, "operator": []string{},
		}}})
	case r.URL.Path == "/openapi.json":
		io.WriteString(w, description)
	case r.URL.Path == "/v1/me":
		answer("", nil)
	case r.URL.Path == "/v1/items" && r.Method == "GET":
		answer("items:read", map[string]any{"items": []any{map[string]any{"name": "first"}}})
	case r.URL.Path == "/v1/items" && r.Method == "POST":
		answer("items:write", map[string]any{"name": "created"})
	default:
		w.WriteHeader(404)
		io.WriteString(w, `{"error":"not_found"}`)
	}
}

// ------------------------------------------------------------------------------------------- the binary

type home struct {
	t   *testing.T
	dir string
	env []string
}

func newHome(t *testing.T) *home {
	dir := t.TempDir()
	return &home{t: t, dir: dir, env: append(os.Environ(),
		"KUBNID_CONFIG_DIR="+filepath.Join(dir, "config"),
		"KUBNID_CACHE_DIR="+filepath.Join(dir, "cache"),
		"KUBNID_KEYRING=file",
		"KUBNID_TOKEN=",
		"KUBNID_ACCESS_URL="+base,
		"KUBNID_ISSUER="+issuer,
		"KUBNID_CLI_CLIENT_ID="+apps["kubnid CLI"],
		"KUBNID_DEVICE_CLIENT_ID="+apps["kubnid CLI (device)"],
		"KUBNID_AGENT_CLIENT_ID="+apps["kubnid agent"],
	)}
}

func (h *home) cmd(stdin string, args ...string) *exec.Cmd {
	c := exec.Command(bin, args...)
	c.Env = h.env
	c.Stdin = strings.NewReader(stdin)
	return c
}

func (h *home) run(stdin string, args ...string) (int, string, string) {
	h.t.Helper()
	c := h.cmd(stdin, args...)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	code := 0
	if xe, ok := err.(*exec.ExitError); ok {
		code = xe.ExitCode()
	} else if err != nil {
		h.t.Fatal(err)
	}
	return code, out.String(), errb.String()
}

func (h *home) expect(want int, args ...string) string {
	h.t.Helper()
	code, out, errs := h.run("", args...)
	if code != want {
		h.t.Fatalf("kubnid %s: exit %d, want %d\nstdout: %s\nstderr: %s", strings.Join(args, " "), code, want, out, errs)
	}
	return out + errs
}

func (h *home) secrets() string { return filepath.Join(h.dir, "config", "secrets.json") }

// ------------------------------------------------------------------------------------------- browser stand-in

// signIn drives Logto like a browser, from the address the CLI printed to its loopback callback.
func signIn(t *testing.T, authURL, username string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	do := func(method, u string, body any) (*http.Response, map[string]any) {
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, u, rd)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		r, err := c.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, u, err)
		}
		defer r.Body.Close()
		var m map[string]any
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &m)
		return r, m
	}
	r, _ := do("GET", authURL, nil)
	next := r.Header.Get("Location")
	if next == "" {
		t.Fatalf("no redirect from the authorization endpoint (%d)", r.StatusCode)
	}
	do("GET", resolve(authURL, next), nil)
	do("PUT", L+"/api/experience", map[string]any{"interactionEvent": "SignIn"})
	_, v := do("POST", L+"/api/experience/verification/password", map[string]any{"identifier": map[string]any{"type": "username", "value": username}, "password": password})
	do("POST", L+"/api/experience/identification", map[string]any{"verificationId": v["verificationId"]})
	_, s := do("POST", L+"/api/experience/submit", nil)
	next, _ = s["redirectTo"].(string)
	for i := 0; i < 10 && !strings.HasPrefix(next, "http://127.0.0.1:"); i++ {
		r, _ := do("GET", next, nil)
		loc := r.Header.Get("Location")
		if strings.Contains(loc, "/consent") {
			_, m := do("POST", L+"/api/interaction/consent", map[string]any{})
			loc, _ = m["redirectTo"].(string)
		}
		if loc == "" {
			t.Fatalf("sign-in stuck at %s (%d)", next, r.StatusCode)
		}
		next = resolve(next, loc)
	}
	if !strings.HasPrefix(next, "http://127.0.0.1:") {
		t.Fatalf("sign-in did not reach the loopback: %s", next)
	}
	if r, _ := do("GET", next, nil); r.StatusCode != 200 {
		t.Fatalf("callback answered %d", r.StatusCode)
	}
}

func resolve(from, loc string) string {
	b, _ := url.Parse(from)
	u, _ := b.Parse(loc)
	return u.String()
}

// loginPerson runs `kubnid login --no-browser` and signs in through Logto.
func loginPerson(t *testing.T, h *home, username string) {
	t.Helper()
	c := h.cmd("", "login", "--no-browser")
	stderr, _ := c.StderrPipe()
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	sc := bufio.NewScanner(stderr)
	var authURL string
	var rest bytes.Buffer
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, issuer+"/auth?") {
			authURL = line
			break
		}
		rest.WriteString(line + "\n")
	}
	if authURL == "" {
		c.Process.Kill()
		t.Fatalf("no sign-in address printed: %s", rest.String())
	}
	signIn(t, authURL, username)
	go io.Copy(&rest, stderr)
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("login: %v\n%s", err, rest.String())
		}
	case <-time.After(30 * time.Second):
		c.Process.Kill()
		t.Fatal("login did not finish")
	}
}

// ------------------------------------------------------------------------------------------- tests

var svc = &service{}

func TestMain(m *testing.M) {
	raw, err := os.ReadFile("../test/lab/lab.env")
	if err != nil {
		fmt.Fprintln(os.Stderr, "no lab: run test/lab/lab.sh up first")
		os.Exit(1)
	}
	labEnv = map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			labEnv[k] = v
		}
	}
	L = labEnv["LOGTO_URL"]
	issuer = L + "/oidc"
	setupLogto()

	dir, _ := os.MkdirTemp("", "kubnid-e2e")
	bin = filepath.Join(dir, "kubnid")
	build := exec.Command("go", "build", "-ldflags", "-X main.version=0.0.0-e2e", "-o", bin, "../cmd/kubnid")
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		os.Exit(1)
	}
	srv := &http.Server{Addr: "127.0.0.1:" + servicePort, Handler: svc}
	go srv.ListenAndServe()
	time.Sleep(100 * time.Millisecond)
	code := m.Run()
	srv.Shutdown(context.Background())
	os.RemoveAll(dir)
	os.Exit(code)
}

func TestAgentWithToken(t *testing.T) {
	h := newHome(t)
	code, _, errs := h.run(botPAT+"\n", "login", "--with-token")
	if code != 0 {
		t.Fatalf("login --with-token: %d %s", code, errs)
	}
	if strings.Contains(errs, botPAT) {
		t.Fatal("the token was printed")
	}
	out := h.expect(0, "items", "list", "--json")
	if !strings.Contains(out, "first") {
		t.Fatalf("items list: %s", out)
	}
	out = h.expect(4, "items", "create", "--name", "x")
	if !strings.Contains(out, "items:write") {
		t.Fatalf("refusal message: %s", out)
	}
	h.expect(0, "logout")
	h.expect(3, "items", "list")
	if _, err := os.Stat(h.secrets()); err == nil {
		b, _ := os.ReadFile(h.secrets())
		if strings.Contains(string(b), botPAT) {
			t.Fatal("the token is still stored after logout")
		}
	}
}

func TestAgentFromEnvironment(t *testing.T) {
	h := newHome(t)
	h.env = append(h.env, "KUBNID_TOKEN="+botPAT)
	h.expect(0, "items", "list")
	h.expect(4, "items", "create", "--name", "x")
	if _, err := os.Stat(h.secrets()); err == nil {
		t.Fatal("KUBNID_TOKEN must leave nothing on disk")
	}
	h.env = append(h.env, "KUBNID_TOKEN=pat_wrong")
	h.expect(3, "items", "list")
}

func TestPersonBrowserLoginRefreshAndLogout(t *testing.T) {
	h := newHome(t)
	loginPerson(t, h, "e2eperson")
	b, err := os.ReadFile(h.secrets())
	if err != nil || !strings.Contains(string(b), "refresh") {
		t.Fatalf("no refresh token kept: %v", err)
	}
	if info, _ := os.Stat(h.secrets()); info.Mode().Perm() != 0o600 {
		t.Fatalf("secrets file mode %v", info.Mode().Perm())
	}

	// Eight commands at once, each its own process: the first refresh is taken under the lock, the others reuse
	// its token. With refresh token rotation, a refresh token used twice would end the session.
	var wg sync.WaitGroup
	codes := make([]int, 8)
	logs := make([]string, 8)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, out, errs := h.run("", "items", "list", "--json")
			codes[i], logs[i] = c, out+errs
		}(i)
	}
	wg.Wait()
	for i, c := range codes {
		if c != 0 {
			t.Fatalf("parallel command %d: exit %d: %s", i, c, logs[i])
		}
	}
	out := h.expect(0, "whoami", "--json")
	if !strings.Contains(out, userIDs["e2eperson"]) {
		t.Fatalf("whoami: %s", out)
	}
	h.expect(4, "items", "create", "--name", "x")

	// Force a new refresh (rotation) and check the session still works.
	dropAccessTokens(t, h)
	h.expect(0, "items", "list")

	// Logout revokes at Logto: the refresh token, restored by hand, no longer works.
	saved, _ := os.ReadFile(h.secrets())
	state, _ := os.ReadFile(filepath.Join(h.dir, "config", "config.json"))
	h.expect(0, "logout")
	h.expect(3, "items", "list")
	os.WriteFile(h.secrets(), saved, 0o600)
	os.WriteFile(filepath.Join(h.dir, "config", "config.json"), state, 0o600)
	dropAccessTokens(t, h)
	out = h.expect(3, "items", "list")
	if !strings.Contains(out, "expired or was revoked") {
		t.Fatalf("after revocation: %s", out)
	}
}

func dropAccessTokens(t *testing.T, h *home) {
	t.Helper()
	b, err := os.ReadFile(h.secrets())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	for k := range m {
		if strings.HasPrefix(k, "at:") {
			delete(m, k)
		}
	}
	b, _ = json.Marshal(m)
	if err := os.WriteFile(h.secrets(), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAgentHelpAndUsage(t *testing.T) {
	h := newHome(t)
	out := h.expect(0, "help", "--agent")
	if !strings.Contains(out, "kubnid items create") || !strings.Contains(out, "signed_in: false") {
		t.Fatalf("help --agent: %s", out)
	}
	h.expect(2, "items", "create")
	h.expect(2, "nonsense")
	h.expect(3, "items", "list")
}
