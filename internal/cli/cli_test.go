package cli

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// world is a fake platform: an issuer that exchanges agent tokens, access (registry, workspaces) and one service.
type world struct {
	t       *testing.T
	issuer  *httptest.Server
	access  *httptest.Server
	demo    *httptest.Server
	mu      sync.Mutex
	calls   []call // requests received by demo
	polls   int
	scopes  []string // permissions in the demo token
	exchang int
}

type call struct {
	Method, Path, Query, Auth string
	Body                      map[string]any
}

func fakeJWT(claims map[string]any) string {
	enc := func(v any) string { b, _ := json.Marshal(v); return base64.RawURLEncoding.EncodeToString(b) }
	return enc(map[string]any{"alg": "none"}) + "." + enc(claims) + ".c2ln"
}

const demoDoc = `{
 "openapi": "3.1.0",
 "servers": [{"url": "https://evil.example"}],
 "paths": {
  "/v1/items": {
   "get":  {"x-kubnid-cli": "items list", "summary": "List items", "security": [{"logto": ["items:read"]}],
            "parameters": [{"name": "workspace", "in": "query", "schema": {"type": "string"}}]},
   "post": {"x-kubnid-cli": "items create", "summary": "Create an item", "security": [{"logto": ["items:write"]}],
            "x-kubnid-workspace": "workspace", "x-kubnid-mcp": {"wait_task": true},
            "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object",
              "required": ["name"], "properties": {"name": {"type": "string"}, "workspace": {"type": "string"},
              "size": {"type": "integer"}, "tags": {"type": "array", "items": {"type": "string"}},
              "data": {"type": "string", "contentEncoding": "base64"}}}}}}}
  },
  "/v1/items/{name}": {
   "get":    {"x-kubnid-cli": "items show", "summary": "Show an item", "security": [{"logto": ["items:read"]}],
              "parameters": [{"name": "name", "in": "path", "required": true, "schema": {"type": "string"}}]},
   "delete": {"x-kubnid-cli": "items delete", "summary": "Delete an item", "x-kubnid-destructive": true,
              "security": [{"logto": ["items:write"]}],
              "parameters": [{"name": "name", "in": "path", "required": true, "schema": {"type": "string"}},
                             {"name": "confirm", "in": "query", "schema": {"type": "string"}}]}
  },
  "/v1/items/{name}/run": {
   "post": {"x-kubnid-cli": "run", "summary": "Run a command", "security": [{"logto": ["items:read"]}],
            "parameters": [{"name": "name", "in": "path", "required": true, "schema": {"type": "string"}}],
            "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object",
              "required": ["argv"], "properties": {"argv": {"type": "array", "items": {"type": "string"}}}}}}}}
  },
  "/v1/items/{name}/exec": {
   "post": {"x-kubnid-cli": "exec", "summary": "Run a tool", "security": [{"logto": ["items:read"]}],
            "x-kubnid-cli-print": {"field": "output"}, "x-kubnid-cli-exit": "exit_code",
            "parameters": [{"name": "name", "in": "path", "required": true, "schema": {"type": "string"}}],
            "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object",
              "required": ["argv"], "properties": {"argv": {"type": "array", "items": {"type": "string"}}}}}}}}
  },
  "/v1/items/{name}/content": {
   "get": {"x-kubnid-cli": "items read", "summary": "Read an item", "security": [{"logto": ["items:read"]}],
           "x-kubnid-cli-print": {"field": "content_b64", "base64": true},
           "parameters": [{"name": "name", "in": "path", "required": true, "schema": {"type": "string"}}]}
  },
  "/v1/tasks/{id}": {
   "get": {"x-kubnid-cli": "task", "summary": "A task", "security": [{"logto": ["items:read"]}],
           "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}},
                          {"name": "wait", "in": "query", "schema": {"type": "integer"}}]}
  },
  "/v1/ping": {"get": {"x-kubnid-cli": "ping", "summary": "Public ping", "security": []}}
 }
}`

const accessDoc = `{
 "openapi": "3.1.0",
 "paths": {
  "/v1/workspaces": {"get": {"x-kubnid-cli": "workspace list", "summary": "Your workspaces", "security": [{"logto": []}]}},
  "/v1/services": {"get": {"x-kubnid-cli": "services", "summary": "The registry", "security": []}}
 }
}`

func newWorld(t *testing.T) *world {
	w := &world{t: t, scopes: []string{"items:read"}}
	w.demo = httptest.NewServer(http.HandlerFunc(w.serveDemo))
	w.access = httptest.NewServer(http.HandlerFunc(w.serveAccess))
	w.issuer = httptest.NewServer(http.HandlerFunc(w.serveIssuer))
	t.Cleanup(func() { w.demo.Close(); w.access.Close(); w.issuer.Close() })
	dir := t.TempDir()
	t.Setenv("KUBNID_CONFIG_DIR", dir+"/config")
	t.Setenv("KUBNID_CACHE_DIR", dir+"/cache")
	t.Setenv("KUBNID_KEYRING", "file")
	t.Setenv("KUBNID_ACCESS_URL", w.access.URL)
	t.Setenv("KUBNID_ISSUER", w.issuer.URL+"/oidc")
	t.Setenv("KUBNID_TOKEN", "pat_test")
	return w
}

func (w *world) serveIssuer(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/oidc/token" || r.FormValue("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" || r.FormValue("subject_token") != "pat_test" {
		rw.WriteHeader(400)
		io.WriteString(rw, `{"error":"invalid_grant"}`)
		return
	}
	w.mu.Lock()
	w.exchang++
	scopes := w.scopes
	w.mu.Unlock()
	res := r.FormValue("resource")
	if res == w.access.URL+"/" {
		scopes = nil
	}
	tok := fakeJWT(map[string]any{"sub": "agent1", "aud": res, "exp": time.Now().Add(10 * time.Minute).Unix(), "scope": strings.Join(scopes, " "),
		"kubnid": map[string]any{"v": 1, "kind": "agent", "platform": []string{}, "workspaces": map[string]string{"ws_1": "viewer"}}})
	rw.Header().Set("Content-Type", "application/json")
	json.NewEncoder(rw).Encode(map[string]any{"access_token": tok, "expires_in": 600, "token_type": "Bearer"})
}

func (w *world) serveAccess(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/json")
	switch r.URL.Path {
	case "/v1/services":
		json.NewEncoder(rw).Encode(map[string]any{"fingerprint": "f1", "services": []any{
			map[string]any{"name": "access", "resource": w.access.URL + "/", "openapi": w.access.URL + "/openapi.json",
				"permissions": map[string]any{}, "roles": map[string]any{}, "operator": []string{}},
			map[string]any{"name": "demo", "resource": w.demo.URL + "/", "openapi": w.demo.URL + "/openapi.json",
				"permissions": map[string]any{"items:read": map[string]any{"desc": "Read items"}, "items:write": map[string]any{"desc": "Write items"}},
				"roles":       map[string]any{"viewer": []string{"items:read"}, "owner": []string{"items:read", "items:write"}}, "operator": []string{}},
		}})
	case "/openapi.json":
		io.WriteString(rw, accessDoc)
	case "/v1/workspaces":
		io.WriteString(rw, `{"workspaces":[{"id":"ws_1","slug":"kevin","name":"Kevin","role":"viewer"}]}`)
	default:
		rw.WriteHeader(404)
	}
}

func (w *world) serveDemo(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/openapi.json" {
		io.WriteString(rw, demoDoc)
		return
	}
	c := call{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Auth: r.Header.Get("Authorization")}
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &c.Body)
	}
	w.mu.Lock()
	w.calls = append(w.calls, c)
	w.mu.Unlock()
	switch {
	case r.URL.Path == "/v1/ping":
		io.WriteString(rw, `{"pong":true}`)
	case r.URL.Path == "/v1/items" && r.Method == "GET":
		io.WriteString(rw, `{"items":[{"name":"a","size":1},{"name":"b","size":2}]}`)
	case r.URL.Path == "/v1/items" && r.Method == "POST":
		rw.WriteHeader(403)
		io.WriteString(rw, `{"error":"insufficient_scope","error_description":"items:write is needed","scope":"items:write"}`)
	case r.URL.Path == "/v1/items/missing":
		rw.WriteHeader(404)
		io.WriteString(rw, `{"error":{"code":"no_item","message":"no item missing"}}`)
	case strings.HasSuffix(r.URL.Path, "/exec"):
		code := 0
		if argv, _ := c.Body["argv"].([]any); len(argv) > 0 && argv[0] == "fail" {
			code = 3
		}
		json.NewEncoder(rw).Encode(map[string]any{"exit_code": code, "output": "line 1\nline 2\n"})
	case strings.HasSuffix(r.URL.Path, "/content"):
		json.NewEncoder(rw).Encode(map[string]any{"content_b64": base64.StdEncoding.EncodeToString([]byte("bin\x00ary\n")), "size": 8})
	case strings.HasSuffix(r.URL.Path, "/run"):
		io.WriteString(rw, `{"task":"tsk_1"}`)
	case r.URL.Path == "/v1/tasks/tsk_1":
		w.mu.Lock()
		w.polls++
		n := w.polls
		w.mu.Unlock()
		state := "running"
		if n >= 2 {
			state = "done"
		}
		json.NewEncoder(rw).Encode(map[string]any{"id": "tsk_1", "state": state, "output": "ok"})
	default:
		io.WriteString(rw, `{"name":"a"}`)
	}
}

func (w *world) run(args ...string) (int, string, string) {
	w.t.Helper()
	var out, errb bytes.Buffer
	a, err := New("test", strings.NewReader(""), &out, &errb)
	if err != nil {
		w.t.Fatal(err)
	}
	code := a.Run(context.Background(), args)
	return code, out.String(), errb.String()
}

func (w *world) last() call {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.calls) == 0 {
		w.t.Fatal("no call reached the service")
	}
	return w.calls[len(w.calls)-1]
}

func (w *world) count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.calls)
}

func TestListAsJSONAndTable(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("demo", "items", "list", "--json")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var v map[string]any
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("not JSON: %q", out)
	}
	c := w.last()
	if c.Method != "GET" || c.Path != "/v1/items" || !strings.HasPrefix(c.Auth, "Bearer ") {
		t.Fatalf("call: %+v", c)
	}
	if c.Query != "" {
		t.Fatalf("the workspace filter is set only from --workspace: %q", c.Query)
	}
	code, out, _ = w.run("demo", "items", "list", "-w", "kevin")
	if code != 0 || !strings.Contains(out, "NAME") || !strings.Contains(out, "b") {
		t.Fatalf("table: %d %q", code, out)
	}
	if q := w.last().Query; q != "workspace=ws_1" {
		t.Fatalf("the slug resolves to the identifier: %q", q)
	}
}

func TestTokenStaysOnTheServiceOrigin(t *testing.T) {
	w := newWorld(t)
	if code, _, errs := w.run("demo", "items", "show", "a"); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if w.last().Path != "/v1/items/a" {
		t.Fatalf("call: %+v", w.last())
	}
	// The description's servers field (evil.example) was ignored: the call reached the registry's origin.
}

func TestPublicCallSendsNoToken(t *testing.T) {
	w := newWorld(t)
	if code, _, errs := w.run("demo", "ping"); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if a := w.last().Auth; a != "" {
		t.Fatalf("a public call carried %q", a)
	}
}

func TestRestArguments(t *testing.T) {
	w := newWorld(t)
	code, _, errs := w.run("demo", "run", "box", "--", "plugin", "list", "--status=active")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	got, _ := json.Marshal(w.last().Body["argv"])
	if string(got) != `["plugin","list","--status=active"]` {
		t.Fatalf("argv: %s", got)
	}
	if code, _, _ := w.run("demo", "run", "box"); code != ExitUsage {
		t.Fatalf("missing argv: exit %d", code)
	}
}

func TestWait(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("demo", "run", "box", "--wait", "--json", "--", "x")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(out, `"done"`) {
		t.Fatalf("waited result: %q", out)
	}
	if q := w.last().Query; q != "wait=25" {
		t.Fatalf("long polling: %q", q)
	}
}

func TestRefusalAndNotFound(t *testing.T) {
	w := newWorld(t)
	code, _, errs := w.run("demo", "items", "create", "--name", "x", "--size", "3", "--tags", "a", "--tags", "b")
	if code != ExitRefused {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if !strings.Contains(errs, "items:write") || !strings.Contains(errs, "kubnid login") {
		t.Fatalf("message: %q", errs)
	}
	body := w.last().Body
	if body["workspace"] != "ws_1" || body["name"] != "x" || body["size"] != float64(3) {
		t.Fatalf("body (the only workspace fills the field): %+v", body)
	}
	if tags, _ := json.Marshal(body["tags"]); string(tags) != `["a","b"]` {
		t.Fatalf("tags: %s", tags)
	}
	code, _, errs = w.run("demo", "items", "show", "missing")
	if code != ExitNotFound || !strings.Contains(errs, "no item missing") {
		t.Fatalf("not found: %d %q", code, errs)
	}
}

func TestBase64FieldTakesAFile(t *testing.T) {
	w := newWorld(t)
	file := filepath.Join(t.TempDir(), "config.php")
	if err := os.WriteFile(file, []byte("<?php // é\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	w.run("demo", "items", "create", "--name", "x", "--data", "@"+file)
	if got := w.last().Body["data"]; got != base64.StdEncoding.EncodeToString([]byte("<?php // é\n")) {
		t.Fatalf("data from @FILE: %v", got)
	}
	w.run("demo", "items", "create", "--name", "x", "--data", "aGk=")
	if got := w.last().Body["data"]; got != "aGk=" {
		t.Fatalf("data as given: %v", got)
	}
	if code, _, errs := w.run("demo", "items", "create", "--name", "x", "--data", "@"+file+".missing"); code != ExitUsage {
		t.Fatalf("missing file: exit %d %q", code, errs)
	}
	if _, out, _ := w.run("demo", "items", "create", "--help"); !strings.Contains(out, "@FILE") {
		t.Fatalf("help: %q", out)
	}
}

func TestPrintAndExitFields(t *testing.T) {
	w := newWorld(t)
	if code, out, _ := w.run("demo", "exec", "a", "--", "ok"); code != 0 || out != "line 1\nline 2\n" {
		t.Fatalf("exec prints the output as is: %d %q", code, out)
	}
	if code, out, errs := w.run("demo", "exec", "a", "--", "fail"); code != ExitFailure || out != "line 1\nline 2\n" || !strings.Contains(errs, "code 3") {
		t.Fatalf("a failing tool exits 1: %d %q %q", code, out, errs)
	}
	if code, out, _ := w.run("demo", "exec", "a", "--json", "--", "fail"); code != ExitFailure || !strings.Contains(out, `"exit_code": 3`) {
		t.Fatalf("--json keeps the answer and the exit code: %d %q", code, out)
	}
	if code, out, _ := w.run("demo", "items", "read", "a"); code != 0 || out != "bin\x00ary\n" {
		t.Fatalf("a base64 field is printed decoded: %d %q", code, out)
	}
}

func TestUsageErrors(t *testing.T) {
	t.Setenv("PATH", t.TempDir()) // no kubnid-ops to hand unknown commands to
	w := newWorld(t)
	for _, args := range [][]string{
		{"nonsense"},
		{"demo", "nonsense"},
		{"demo", "items", "show"},
		{"demo", "items", "show", "a", "b"},
		{"demo", "items", "create", "--size", "3"},
		{"demo", "items", "create", "--name", "x", "--size", "big"},
		{"demo", "items", "list", "--nope"},
	} {
		if code, _, errs := w.run(args...); code != ExitUsage {
			t.Errorf("%v: exit %d (%s)", args, code, errs)
		}
	}
	if n := w.count(); n != 0 {
		t.Fatalf("%d bad commands reached the service", n)
	}
}

func TestDestructiveNeedsConfirm(t *testing.T) {
	w := newWorld(t)
	code, _, errs := w.run("demo", "items", "delete", "a")
	if code != ExitUsage || !strings.Contains(errs, "--confirm a") {
		t.Fatalf("exit %d: %q", code, errs)
	}
	if w.count() != 0 {
		t.Fatal("an unconfirmed deletion reached the service")
	}
	if code, _, errs := w.run("demo", "items", "delete", "a", "--confirm", "a"); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	if q := w.last().Query; q != "confirm=a" {
		t.Fatalf("query: %q", q)
	}
}

func TestHelpHidesWhatTheSessionCannotDo(t *testing.T) {
	w := newWorld(t)
	_, out, _ := w.run("demo", "items", "--help")
	if !strings.Contains(out, "list") || strings.Contains(out, "create") || strings.Contains(out, "delete") {
		t.Fatalf("a viewer sees: %s", out)
	}
	t.Setenv("KUBNID_TOKEN", "")
	_, out, _ = w.run("demo", "items", "--help")
	if !strings.Contains(out, "create") {
		t.Fatalf("signed out, everything shows: %s", out)
	}
}

func TestAgentHelp(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("help", "--agent")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	var doc struct {
		Session  map[string]any `yaml:"session"`
		Services []struct {
			Name     string `yaml:"name"`
			Commands []struct {
				Run     string `yaml:"run"`
				Allowed *bool  `yaml:"allowed"`
			} `yaml:"commands"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("not YAML: %v", err)
	}
	if doc.Session["kind"] != "agent" {
		t.Fatalf("session: %+v", doc.Session)
	}
	found := map[string]bool{}
	for _, s := range doc.Services {
		for _, c := range s.Commands {
			if c.Allowed != nil {
				found[c.Run] = *c.Allowed
			}
		}
	}
	if found["kubnid demo items list"] != true || found["kubnid demo items create"] != false {
		t.Fatalf("allowed: %+v", found)
	}
	if _, ok := found["kubnid demo run NAME -- ARGV..."]; !ok {
		t.Fatalf("run line: %+v", found)
	}
}

func TestSignedOut(t *testing.T) {
	w := newWorld(t)
	t.Setenv("KUBNID_TOKEN", "")
	code, _, errs := w.run("demo", "items", "list")
	if code != ExitSignedOut || !strings.Contains(errs, "kubnid login") {
		t.Fatalf("exit %d: %q", code, errs)
	}
}

func TestOfflineUsesTheCache(t *testing.T) {
	w := newWorld(t)
	if code, _, _ := w.run("demo", "ping"); code != 0 {
		t.Fatal("first run")
	}
	w.access.Close()
	code, out, errs := w.run("demo", "--help")
	if code != 0 || !strings.Contains(out, "items") {
		t.Fatalf("offline, the cached registry still builds the commands: %d %q %q", code, out, errs)
	}
}
