package spec

import (
	"os"
	"strings"
	"testing"
)

func load(t *testing.T, name string) map[string]Op {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	ops, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Op{}
	for _, op := range ops {
		key := strings.Join(op.Words, " ")
		if _, dup := out[key]; dup {
			t.Fatalf("two operations share the command %q", key)
		}
		out[key] = op
	}
	return out
}

func TestInstances(t *testing.T) {
	ops := load(t, "instances.json")
	exec, ok := ops["exec"]
	if !ok {
		t.Fatal("no exec command")
	}
	if exec.Method != "POST" || exec.Path != "/v1/instances/{name}/exec" || exec.Permission != "exec:run" {
		t.Fatalf("exec: %+v", exec)
	}
	if len(exec.Aliases) != 1 || exec.Aliases[0] != "wp" {
		t.Fatalf("exec aliases: %v", exec.Aliases)
	}
	if p := exec.Positionals(); len(p) != 1 || p[0].Name != "name" {
		t.Fatalf("exec positionals: %+v", p)
	}
	if r := exec.Rest(); r == nil || r.Name != "argv" {
		t.Fatalf("exec rest: %+v", r)
	}
	if got := exec.Use(); got != "exec NAME -- ARGV..." {
		t.Fatalf("exec use: %q", got)
	}

	create := ops["create"]
	var ws *Field
	for i := range create.Fields {
		if create.Fields[i].Workspace {
			ws = &create.Fields[i]
		}
	}
	if ws == nil || ws.Name != "workspace" || ws.In != "body" {
		t.Fatalf("create: the workspace field is not marked: %+v", create.Fields)
	}
	if !ops["snapshot"].WaitTask {
		t.Fatal("snapshot should be marked wait_task")
	}

	show := ops["show"] // x-kubnid-workspace names the instance, which stays a positional
	if p := show.Positionals(); len(p) != 1 || p[0].Name != "name" {
		t.Fatalf("show positionals: %+v", p)
	}

	quota := ops["quota"] // /v1/workspaces/{id}/quota: id comes from --workspace
	if len(quota.Positionals()) != 0 {
		t.Fatalf("quota positionals: %+v", quota.Positionals())
	}

	destroy := ops["destroy"]
	if !destroy.Destructive {
		t.Fatal("destroy should be destructive")
	}
	if _, ok := ops["files list"]; !ok {
		t.Fatal("no files list command")
	}
	if ops["catalog"].Permission != "" && !ops["catalog"].Public {
		t.Fatalf("catalog: %+v", ops["catalog"])
	}
}

func TestAccess(t *testing.T) {
	ops := load(t, "access.json")
	if !ops["services"].Public {
		t.Fatal("services should be public")
	}
	role := ops["workspace role"]
	if p := role.Positionals(); len(p) != 1 || p[0].Name != "user" {
		t.Fatalf("workspace role positionals: %+v", p)
	}
	var roleField *Field
	for i := range role.Fields {
		if role.Fields[i].Name == "role" {
			roleField = &role.Fields[i]
		}
	}
	if roleField == nil || roleField.In != "body" || len(roleField.Enum) == 0 {
		t.Fatalf("workspace role: the role field: %+v", roleField)
	}
	revoke := ops["agent revoke"]
	p := revoke.Positionals()
	if len(p) != 2 || p[0].Name != "agent" || p[1].Name != "token" {
		t.Fatalf("agent revoke positionals in path order: %+v", p)
	}
	if ops["access publish"].BodyType != "application/yaml" {
		t.Fatalf("access publish body: %q", ops["access publish"].BodyType)
	}
	list := ops["workspace list"]
	for _, f := range list.Fields {
		if f.Workspace {
			t.Fatalf("workspace list: %s should not be the workspace", f.Name)
		}
	}
}

func TestParseRejects(t *testing.T) {
	if _, err := Parse([]byte("not json")); err == nil {
		t.Fatal("garbage accepted")
	}
	ops, err := Parse([]byte(`{"paths":{"/x":{"get":{"x-kubnid-cli":"Bad Word"},"post":{"x-kubnid-cli":"ok","security":[]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 1 || ops[0].Words[0] != "ok" || !ops[0].Public {
		t.Fatalf("got %+v", ops)
	}
}
