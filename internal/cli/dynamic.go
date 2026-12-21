package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
	"golang.org/x/term"

	"github.com/kubnid/cli/internal/auth"
	"github.com/kubnid/cli/internal/registry"
	"github.com/kubnid/cli/internal/spec"
)

// ------------------------------------------------------------------------------------------- permissions

// sessionClaims returns the claims of the session's tokens (from the cache, or one token for access), or nil.
func (a *App) sessionClaims(ctx context.Context) map[string]any {
	if !a.Session.SignedIn() {
		return nil
	}
	if c, ok := a.Session.CachedClaims(); ok {
		return c
	}
	if a.Registry == nil {
		return nil
	}
	s, ok := a.Registry.Find("access")
	if !ok {
		return nil
	}
	tok, err := a.Session.AccessToken(ctx, s.Resource, permissionNames(s))
	if err != nil {
		return nil
	}
	c, _ := claimsOf(tok)
	return c
}

// kubnidBlock reads the kubnid claim block: platform roles and workspace roles.
func kubnidBlock(c map[string]any) (platform []string, workspaces map[string]string, ok bool) {
	k, ok := c["kubnid"].(map[string]any)
	if !ok {
		return nil, nil, false
	}
	if p, ok := k["platform"].([]any); ok {
		for _, x := range p {
			if s, ok := x.(string); ok {
				platform = append(platform, s)
			}
		}
	}
	workspaces = map[string]string{}
	if w, ok := k["workspaces"].(map[string]any); ok {
		for id, r := range w {
			if s, ok := r.(string); ok {
				workspaces[id] = s
			}
		}
	}
	return platform, workspaces, true
}

// allowedFunc returns, per service, whether a permission is held in at least one workspace (or on the platform).
// Signed out, or without the claim block, everything shows: the help is a comfort, services decide (ACC-071).
func (a *App) allowedFunc(ctx context.Context) func(*registry.Service) func(string) bool {
	everything := func(*registry.Service) func(string) bool { return func(string) bool { return true } }
	c := a.sessionClaims(ctx)
	if c == nil {
		return everything
	}
	platform, workspaces, ok := kubnidBlock(c)
	if !ok {
		return everything
	}
	return func(s *registry.Service) func(string) bool {
		held := map[string]bool{}
		for _, p := range platform {
			switch p {
			case "admin":
				return func(string) bool { return true }
			case "operator":
				for _, x := range s.Operator {
					held[x] = true
				}
			}
		}
		for _, role := range workspaces {
			for _, x := range s.Roles[role] {
				held[x] = true
			}
		}
		return func(p string) bool { return p == "" || p == "*" || held[p] }
	}
}

// ------------------------------------------------------------------------------------------- commands

type opFlags struct {
	strs   map[string]*string
	arrays map[string]*[]string
	bools  map[string]*bool
	file   *string
	wait   *bool
	yes    *bool
}

func flagName(f spec.Field) string {
	n := strings.ReplaceAll(f.Name, "_", "-")
	switch n {
	case "json", "workspace", "help", "version", "wait", "body-file":
		return "param-" + n
	}
	return n
}

// addOp turns one operation into a command under parent.
func (a *App) addOp(parent *cobra.Command, svc *registry.Service, op spec.Op, allowed func(string) bool) {
	at := parent
	for _, w := range op.Words[:len(op.Words)-1] {
		at = child(at, w, "")
	}
	last := op.Words[len(op.Words)-1]
	var cmd *cobra.Command
	for _, c := range at.Commands() {
		if c.Name() == last {
			cmd = c // a group created earlier (e.g. "quota" before "quota set") also runs its own operation
		}
	}
	if cmd == nil {
		cmd = &cobra.Command{}
		at.AddCommand(cmd)
	}
	cmd.Use = op.Use()
	cmd.Short = op.Summary
	cmd.Aliases = op.Aliases
	cmd.Long = longHelp(svc, op)
	cmd.Example = example(parent, op)
	cmd.Hidden = !op.Public && !allowed(op.Permission)
	cmd.Args = cobra.ArbitraryArgs

	fl := &opFlags{strs: map[string]*string{}, arrays: map[string]*[]string{}, bools: map[string]*bool{}}
	rest := op.Rest()
	for _, f := range op.Fields {
		if (f.In == "path" && !f.Workspace) || f.Workspace || (rest != nil && f.Name == rest.Name) {
			continue
		}
		name, help := flagName(f), flagHelp(f)
		switch {
		case f.Type == "boolean":
			fl.bools[f.Name] = cmd.Flags().Bool(name, false, help)
		case f.Type == "array":
			fl.arrays[f.Name] = cmd.Flags().StringArray(name, nil, help+" (repeat the flag for several)")
		default:
			fl.strs[f.Name] = cmd.Flags().String(name, "", help)
		}
	}
	if op.BodyType != "" && op.BodyType != "application/json" {
		fl.file = cmd.Flags().String("body-file", "", "file to send as "+op.BodyType+" (- for standard input)")
	}
	if a.waits(svc, op) {
		fl.wait = cmd.Flags().Bool("wait", false, "when the answer names a task, wait for it to end and print its result")
	}
	if op.Destructive && !hasField(op, "confirm") {
		fl.yes = cmd.Flags().Bool("yes", false, "do it without asking (needed when not at a terminal)")
	}
	cmd.RunE = func(c *cobra.Command, args []string) error { return a.runOp(c, svc, op, fl, args) }
}

func flagHelp(f spec.Field) string {
	h := f.Description
	if len(f.Enum) > 0 {
		h = strings.TrimSpace(h + " (" + strings.Join(f.Enum, ", ") + ")")
	}
	if f.Type == "object" {
		h = strings.TrimSpace(h + " (JSON)")
	}
	if f.Base64 {
		h = strings.TrimSpace(h + " (or @FILE, @- for standard input: kubnid encodes it)")
	}
	if f.Required {
		h = strings.TrimSpace(h + " [required]")
	}
	return h
}

func longHelp(svc *registry.Service, op spec.Op) string {
	var b strings.Builder
	b.WriteString(op.Summary)
	b.WriteString("\n\n")
	switch {
	case op.Public:
		b.WriteString("Public: no sign-in needed.\n")
	case op.Permission != "" && op.Permission != "*":
		desc := ""
		if p, ok := svc.Permissions[op.Permission]; ok {
			desc = " (" + p.Desc + ")"
		}
		fmt.Fprintf(&b, "Permission: %s%s.\n", op.Permission, desc)
	}
	for _, f := range op.Fields {
		if f.Workspace {
			b.WriteString("Workspace: --workspace, or the current one (kubnid workspace use).\n")
			break
		}
	}
	if op.Destructive {
		b.WriteString("Destructive: it cannot be undone.\n")
	}
	for _, p := range op.Positionals() {
		if p.Description != "" {
			fmt.Fprintf(&b, "%s: %s\n", strings.ToUpper(p.Name), p.Description)
		}
	}
	if r := op.Rest(); r != nil && r.Description != "" {
		fmt.Fprintf(&b, "%s (after --): %s\n", strings.ToUpper(r.Name), r.Description)
	}
	return strings.TrimRight(b.String(), "\n")
}

func example(parent *cobra.Command, op spec.Op) string {
	path := parent.CommandPath() + " " + strings.Join(op.Words, " ")
	parts := []string{path}
	for _, p := range op.Positionals() {
		parts = append(parts, strings.ToUpper(p.Name))
	}
	for _, f := range op.Fields {
		if f.In == "body" && f.Required && !(op.Rest() != nil && f.Name == op.Rest().Name) && !f.Workspace {
			parts = append(parts, "--"+flagName(f)+" "+strings.ToUpper(f.Name))
		}
	}
	if r := op.Rest(); r != nil {
		parts = append(parts, "-- ARGS...")
	}
	return "  " + strings.Join(parts, " ")
}

// runOp builds and sends the request.
func (a *App) runOp(c *cobra.Command, svc *registry.Service, op spec.Op, fl *opFlags, args []string) error {
	ctx := c.Context()
	before, after := args, []string(nil)
	if d := c.ArgsLenAtDash(); d >= 0 {
		before, after = args[:d], args[d:]
	}
	pos := op.Positionals()
	rest := op.Rest()
	if len(before) > len(pos) {
		if rest == nil {
			return usage("too many arguments; usage: %s", c.UseLine())
		}
		after = append(before[len(pos):], after...)
		before = before[:len(pos)]
	}
	if len(after) > 0 && rest == nil {
		return usage("this command takes no arguments after --")
	}
	if len(before) < len(pos) {
		return usage("missing %s; usage: %s", strings.ToUpper(pos[len(before)].Name), c.UseLine())
	}
	values := map[string]string{}
	for i, p := range pos {
		values[p.Name] = before[i]
	}

	path := op.Path
	query := url.Values{}
	body := map[string]any{}
	wsName := ""                 // the workspace's short name, which destructive workspace operations want repeated
	var confirmField *spec.Field // asked for once every argument is checked
	for _, f := range op.Fields {
		switch {
		case f.Workspace:
			ws, err := a.workspaceFor(ctx, f, c.Flags().Changed("workspace"))
			if err != nil {
				return err
			}
			if ws == "" {
				continue
			}
			values[f.Name] = ws
			if op.Destructive {
				wsName = a.workspaceSlug(ctx, ws)
			}
			switch f.In {
			case "query":
				query.Set(f.Name, ws)
			case "body":
				body[f.Name] = ws
			}
		case rest != nil && f.Name == rest.Name:
			if len(after) == 0 {
				return usage("missing arguments after --; usage: %s", c.UseLine())
			}
			body[f.Name] = after
		case f.In == "query" || f.In == "body":
			v, set, err := fieldValue(c.Flags(), fl, f)
			if err != nil {
				return err
			}
			if !set {
				if f.Name == "confirm" && op.Destructive {
					cf := f
					confirmField = &cf
					continue
				} else if f.Required {
					return usage("missing --%s; usage: %s", flagName(f), c.UseLine())
				}
			}
			if !set {
				continue
			}
			if f.In == "query" {
				query.Set(f.Name, fmt.Sprint(v))
			} else {
				body[f.Name] = v
			}
		}
	}
	// Usage is settled; before asking anything, make sure a call can be made at all.
	if !op.Public && !a.Session.SignedIn() {
		return auth.ErrSignedOut
	}
	if confirmField != nil {
		v, err := a.confirm(op, values, wsName)
		if err != nil {
			return err
		}
		if confirmField.In == "query" {
			query.Set(confirmField.Name, v)
		} else {
			body[confirmField.Name] = v
		}
	}
	if fl.yes != nil && !*fl.yes {
		if err := a.askYes(c, op, values, wsName); err != nil {
			return err
		}
	}
	for name, v := range values {
		path = strings.ReplaceAll(path, "{"+name+"}", url.PathEscape(v))
	}
	if strings.Contains(path, "{") {
		return usage("missing a parameter of %s", op.Path)
	}

	var payload []byte
	contentType := ""
	switch {
	case op.BodyType == "application/json":
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload, contentType = b, "application/json"
	case op.BodyType != "":
		if fl.file == nil || *fl.file == "" {
			return usage("this command sends a file: --body-file PATH (or - for standard input)")
		}
		b, err := readFile(*fl.file, a.In)
		if err != nil {
			return err
		}
		payload, contentType = b, op.BodyType
	}

	r, err := a.call(ctx, svc, op.Public, op.Method, path, query, payload, contentType)
	if err != nil {
		return err
	}
	if fl.wait != nil && *fl.wait {
		if id := taskID(r.JSON); id != "" {
			if taskPath := a.taskPath(svc); taskPath != "" {
				final, err := a.waitTask(ctx, svc, taskPath, id)
				if final != nil {
					a.print(final)
				}
				return err
			}
		}
	}
	if op.Print != nil && !a.JSON {
		if done, err := a.printField(r, *op.Print); done || err != nil {
			if err != nil {
				return err
			}
			return exitFromField(r, op.ExitField)
		}
	}
	a.print(r)
	return exitFromField(r, op.ExitField)
}

// printField writes one answer field as is (decoded when it is base64): the output of exec, the bytes of a file.
func (a *App) printField(r *Response, p spec.Print) (bool, error) {
	m, ok := r.JSON.(map[string]any)
	if !ok {
		return false, nil
	}
	s, ok := m[p.Field].(string)
	if !ok {
		return false, nil
	}
	if p.Base64 {
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return true, fail("the answer's %s is not base64: %v", p.Field, err)
		}
		_, err = a.Out.Write(b)
		return true, err
	}
	_, err := io.WriteString(a.Out, s)
	return true, err
}

// exitFromField turns a non-zero exit code reported by the service (exec) into exit 1.
func exitFromField(r *Response, field string) error {
	if field == "" {
		return nil
	}
	m, ok := r.JSON.(map[string]any)
	if !ok {
		return nil
	}
	if n, ok := m[field].(float64); ok && n != 0 {
		return &ExitError{Code: ExitFailure, Msg: fmt.Sprintf("the command exited with code %d", int(n))}
	}
	return nil
}

func (a *App) print(r *Response) {
	switch {
	case a.JSON && r.JSON != nil:
		_ = printJSON(a.Out, r.JSON)
	case a.JSON:
		if len(r.Body) > 0 {
			a.Out.Write(r.Body)
			if r.Body[len(r.Body)-1] != '\n' {
				fmt.Fprintln(a.Out)
			}
		} else {
			fmt.Fprintln(a.Out, "{}")
		}
	case r.JSON != nil:
		render(a.Out, r.JSON)
	case len(r.Body) > 0:
		a.Out.Write(r.Body)
	default:
		fmt.Fprintln(a.Out, "Done.")
	}
}

func fieldValue(fs *pflag.FlagSet, fl *opFlags, f spec.Field) (any, bool, error) {
	name := flagName(f)
	if !fs.Changed(name) {
		return nil, false, nil
	}
	if b, ok := fl.bools[f.Name]; ok {
		return *b, true, nil
	}
	if arr, ok := fl.arrays[f.Name]; ok {
		if f.ItemType == "integer" || f.ItemType == "number" {
			out := make([]any, 0, len(*arr))
			for _, s := range *arr {
				n, err := strconv.ParseFloat(s, 64)
				if err != nil {
					return nil, false, usage("--%s: %q is not a number", name, s)
				}
				out = append(out, n)
			}
			return out, true, nil
		}
		return *arr, true, nil
	}
	s := *fl.strs[f.Name]
	if len(f.Enum) > 0 && !contains(f.Enum, s) {
		return nil, false, usage("--%s must be one of %s", name, strings.Join(f.Enum, ", "))
	}
	switch f.Type {
	case "integer":
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil, false, usage("--%s: %q is not an integer", name, s)
		}
		return n, true, nil
	case "number":
		n, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return nil, false, usage("--%s: %q is not a number", name, s)
		}
		return n, true, nil
	case "object":
		var v any
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			return nil, false, usage("--%s: not valid JSON", name)
		}
		return v, true, nil
	}
	if f.Base64 && strings.HasPrefix(s, "@") {
		b, err := readSource(s[1:])
		if err != nil {
			return nil, false, usage("--%s: %v", name, err)
		}
		return base64.StdEncoding.EncodeToString(b), true, nil
	}
	return s, true, nil
}

// readSource reads a file, or standard input for "-".
func readSource(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(os.Stdin)
	}
	if path == "" {
		return nil, fmt.Errorf("@ needs a file name, or @- for standard input")
	}
	return os.ReadFile(path)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// target is what a destructive operation acts on: its first positional, else its workspace.
func target(op spec.Op, values map[string]string, wsName string) string {
	if p := op.Positionals(); len(p) > 0 {
		return values[p[0].Name]
	}
	return wsName
}

func (a *App) atTerminal() bool {
	f, ok := a.In.(*os.File)
	return ok && isTerminal(f)
}

// confirm asks a person at a terminal to type the name the service wants repeated; elsewhere, --confirm is needed.
func (a *App) confirm(op spec.Op, values map[string]string, wsName string) (string, error) {
	expect := target(op, values, wsName)
	if !a.atTerminal() || expect == "" {
		name := "NAME"
		if expect != "" {
			name = expect
		}
		return "", usage("this cannot be undone: repeat the name with --confirm %s", name)
	}
	fmt.Fprintf(a.Err, "This cannot be undone. Type %q to confirm: ", expect)
	line, _ := bufio.NewReader(a.In).ReadString('\n')
	if strings.TrimSpace(line) != expect {
		return "", fail("not confirmed; nothing done")
	}
	return expect, nil
}

// askYes asks y/N for a destructive operation that has no confirm field; elsewhere, --yes is needed.
func (a *App) askYes(c *cobra.Command, op spec.Op, values map[string]string, wsName string) error {
	if !a.atTerminal() {
		return usage("this cannot be undone: add --yes to %s", c.CommandPath())
	}
	what := strings.Join(op.Words, " ")
	if t := target(op, values, wsName); t != "" {
		what += " " + t
	}
	fmt.Fprintf(a.Err, "%s: this cannot be undone. Continue? [y/N] ", what)
	line, _ := bufio.NewReader(a.In).ReadString('\n')
	if l := strings.ToLower(strings.TrimSpace(line)); l != "y" && l != "yes" {
		return fail("not confirmed; nothing done")
	}
	return nil
}

func hasField(op spec.Op, name string) bool {
	for _, f := range op.Fields {
		if f.Name == name {
			return true
		}
	}
	return false
}

// workspaceSlug returns the short name of a workspace identifier, or the identifier when it is unknown.
func (a *App) workspaceSlug(ctx context.Context, id string) string {
	list, err := a.workspaces(ctx)
	if err != nil {
		return id
	}
	for _, w := range list {
		if fmt.Sprint(w["id"]) == id {
			return fmt.Sprint(w["slug"])
		}
	}
	return id
}

func isTerminal(f *os.File) bool { return term.IsTerminal(int(f.Fd())) }

func readFile(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(stdin, 64<<20))
	}
	return os.ReadFile(path)
}

// workspaceFor resolves the workspace of an operation: --workspace (identifier or slug), else the current one,
// else the only workspace of the session. A query filter is only set from an explicit --workspace.
func (a *App) workspaceFor(ctx context.Context, f spec.Field, explicit bool) (string, error) {
	if explicit {
		return a.resolveWorkspace(ctx, a.Workspace)
	}
	if f.In == "query" {
		return "", nil
	}
	if ws := a.Session.State.Workspace; ws != "" {
		return ws, nil
	}
	if c := a.sessionClaims(ctx); c != nil {
		if _, ws, ok := kubnidBlock(c); ok && len(ws) == 1 {
			for id := range ws {
				return id, nil
			}
		}
	}
	if f.In == "body" && !f.Required {
		return "", nil
	}
	return "", &ExitError{Code: ExitUsage, Msg: "no workspace chosen", Hint: "kubnid workspace use NAME, or --workspace NAME"}
}

// resolveWorkspace accepts an identifier or a slug, using the workspaces the session can see.
func (a *App) resolveWorkspace(ctx context.Context, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", usage("--workspace is empty")
	}
	list, err := a.workspaces(ctx)
	if err != nil {
		return v, nil // the service decides
	}
	for _, w := range list {
		if w["id"] == v || w["slug"] == v {
			return fmt.Sprint(w["id"]), nil
		}
	}
	return v, nil
}

func (a *App) workspaces(ctx context.Context) ([]map[string]any, error) {
	if a.wsList != nil {
		return a.wsList, nil
	}
	if a.Registry == nil {
		return nil, fmt.Errorf("no registry")
	}
	s, ok := a.Registry.Find("access")
	if !ok {
		return nil, fmt.Errorf("no access service")
	}
	r, err := a.call(ctx, s, false, http.MethodGet, "/v1/workspaces", nil, nil, "")
	if err != nil {
		return nil, err
	}
	var list []any
	switch t := r.JSON.(type) {
	case []any:
		list = t
	case map[string]any:
		list, _ = t["workspaces"].([]any)
	}
	out := make([]map[string]any, 0, len(list))
	for _, x := range list {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]["slug"]) < fmt.Sprint(out[j]["slug"]) })
	a.wsList = out
	return out, nil
}

func taskID(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	switch t := m["task"].(type) {
	case string:
		return t
	case map[string]any:
		if id, ok := t["id"].(string); ok {
			return id
		}
	}
	return ""
}

// waits: an operation that changes something, in a service that has a "task" command, may start a task worth
// waiting for. x-kubnid-mcp.wait_task is narrower (the MCP server waits inline only for short tasks).
func (a *App) waits(svc *registry.Service, op spec.Op) bool {
	return op.Method != http.MethodGet && a.taskPath(svc) != ""
}

// taskPath is the path of the service's "task" command, used to follow a task.
func (a *App) taskPath(svc *registry.Service) string {
	for _, op := range a.ops[svc.Name] {
		if len(op.Words) == 1 && op.Words[0] == "task" && op.Method == http.MethodGet && strings.Contains(op.Path, "{id}") {
			return op.Path
		}
	}
	return ""
}
