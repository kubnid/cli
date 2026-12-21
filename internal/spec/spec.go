// Package spec reads the subset of OpenAPI 3.1 that kubnid services publish (spec kubnid-access, ACC-032) and turns
// each operation into a command model: words from x-kubnid-cli, positional arguments from path parameters, flags
// from query parameters and from the JSON body's properties.
package spec

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Field is one input of an operation: a path or query parameter, or a property of the JSON body.
type Field struct {
	Name        string
	In          string // "path", "query" or "body"
	Type        string // string, integer, number, boolean, array, object
	ItemType    string // for arrays
	Enum        []string
	Required    bool
	Description string
	// Base64 marks a string the service takes in base64 (JSON Schema contentEncoding): the flag also takes @PATH.
	Base64 bool
	// Workspace marks the input that holds a workspace identifier: filled from --workspace or the current one.
	Workspace bool
}

// Print names the answer field a command prints as is: the output of a command, the content of a file.
type Print struct {
	Field  string `json:"field"`
	Base64 bool   `json:"base64"`
}

// Op is one operation, ready to become a command.
type Op struct {
	ID          string
	Method      string
	Path        string
	Words       []string // x-kubnid-cli split on spaces, e.g. ["workspace", "list"]
	Aliases     []string // other last words (x-kubnid-cli-aliases)
	Summary     string
	Permission  string // "" when public, "*" when any valid token
	Public      bool
	Destructive bool
	WaitTask    bool   // x-kubnid-mcp.wait_task: the answer names a task worth waiting for
	Print       *Print // x-kubnid-cli-print: an answer field printed as is (outside --json)
	ExitField   string // x-kubnid-cli-exit: an answer field whose non-zero value makes the command exit 1
	BodyType    string // "", "application/json" or another media type (sent from --body-file)
	Fields      []Field
}

// Positionals are the path parameters other than a workspace identifier, in path order.
func (o *Op) Positionals() []Field {
	var out []Field
	for _, f := range o.Fields {
		if f.In == "path" && !f.Workspace {
			out = append(out, f)
		}
	}
	return out
}

// Rest is the body field that takes the arguments after "--": a required array of strings (argv of exec).
func (o *Op) Rest() *Field {
	for i := range o.Fields {
		f := &o.Fields[i]
		if f.In == "body" && f.Type == "array" && f.ItemType == "string" && f.Required {
			return f
		}
	}
	return nil
}

// Use is the usage line: words, positionals, then [-- ARGS] when it takes the rest.
func (o *Op) Use() string {
	parts := []string{o.Words[len(o.Words)-1]}
	for _, p := range o.Positionals() {
		parts = append(parts, strings.ToUpper(p.Name))
	}
	if r := o.Rest(); r != nil {
		parts = append(parts, "-- "+strings.ToUpper(r.Name)+"...")
	}
	return strings.Join(parts, " ")
}

type document struct {
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

type operation struct {
	OperationID string                `json:"operationId"`
	Summary     string                `json:"summary"`
	Description string                `json:"description"`
	Security    []map[string][]string `json:"security"`
	Parameters  []parameter           `json:"parameters"`
	RequestBody *struct {
		Required bool                       `json:"required"`
		Content  map[string]json.RawMessage `json:"content"`
	} `json:"requestBody"`
	CLI         string   `json:"x-kubnid-cli"`
	Aliases     []string `json:"x-kubnid-cli-aliases"`
	Workspace   string   `json:"x-kubnid-workspace"`
	Destructive bool     `json:"x-kubnid-destructive"`
	Print       *Print   `json:"x-kubnid-cli-print"`
	Exit        string   `json:"x-kubnid-cli-exit"`
	MCP         *struct {
		WaitTask bool `json:"wait_task"`
	} `json:"x-kubnid-mcp"`
}

type parameter struct {
	Name        string  `json:"name"`
	In          string  `json:"in"`
	Required    bool    `json:"required"`
	Description string  `json:"description"`
	Schema      *schema `json:"schema"`
}

type schema struct {
	Type        any                `json:"type"`
	Description string             `json:"description"`
	Enum        []any              `json:"enum"`
	Items       *schema            `json:"items"`
	Properties  map[string]*schema `json:"properties"`
	Required    []string           `json:"required"`
	Encoding    string             `json:"contentEncoding"`
}

func (s *schema) typ() string {
	if s == nil {
		return "string"
	}
	switch t := s.Type.(type) {
	case string:
		return t
	case []any: // ["string", "null"]
		for _, v := range t {
			if str, ok := v.(string); ok && str != "null" {
				return str
			}
		}
	}
	if s.Properties != nil {
		return "object"
	}
	return "string"
}

func enumOf(s *schema) []string {
	if s == nil {
		return nil
	}
	out := make([]string, 0, len(s.Enum))
	for _, v := range s.Enum {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

var wordRe = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// Parse returns the operations that carry x-kubnid-cli, sorted by command words.
func Parse(raw []byte) ([]Op, error) {
	var doc document
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("not an OpenAPI document: %v", err)
	}
	var ops []Op
	for path, methods := range doc.Paths {
		for method, rawOp := range methods {
			m := strings.ToUpper(method)
			switch m {
			case "GET", "POST", "PUT", "PATCH", "DELETE":
			default:
				continue
			}
			var o operation
			if err := json.Unmarshal(rawOp, &o); err != nil {
				return nil, fmt.Errorf("%s %s: %v", m, path, err)
			}
			words := strings.Fields(o.CLI)
			if len(words) == 0 {
				continue
			}
			ok := true
			for _, w := range words {
				ok = ok && wordRe.MatchString(w)
			}
			if !ok {
				continue
			}
			op := Op{ID: o.OperationID, Method: m, Path: path, Words: words, Summary: firstLine(o.Summary, o.Description), Destructive: o.Destructive, WaitTask: o.MCP != nil && o.MCP.WaitTask, Print: o.Print, ExitField: o.Exit}
			for _, a := range o.Aliases {
				if wordRe.MatchString(a) {
					op.Aliases = append(op.Aliases, a)
				}
			}
			op.Public = o.Security != nil && len(o.Security) == 0
			for _, req := range o.Security {
				for _, scopes := range req {
					if len(scopes) > 0 {
						op.Permission = scopes[0]
					} else if op.Permission == "" {
						op.Permission = "*"
					}
				}
			}
			for _, p := range o.Parameters {
				if p.In != "path" && p.In != "query" {
					continue
				}
				f := Field{Name: p.Name, In: p.In, Type: p.Schema.typ(), Enum: enumOf(p.Schema), Required: p.Required || p.In == "path", Description: firstLine(p.Description, descOf(p.Schema))}
				if p.Schema != nil && p.Schema.Items != nil {
					f.ItemType = p.Schema.Items.typ()
				}
				f.Workspace = isWorkspace(path, p.Name, p.In)
				op.Fields = append(op.Fields, f)
			}
			if o.RequestBody != nil {
				if rawSchema, ok := o.RequestBody.Content["application/json"]; ok {
					op.BodyType = "application/json"
					var mt struct {
						Schema *schema `json:"schema"`
					}
					_ = json.Unmarshal(rawSchema, &mt)
					if mt.Schema != nil {
						req := map[string]bool{}
						for _, r := range mt.Schema.Required {
							req[r] = true
						}
						names := make([]string, 0, len(mt.Schema.Properties))
						for n := range mt.Schema.Properties {
							names = append(names, n)
						}
						sort.Strings(names)
						for _, n := range names {
							ps := mt.Schema.Properties[n]
							f := Field{Name: n, In: "body", Type: ps.typ(), Enum: enumOf(ps), Required: req[n], Description: descOf(ps), Base64: ps.Encoding == "base64"}
							if ps.Items != nil {
								f.ItemType = ps.Items.typ()
							}
							f.Workspace = n == "workspace" && o.Workspace == "workspace"
							op.Fields = append(op.Fields, f)
						}
					}
				} else {
					for ct := range o.RequestBody.Content {
						op.BodyType = ct
						break
					}
				}
			}
			// Path parameters in path order.
			sortFields(&op, path)
			ops = append(ops, op)
		}
	}
	sort.Slice(ops, func(i, j int) bool { return strings.Join(ops[i].Words, " ") < strings.Join(ops[j].Words, " ") })
	return ops, nil
}

func descOf(s *schema) string {
	if s == nil {
		return ""
	}
	return s.Description
}

// isWorkspace: the input that holds a workspace identifier. x-kubnid-workspace alone is not enough: it may name a
// resource of the workspace (an instance name, for instance), which stays a positional argument.
func isWorkspace(path, name, in string) bool {
	if name == "workspace" {
		return true
	}
	if in == "path" {
		return strings.Contains(path, "/workspaces/{"+name+"}")
	}
	return false
}

func sortFields(op *Op, path string) {
	pos := func(f Field) int {
		if f.In != "path" {
			return 1 << 20
		}
		if i := strings.Index(path, "{"+f.Name+"}"); i >= 0 {
			return i
		}
		return 1 << 19
	}
	sort.SliceStable(op.Fields, func(i, j int) bool { return pos(op.Fields[i]) < pos(op.Fields[j]) })
}

func firstLine(parts ...string) string {
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			if i := strings.IndexByte(p, '\n'); i > 0 {
				p = p[:i]
			}
			return p
		}
	}
	return ""
}
