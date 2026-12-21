package cli

import (
	"context"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"go.yaml.in/yaml/v3"

	"github.com/kubnid/cli/internal/spec"
)

// helpCommand replaces cobra's help: "kubnid help --agent" prints the dense context for AI agents (ACC-072),
// built from the registry, the descriptions and the session's effective permissions.
func (a *App) helpCommand(root *cobra.Command) *cobra.Command {
	var agent bool
	h := &cobra.Command{
		Use:   "help [COMMAND]",
		Short: "Help about a command; --agent prints the context for an AI agent",
		RunE: func(c *cobra.Command, args []string) error {
			if agent {
				return a.agentHelp(c.Context(), root)
			}
			target, _, err := root.Find(args)
			if err != nil || target == nil {
				return usage("unknown command %q", strings.Join(args, " "))
			}
			return target.Help()
		},
	}
	h.Flags().BoolVar(&agent, "agent", false, "print the context for an AI agent (YAML)")
	return h
}

type agentCommand struct {
	Run         string   `yaml:"run"`
	Does        string   `yaml:"does"`
	Permission  string   `yaml:"permission,omitempty"`
	Allowed     *bool    `yaml:"allowed,omitempty"`
	Destructive bool     `yaml:"destructive,omitempty"`
	Waits       bool     `yaml:"wait,omitempty"`
	Flags       []string `yaml:"flags,omitempty"`
}

type agentService struct {
	Name     string         `yaml:"name"`
	URL      string         `yaml:"url"`
	Commands []agentCommand `yaml:"commands"`
}

type agentDoc struct {
	KubnidCLI string         `yaml:"kubnid_cli"`
	Session   map[string]any `yaml:"session"`
	Rules     []string       `yaml:"rules"`
	ExitCodes map[int]string `yaml:"exit_codes"`
	Services  []agentService `yaml:"services"`
}

func (a *App) agentHelp(ctx context.Context, root *cobra.Command) error {
	doc := agentDoc{
		KubnidCLI: a.Version,
		Rules: []string{
			"Add --json to any command for a machine-readable answer; parse it rather than the tables.",
			"Arguments after -- go to the service untouched (kubnid instances exec NAME -- plugin list).",
			"--workspace NAME (identifier or slug) on any command; default: the current workspace (kubnid workspace use NAME), or the only one.",
			"Destructive commands need --confirm with the name of what they destroy, or --yes; never confirm without the person's go-ahead.",
			"exec prints the tool's output and exits 1 when the tool fails; files read prints the file itself (redirect it to save it).",
			"A refusal (exit 4) names the missing permission or role: tell the person, do not retry. Exit 3: run kubnid login (a person) or check KUBNID_TOKEN (an agent).",
			"allowed: false marks a command your session cannot run in any workspace; the service decides anyway.",
			"Never print, store or pass on tokens; the CLI keeps the session in the system keyring.",
		},
		ExitCodes: map[int]string{0: "success", 1: "error", 2: "bad usage", 3: "not signed in", 4: "refused", 5: "not found"},
	}
	doc.Session = map[string]any{"signed_in": a.Session.SignedIn()}
	if a.Session.SignedIn() {
		doc.Session["kind"] = a.Session.Kind()
		if a.Session.State.Subject != "" {
			doc.Session["subject"] = a.Session.State.Subject
		}
		if a.Session.State.Workspace != "" {
			doc.Session["current_workspace"] = a.Session.State.Workspace
		}
	}
	claims := a.sessionClaims(ctx)
	if claims != nil {
		if platform, ws, ok := kubnidBlock(claims); ok {
			if len(platform) > 0 {
				doc.Session["platform_roles"] = platform
			}
			doc.Session["workspaces"] = ws
		}
	}
	if a.Registry == nil {
		doc.Rules = append(doc.Rules, "The registry of services could not be read: only login, logout and update work now.")
	} else {
		allowed := a.allowedFunc(ctx)
		for i := range a.Registry.Services {
			s := &a.Registry.Services[i]
			origin, _ := s.Origin()
			as := agentService{Name: s.Name, URL: origin}
			can := allowed(s)
			prefix := "kubnid "
			if s.Name != "access" {
				prefix += s.Name + " "
			}
			for _, op := range a.ops[s.Name] {
				ac := agentCommand{Run: prefix + runLine(op), Does: op.Summary, Destructive: op.Destructive, Waits: a.waits(s, op)}
				if !op.Public && op.Permission != "" && op.Permission != "*" {
					ac.Permission = op.Permission
					if claims != nil {
						v := can(op.Permission)
						ac.Allowed = &v
					}
				}
				for _, f := range op.Fields {
					if f.In == "path" || f.Workspace || (op.Rest() != nil && f.Name == op.Rest().Name) {
						continue
					}
					flag := "--" + flagName(f)
					if f.Type != "boolean" {
						flag += " " + strings.ToUpper(f.Name)
					}
					if f.Required {
						flag += " (required)"
					}
					ac.Flags = append(ac.Flags, flag)
				}
				if op.BodyType != "" && op.BodyType != "application/json" {
					ac.Flags = append(ac.Flags, "--body-file PATH (required, "+op.BodyType+")")
				}
				if ac.Waits {
					ac.Flags = append(ac.Flags, "--wait")
				}
				if op.Destructive && !hasField(op, "confirm") {
					ac.Flags = append(ac.Flags, "--yes (required: only once the person agreed)")
				}
				as.Commands = append(as.Commands, ac)
			}
			doc.Services = append(doc.Services, as)
		}
		sort.SliceStable(doc.Services, func(i, j int) bool { return doc.Services[i].Name == "access" && doc.Services[j].Name != "access" })
	}
	enc := yaml.NewEncoder(a.Out)
	enc.SetIndent(2)
	defer enc.Close()
	return enc.Encode(doc)
}

func runLine(op spec.Op) string {
	parts := append([]string{}, op.Words...)
	for _, p := range op.Positionals() {
		parts = append(parts, strings.ToUpper(p.Name))
	}
	if r := op.Rest(); r != nil {
		parts = append(parts, "-- "+strings.ToUpper(r.Name)+"...")
	}
	return strings.Join(parts, " ")
}
