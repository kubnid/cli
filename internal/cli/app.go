// Package cli is the kubnid command line: session commands written by hand, every other command built at run time
// from the registry of access and the services' OpenAPI descriptions (spec kubnid-access, ACC-070 to ACC-072).
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/kubnid/cli/internal/auth"
	"github.com/kubnid/cli/internal/config"
	"github.com/kubnid/cli/internal/registry"
	"github.com/kubnid/cli/internal/spec"
)

// App is one run of the CLI.
type App struct {
	Version  string
	E        config.Endpoints
	Session  *auth.Session
	Reg      *registry.Client
	Registry *registry.Registry // nil when access cannot be reached and nothing is cached
	RegErr   error
	HTTP     *http.Client
	In       io.Reader
	Out      io.Writer
	Err      io.Writer

	JSON      bool   // --json
	Workspace string // --workspace

	ops    map[string][]spec.Op // operations per service
	wsList []map[string]any     // the session's workspaces, once read
}

// Main runs the CLI and returns the exit code.
func Main(args []string, version string) int {
	removeOldBinary()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	a, err := New(version, os.Stdin, os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return ExitFailure
	}
	return a.Run(ctx, args)
}

// New prepares a run: endpoints, session and the registry (from the cache when fresh).
func New(version string, in io.Reader, out, errw io.Writer) (*App, error) {
	e := config.Load()
	s, err := auth.Open(e, errw)
	if err != nil {
		return nil, err
	}
	a := &App{Version: version, E: e, Session: s, Reg: registry.New(e), HTTP: &http.Client{Timeout: 10 * time.Minute}, In: in, Out: out, Err: errw, ops: map[string][]spec.Op{}}
	return a, nil
}

// Run executes args.
func (a *App) Run(ctx context.Context, args []string) int {
	a.load(ctx, needsFresh(args))
	root := a.Root(ctx)
	if code, ok := a.passthrough(root, args); ok {
		return code
	}
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return ExitOK
	}
	code, msg, hint := codeOf(cobraError(err))
	fmt.Fprintln(a.Err, "error:", msg)
	if hint != "" {
		fmt.Fprintln(a.Err, "  ->", hint)
	}
	return code
}

// needsFresh: login and services revalidate the registry at once.
func needsFresh(args []string) bool {
	return len(args) > 0 && (args[0] == "login" || args[0] == "services")
}

// load reads the registry and the descriptions; failures leave the dynamic commands out, with a note.
func (a *App) load(ctx context.Context, force bool) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	r, err := a.Reg.Registry(ctx, force)
	if err != nil {
		a.RegErr = err
		return
	}
	a.Registry = r
	for i := range r.Services {
		s := &r.Services[i]
		raw, err := a.Reg.OpenAPI(ctx, s, force)
		if err != nil {
			fmt.Fprintf(a.Err, "warning: the commands of %s are unavailable: %v\n", s.Name, err)
			continue
		}
		ops, err := spec.Parse(raw)
		if err != nil {
			fmt.Fprintf(a.Err, "warning: the description of %s is unreadable: %v\n", s.Name, err)
			continue
		}
		a.ops[s.Name] = ops
	}
}

// cobraError turns cobra's own errors (unknown command, bad flag, wrong arguments) into usage errors.
func cobraError(err error) error {
	var ee *ExitError
	if errors.As(err, &ee) {
		return err
	}
	if errors.Is(err, auth.ErrSignedOut) || errors.Is(err, auth.ErrExpired) || errors.Is(err, auth.ErrAgentRefused) {
		return err
	}
	m := err.Error()
	for _, p := range []string{"unknown command", "unknown flag", "unknown shorthand", "accepts ", "requires ", "invalid argument", "flag needs", "required flag"} {
		if strings.Contains(m, p) {
			return &ExitError{Code: ExitUsage, Msg: m, Hint: "kubnid help"}
		}
	}
	return err
}

// Root builds the whole command tree.
func (a *App) Root(ctx context.Context) *cobra.Command {
	root := &cobra.Command{
		Use:               "kubnid",
		Short:             "The kubnid platform from your terminal",
		Long:              "kubnid: sign in once, then use every service of the platform you have rights on.\nCommands of the services come from their descriptions; run kubnid help --agent for an AI agent.",
		Version:           a.Version,
		SilenceErrors:     true,
		SilenceUsage:      true,
		CompletionOptions: cobra.CompletionOptions{HiddenDefaultCmd: true},
		PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
			a.noticeRegistry(cmd)
			return nil
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.PersistentFlags().BoolVar(&a.JSON, "json", false, "print the answer as JSON")
	root.PersistentFlags().StringVarP(&a.Workspace, "workspace", "w", "", "workspace (identifier or slug); default: the current one")
	root.SetFlagErrorFunc(func(c *cobra.Command, err error) error {
		return &ExitError{Code: ExitUsage, Msg: err.Error(), Hint: "kubnid " + strings.TrimPrefix(c.CommandPath(), "kubnid ") + " --help"}
	})
	root.AddGroup(&cobra.Group{ID: "session", Title: "Session:"}, &cobra.Group{ID: "platform", Title: "Platform:"}, &cobra.Group{ID: "services", Title: "Services:"})

	allowed := a.allowedFunc(ctx)
	if a.Registry != nil {
		for i := range a.Registry.Services {
			s := &a.Registry.Services[i]
			ops := a.ops[s.Name]
			if len(ops) == 0 {
				continue
			}
			parent := root
			if s.Name != "access" {
				parent = child(root, s.Name, "Commands of the "+s.Name+" service")
				parent.GroupID = "services"
			}
			for _, op := range ops {
				a.addOp(parent, s, op, allowed(s))
			}
			if s.Name == "access" {
				for _, c := range root.Commands() {
					if c.GroupID == "" {
						c.GroupID = "platform"
					}
				}
			}
		}
	}
	a.addSession(root)
	a.addWorkspaceUse(root)
	a.addUpdate(root)
	root.SetHelpCommand(a.helpCommand(root))
	describeGroups(root)
	return root
}

// groupTitles describe the groups of the platform's own commands; other groups list their commands.
var groupTitles = map[string]string{
	"kubnid workspace": "Workspaces: members, invitations, current workspace",
	"kubnid agent":     "Agents: accounts with a personal token, for scripts and AI agents",
	"kubnid access":    "Administration of the platform's access (administrators)",
}

func describeGroups(c *cobra.Command) {
	for _, sub := range c.Commands() {
		describeGroups(sub)
	}
	if c.Short != "" || !c.HasSubCommands() {
		return
	}
	if t, ok := groupTitles[c.CommandPath()]; ok {
		c.Short = t
		return
	}
	var names []string
	for _, sub := range c.Commands() {
		if !sub.Hidden {
			names = append(names, sub.Name())
		}
	}
	c.Short = strings.Join(names, ", ")
}

// child finds or creates the group command name under parent.
func child(parent *cobra.Command, name, short string) *cobra.Command {
	for _, c := range parent.Commands() {
		if c.Name() == name {
			return c
		}
	}
	c := &cobra.Command{Use: name, Short: short, Args: groupArgs, RunE: func(c *cobra.Command, _ []string) error { return c.Help() }}
	parent.AddCommand(c)
	return c
}

// groupArgs makes "kubnid instances nonsense" a usage error instead of silently printing help.
func groupArgs(cmd *cobra.Command, args []string) error {
	if len(args) > 0 {
		return &ExitError{Code: ExitUsage, Msg: fmt.Sprintf("unknown command %q for %q", args[0], cmd.CommandPath()), Hint: cmd.CommandPath() + " --help"}
	}
	return nil
}

// noticeRegistry says when the registry changed since sign-in (new service or permission), ACC-070.
func (a *App) noticeRegistry(cmd *cobra.Command) {
	if a.Registry == nil || !a.Session.SignedIn() || a.Session.State.Fingerprint == "" {
		return
	}
	if n := cmd.Name(); n == "login" || n == "logout" {
		return
	}
	if a.Registry.Fingerprint != "" && a.Registry.Fingerprint != a.Session.State.Fingerprint && a.Session.Kind() == "person" {
		fmt.Fprintln(a.Err, "note: the platform has new services or permissions since you signed in; run kubnid login to include them")
	}
}

// passthrough hands a command the binary does not know to the kubnid-ops plug-in (the administrators' commands,
// spec ACC-092), when it is installed.
func (a *App) passthrough(root *cobra.Command, args []string) (int, bool) {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return 0, false
	}
	if c, _, err := root.Find(args); err == nil && c != root {
		return 0, false
	}
	if args[0] == "help" || args[0] == "completion" || args[0] == "__complete" {
		return 0, false
	}
	bin, err := exec.LookPath("kubnid-ops")
	if err != nil {
		return 0, false
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = a.In, a.Out, a.Err
	if err := cmd.Run(); err != nil {
		var xe *exec.ExitError
		if errors.As(err, &xe) {
			return xe.ExitCode(), true
		}
		fmt.Fprintln(a.Err, "error:", err)
		return ExitFailure, true
	}
	return ExitOK, true
}
