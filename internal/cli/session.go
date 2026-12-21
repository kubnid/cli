package cli

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/kubnid/cli/internal/auth"
)

func claimsOf(tok string) (map[string]any, error) { return auth.Claims(tok) }

// loginRequest asks for every resource of the registry and the union of their permissions (ACC-070).
func (a *App) loginRequest() (auth.Request, error) {
	if a.Registry == nil {
		return auth.Request{}, fail("cannot read the registry of services: %v", a.RegErr)
	}
	var req auth.Request
	scopes := map[string]bool{}
	for _, s := range a.Registry.Services {
		req.Resources = append(req.Resources, s.Resource)
		for p := range s.Permissions {
			scopes[p] = true
		}
	}
	for p := range scopes {
		req.Scopes = append(req.Scopes, p)
	}
	sort.Strings(req.Scopes)
	req.Fingerprint = a.Registry.Fingerprint
	return req, nil
}

func (a *App) addSession(root *cobra.Command) {
	var device, withToken, noBrowser bool
	login := &cobra.Command{
		Use:     "login",
		Short:   "Sign in (browser, --device for a machine without one, --with-token for an agent)",
		GroupID: "session",
		Long: `Sign in to kubnid.

  kubnid login                 opens your browser (Google, GitHub or e-mail)
  kubnid login --device        prints a code to enter on another device
  kubnid login --with-token    an agent: reads its personal access token on standard input

The session is kept in the system keyring and lasts while it is used (30 days of inactivity at most).
For CI, set KUBNID_TOKEN to an agent's token instead: nothing is stored.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			ctx := c.Context()
			if device && withToken {
				return usage("--device and --with-token do not go together")
			}
			if withToken {
				if a.Registry == nil {
					return fail("cannot read the registry of services: %v", a.RegErr)
				}
				s, ok := a.Registry.Find("access")
				if !ok {
					return fail("the registry has no access service")
				}
				if f, ok := a.In.(*os.File); ok && isTerminal(f) {
					fmt.Fprint(a.Err, "Paste the agent token, then press Enter: ")
				}
				pat, err := readLine(a.In)
				if err != nil {
					return err
				}
				if err := a.Session.LoginToken(ctx, pat, s.Resource, permissionNames(s), a.Registry.Fingerprint); err != nil {
					return err
				}
				fmt.Fprintf(a.Err, "Signed in as the agent %s.\n", a.Session.State.Subject)
				return nil
			}
			req, err := a.loginRequest()
			if err != nil {
				return err
			}
			if device {
				err = a.Session.LoginDevice(ctx, req, a.Err)
			} else {
				err = a.Session.LoginBrowser(ctx, req, auth.Browser{Open: !noBrowser, Out: a.Err})
			}
			if err != nil {
				return err
			}
			who := a.Session.State.Name
			if who == "" {
				who = a.Session.State.Subject
			}
			fmt.Fprintf(a.Err, "Signed in as %s (session in the %s).\n", who, a.Session.Store.Kind())
			return nil
		},
	}
	login.Flags().BoolVar(&device, "device", false, "device flow: sign in from another device")
	login.Flags().BoolVar(&withToken, "with-token", false, "an agent: read its personal access token on standard input")
	login.Flags().BoolVar(&noBrowser, "no-browser", false, "print the address instead of opening the browser")
	root.AddCommand(login)

	root.AddCommand(&cobra.Command{
		Use:     "logout",
		Short:   "Sign out: revoke the session at Logto and erase it from this machine",
		GroupID: "session",
		Args:    cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if !a.Session.SignedIn() && a.Session.State.Kind == "" {
				fmt.Fprintln(a.Err, "Not signed in.")
				return nil
			}
			if a.Session.Kind() == "agent" && a.Session.State.Kind == "" {
				return usage("the session comes from KUBNID_TOKEN: unset it")
			}
			kind := a.Session.State.Kind
			revoked, err := a.Session.Logout(c.Context())
			if err != nil {
				return err
			}
			switch {
			case revoked:
				fmt.Fprintln(a.Err, "Signed out: the session is revoked and erased from this machine.")
			case kind == "agent":
				fmt.Fprintln(a.Err, "Signed out: the agent token is erased from this machine (its owner revokes it with kubnid agent revoke).")
			default:
				fmt.Fprintln(a.Err, "Signed out.")
			}
			return nil
		},
	})
}

func readLine(r io.Reader) (string, error) {
	var b strings.Builder
	buf := make([]byte, 1)
	for b.Len() < 4096 {
		n, err := r.Read(buf)
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			b.WriteByte(buf[0])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
	}
	return strings.TrimSpace(b.String()), nil
}

// addWorkspaceUse adds "workspace use", which only changes the local state.
func (a *App) addWorkspaceUse(root *cobra.Command) {
	ws := child(root, "workspace", "Workspaces: members, invitations, current workspace")
	if ws.GroupID == "" {
		ws.GroupID = "platform"
	}
	ws.AddCommand(&cobra.Command{
		Use:   "use [NAME]",
		Short: "Choose the current workspace (identifier or slug); without NAME, show it",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			if len(args) == 0 {
				if a.Session.State.Workspace == "" {
					fmt.Fprintln(a.Out, "No current workspace.")
				} else {
					fmt.Fprintln(a.Out, a.Session.State.Workspace)
				}
				return nil
			}
			list, err := a.workspaces(c.Context())
			if err != nil {
				return err
			}
			for _, w := range list {
				if w["id"] == args[0] || w["slug"] == args[0] {
					id := fmt.Sprint(w["id"])
					if err := a.Session.SetWorkspace(id); err != nil {
						return err
					}
					fmt.Fprintf(a.Err, "Current workspace: %v (%s).\n", w["slug"], id)
					return nil
				}
			}
			return &ExitError{Code: ExitNotFound, Msg: fmt.Sprintf("no workspace %q among yours", args[0]), Hint: "kubnid workspace list"}
		},
	})
}
