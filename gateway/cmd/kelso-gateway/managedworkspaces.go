package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/removal"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// kelso-gateway admin managed-workspaces: what the operator does with the workspaces of managing apps (37 Lifecycle).

const managedWorkspacesUsage = `usage: kelso-gateway admin managed-workspaces <command> [flags]

  list     list the workspaces that apps run (--app, --state creating|active|suspended|deleting|deleted)
  show     show one (--workspace)
  suspend  end its use from the next check on (--workspace); its app can't resume it
  resume   lift that (--workspace); a suspension by the app itself stays
  delete   delete it (--workspace); it can be restored for 7 days, by you alone. With --without-grace --yes it can't be
  restore  take a deletion back while it can be restored, also the app's own (--workspace)
  limit    set how many users it may hold (--workspace, --users); 0 is the default, 1000. Who is there already stays
  clear-work
           let a user's work begin clean again (--workspace, --user: a usr_… id, or the app's own id for them). kelso forgets
           the work keys whose sessions ended more than a day ago, and what their agents have read with them: the app is told
           that such work is new. With --shared it clears instead what the user's own tokens have read, which every agent of
           an automated app starts with; that ends those tokens, and the agents' own taint stays`

var managedStates = []string{"creating", "active", managed.StateSuspended, "deleting", "deleted"}

type managedWorkspacesCommand struct {
	dir string
	run func(ctx context.Context, o managed.Operator, k *tokens.WorkKeeper, stdout io.Writer) error
}

func parseManagedWorkspaces(args []string, stderr io.Writer) (c managedWorkspacesCommand, err error) {
	fs := flag.NewFlagSet("admin managed-workspaces "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&c.dir, "state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	parse := func() error {
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		return nil
	}
	if args[0] == "list" {
		app := fs.String("app", "", "only this managing app's (app_…)")
		state := fs.String("state", "", "only those in this state")
		if err := parse(); err != nil {
			return c, err
		}
		if *app != "" && ids.Check(ids.PrefixApp, *app) != nil {
			return c, errors.New("--app must be an app id (app_…)")
		}
		if *state != "" && !slices.Contains(managedStates, *state) {
			return c, fmt.Errorf("--state must be one of %v", managedStates)
		}
		c.run = func(ctx context.Context, o managed.Operator, _ *tokens.WorkKeeper, stdout io.Writer) error {
			list, err := o.List(ctx, core.AppID(*app), *state)
			if err != nil {
				return err
			}
			return printManagedWorkspaces(stdout, list)
		}
		return c, nil
	}
	wsp := fs.String("workspace", "", "the workspace's id (wsp_…)")
	var do func(ctx context.Context, o managed.Operator, id core.WorkspaceID) (managed.Workspace, error)
	if args[0] == "clear-work" {
		user := fs.String("user", "", "whose work: a user id (usr_…), or the app's own id for them")
		shared := fs.Bool("shared", false, "what the user's own tokens have read, instead of their work keys")
		if err := parse(); err != nil {
			return c, err
		}
		if ids.Check(ids.PrefixWorkspace, *wsp) != nil {
			return c, errors.New("--workspace must be a workspace id (wsp_…)")
		}
		if *user == "" {
			return c, errors.New("--user must say whose work it is")
		}
		c.run = func(ctx context.Context, o managed.Operator, k *tokens.WorkKeeper, stdout io.Writer) error {
			return clearWork(ctx, o, k, core.WorkspaceID(*wsp), *user, *shared, stdout)
		}
		return c, nil
	}
	noGrace, yes, users := new(bool), new(bool), new(int)
	switch args[0] {
	case "show":
		do = func(ctx context.Context, o managed.Operator, id core.WorkspaceID) (managed.Workspace, error) {
			return o.Get(ctx, id)
		}
	case "suspend":
		do = func(ctx context.Context, o managed.Operator, id core.WorkspaceID) (managed.Workspace, error) {
			return o.Suspend(ctx, id)
		}
	case "resume":
		do = func(ctx context.Context, o managed.Operator, id core.WorkspaceID) (managed.Workspace, error) {
			return o.Resume(ctx, id)
		}
	case "restore":
		do = func(ctx context.Context, o managed.Operator, id core.WorkspaceID) (managed.Workspace, error) {
			return o.Restore(ctx, id)
		}
	case "limit":
		fs.IntVar(users, "users", -1, "how many users it may hold; 0 for the default")
		do = func(ctx context.Context, o managed.Operator, id core.WorkspaceID) (managed.Workspace, error) {
			return o.SetUsersLimit(ctx, id, *users)
		}
	case "delete":
		fs.BoolVar(noGrace, "without-grace", false, "nobody can restore it")
		fs.BoolVar(yes, "yes", false, "with --without-grace: yes, for good")
		do = func(ctx context.Context, o managed.Operator, id core.WorkspaceID) (managed.Workspace, error) {
			return o.Delete(ctx, id, *noGrace)
		}
	default:
		fmt.Fprintln(stderr, managedWorkspacesUsage)
		return c, fmt.Errorf("admin managed-workspaces: unknown command %q", args[0])
	}
	if err := parse(); err != nil {
		return c, err
	}
	if ids.Check(ids.PrefixWorkspace, *wsp) != nil {
		return c, errors.New("--workspace must be a workspace id (wsp_…)")
	}
	if *users < 0 {
		return c, errors.New("--users must say how many users the workspace may hold, or 0 for the default")
	}
	if *noGrace && !*yes {
		return c, errors.New("--without-grace deletes the workspace for good, and nobody can restore it: add --yes")
	}
	c.run = func(ctx context.Context, o managed.Operator, _ *tokens.WorkKeeper, stdout io.Writer) error {
		w, err := do(ctx, o, core.WorkspaceID(*wsp))
		if err != nil {
			return err
		}
		users := "" // only of one in use: of another there may be nothing left to ask
		if w.State == "active" || w.State == managed.StateSuspended {
			n, err := o.UsersLimit(ctx, w.ID)
			if err != nil {
				return err
			}
			if users = strconv.Itoa(n); n == 0 {
				users = fmt.Sprintf("%d (the default)", team.DefaultUsersPerWorkspace)
			}
		}
		return printManagedWorkspace(stdout, w, users)
	}
	return c, nil
}

func clearWork(ctx context.Context, o managed.Operator, k *tokens.WorkKeeper, wsp core.WorkspaceID, name string, shared bool, stdout io.Writer) error {
	if _, err := o.Get(ctx, wsp); err != nil {
		return err
	}
	user, err := k.User(ctx, wsp, name)
	if err != nil {
		return err
	}
	return o.ClearWork(ctx, wsp, user, shared, func() error {
		if shared {
			cleared, err := k.ClearShared(ctx, wsp, user)
			if err != nil {
				return err
			}
			if !cleared {
				_, err = fmt.Fprintf(stdout, "The own tokens of %s have read nothing that taints; nothing was changed.\n", user)
				return err
			}
			_, err = fmt.Fprintf(stdout, "The own tokens of %s begin clean again. The ones in use have ended. Agents keep what they took over: clear-work without --shared forgets that.\n", user)
			return err
		}
		done, err := k.ForgetKeys(ctx, wsp, user)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(stdout, "Forgotten work keys of %s: %d. Still remembered, because their sessions live or ended less than a day ago: %d.\n", user, done.Keys, done.Left)
		return err
	})
}

func cmdManagedWorkspaces(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, managedWorkspacesUsage)
		if len(args) == 0 {
			return errors.New("admin managed-workspaces: a command is required")
		}
		return nil
	}
	c, err := parseManagedWorkspaces(args, stderr)
	if err != nil {
		return err
	}
	h, err := openHost(ctx, c.dir)
	if err != nil {
		return err
	}
	defer h.close()
	idn, err := identityFromEnv(ctx, h.db)
	if err != nil {
		return err
	}
	defer idn.Close()
	log := slog.New(slog.NewTextHandler(stderr, nil))
	reg, err := managed.New(managed.Config{Identity: idn, Home: h.cfg.Workspace, Log: log})
	if err != nil {
		return err
	}
	// Approvals, drafts, broker pools and browser workers have their services in the running gateway only. Its job finds the order and does that part.
	rem, err := removal.New(removal.Config{Home: h.cfg.Workspace, Store: h.db, Identity: idn, Audit: h.alog, Pins: h.pins, Keys: h.km,
		EndStore: func(context.Context, core.WorkspaceID) (bool, error) {
			return false, errors.New("only the running gateway has a workspace's store removed")
		},
		DeleteProfiles: func(context.Context, core.WorkspaceID, string, int64) (int, error) {
			return 0, errors.New("only the running gateway gives orders to browser workers")
		},
		Withdraw: func(_ context.Context, _ core.WorkspaceID, waiting []string) error {
			if len(waiting) == 0 {
				return nil
			}
			return kelso.New(problem.CheckUnavailable, "the running gateway cancels its open approvals first; try again in a minute")
		},
		Drafts: func(context.Context, core.WorkspaceID, bool) (int, error) {
			return 0, errors.New("only the running gateway ends drafts")
		},
		Wake: func() {}, Log: log})
	if err != nil {
		return err
	}
	work, err := tokens.NewWorkKeeper(tokens.WorkConfig{Store: h.db, Audit: h.alog, Log: log})
	if err != nil {
		return err
	}
	if err := c.run(ctx, managed.NewWorkspaces(reg, h.db, provisionKeys(h.km), nil, rem).Operator(), work, stdout); err != nil {
		return err
	}
	return deliverAudit(ctx, h, idn, stderr)
}

// managedState is a workspace's state with who brought it there.
func managedState(w managed.Workspace) string {
	switch by := w.SuspendedBy + w.DeletedBy; by { // never both
	case "by_app":
		return w.State + " by its app"
	case "by_operator":
		return w.State + " by the operator"
	}
	return w.State
}

func printManagedWorkspaces(stdout io.Writer, list []managed.Workspace) error {
	if len(list) == 0 {
		_, err := fmt.Fprintln(stdout, "No workspaces.")
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tAPP\tEXTERNAL ID\tSTATE\tCAN BE RESTORED\tBROKER POOL\tCREATED")
	for _, w := range list {
		pool := "-"
		if w.Store != nil {
			pool = string(w.Store.Pool)
		}
		restore := "-"
		if w.State == "deleting" {
			restore = "no more"
			if w.RestorableUntil != nil {
				restore = "until " + w.RestorableUntil.UTC().Format(time.RFC3339)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", w.ID, w.App, safeText(w.ExternalID), managedState(w), restore, pool, w.Created.UTC().Format(time.RFC3339))
	}
	return tw.Flush()
}

func printManagedWorkspace(stdout io.Writer, w managed.Workspace, users string) error {
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	lines := [][2]string{{"id", string(w.ID)}, {"app", string(w.App)}, {"external_id", safeText(w.ExternalID)}, {"state", managedState(w)},
		{"created", w.Created.UTC().Format(time.RFC3339)},
		{"policy", fmt.Sprintf("read %s, write %s, outward %s, high_risk %s", w.Policy.Read, w.Policy.Write, w.Policy.Outward, w.Policy.HighRisk)}}
	if w.Store != nil {
		lines = append(lines, [2]string{"broker pool", string(w.Store.Pool)})
	}
	if users != "" {
		lines = append(lines, [2]string{"users at most", users})
	}
	if why := w.Waits(); why != "" {
		lines = append(lines, [2]string{"waits", why})
	}
	if w.Delayed {
		lines = append(lines, [2]string{"delayed", "it isn't ready yet; the gateway goes on trying"})
	}
	if w.State == "deleting" {
		until := "no more"
		if w.RestorableUntil != nil {
			until = "until " + w.RestorableUntil.UTC().Format(time.RFC3339)
		}
		lines = append(lines, [2]string{"can be restored", until})
	}
	if w.Credentials != "" {
		lines = append(lines, [2]string{"credentials", strings.ReplaceAll(w.Credentials, "_", " ")})
	}
	if w.Scheduled.Count > 0 {
		lines = append(lines, [2]string{"scheduled items left", strconv.Itoa(w.Scheduled.Count) + "; the home workspace's log names them"})
	}
	if w.RowsRemoved != nil {
		lines = append(lines, [2]string{"rows removed", w.RowsRemoved.UTC().Format(time.RFC3339)})
	}
	for _, l := range lines {
		fmt.Fprintf(tw, "%s\t%s\n", l[0], l[1])
	}
	return tw.Flush()
}
