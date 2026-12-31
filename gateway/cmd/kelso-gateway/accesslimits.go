package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/termout"
)

const accessLimitsUsage = `usage: kelso-gateway admin access-limits show|apply [--yes] [--json]

When an access (a sign-in, a connected app, an agent's own login) ends by itself. The gateway's settings say it:
  KELSO_ACCESS_IDLE_DEFAULT  without use, unless its person chose to keep it (30d; "never" for no end)
  KELSO_ACCESS_IDLE_MAX      without use, whatever its person chose (not set: no such limit)
  KELSO_ACCESS_AGE_MAX       after it was given, used or not (not set: no such limit)
each in days (90d) or as a duration (36h), at least a day. A looser one holds when the gateway starts. A stricter one
waits for this command, since an access that has ended doesn't come back.

  show   the limits that hold, those that wait, and how many accesses these would end now
  apply  make those that wait hold, after a question (--yes: without one)`

// accessLimitsFromEnv reads the three settings.
func accessLimitsFromEnv() (tokens.AccessLimits, error) {
	l := tokens.DefaultAccessLimits
	for name, to := range map[string]*int32{"KELSO_ACCESS_IDLE_DEFAULT": &l.IdleDefault, "KELSO_ACCESS_IDLE_MAX": &l.IdleMax,
		"KELSO_ACCESS_AGE_MAX": &l.AgeMax} {
		v := env(name, "")
		if v == "" {
			continue
		}
		n, err := tokens.ParseAccessLimit(v)
		if err != nil {
			return l, fmt.Errorf("%s %q: %w", name, v, err)
		}
		*to = n
	}
	return l, nil
}

// askAccessLimits tells every workspace the limits this gateway was started with, and each that is made while it runs. One that
// can't be told keeps those it has.
func (g *gateway) askAccessLimits(ctx context.Context, home core.WorkspaceID, a *tokens.AccessLimiter, want tokens.AccessLimits) error {
	g.st.OnNewWorkspace(func(ctx context.Context, _ *store.Queries, wsp core.WorkspaceID) error {
		_, err := a.Ask(ctx, wsp, want)
		return err
	})
	wsps, err := g.idn.Workspaces(ctx)
	if err != nil {
		return fmt.Errorf("list the workspaces: %w", err)
	}
	if !slices.Contains(wsps, home) {
		wsps = append(wsps, home)
	}
	waiting := 0
	for _, wsp := range wsps {
		if ok, err := g.st.WorkspaceExists(ctx, wsp); err == nil && !ok {
			continue // being made, or gone
		}
		s, err := a.Ask(ctx, wsp, want)
		switch {
		case err != nil:
			g.log.Error("the limits of accesses could not be set; the old ones hold", "workspace", string(wsp), "err", err)
		case s.Waits():
			waiting++
		}
	}
	if waiting > 0 {
		g.log.Warn("a stricter limit for accesses waits; kelso-gateway admin access-limits apply shows how many it would end, and applies it",
			"asked", want.String(), "workspaces", waiting)
	}
	return nil
}

type workspaceLimits struct {
	Workspace core.WorkspaceID    `json:"workspace"`
	Holds     tokens.AccessLimits `json:"holds"`
	Asked     tokens.AccessLimits `json:"asked"`
	Ends      int64               `json:"ends"` // accesses that apply would end; after apply, those it ended
}

func cmdAccessLimits(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] != "show" && args[0] != "apply" {
		_, _ = fmt.Fprintln(stderr, accessLimitsUsage)
		return errors.New("admin access-limits: show or apply")
	}
	verb := args[0]
	fs := flag.NewFlagSet("admin access-limits "+verb, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	asJSON := fs.Bool("json", false, "print JSON")
	yes := fs.Bool("yes", false, "apply: don't ask")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("admin access-limits %s: unexpected argument %q", verb, fs.Arg(0))
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	wsps, err := workspaceFlags{one: new(string), all: ptr(true)}.resolve(ctx, h)
	if err != nil {
		return err
	}
	a := tokens.NewAccessLimiter(h.db, h.alog, time.Now)
	var all, wait []workspaceLimits
	for _, wsp := range wsps {
		if ok, err := h.db.WorkspaceExists(ctx, wsp); err != nil {
			return err
		} else if !ok {
			continue
		}
		s, err := a.Show(ctx, wsp)
		if err != nil {
			return fmt.Errorf("workspace %s: %w", wsp, err)
		}
		l := workspaceLimits{Workspace: wsp, Holds: s.Holds, Asked: s.Asked, Ends: s.Ends}
		all = append(all, l)
		if s.Waits() {
			wait = append(wait, l)
		}
	}
	info := stdout
	if *asJSON {
		info = stderr
	}
	if verb == "show" && *asJSON {
		return printJSON(stdout, all)
	}
	if err := printAccessLimits(info, all); err != nil || verb == "show" {
		return err
	}
	if len(wait) == 0 {
		_, err := fmt.Fprintln(info, "Nothing waits.")
		return err
	}
	if !*yes {
		if !isTerminal(stdin) {
			return errors.New("access-limits apply: an access that ends doesn't come back; pass --yes to apply")
		}
		_, _ = fmt.Fprint(info, "Type yes to apply them: ")
		sc := bufio.NewScanner(io.LimitReader(stdin, 4096))
		if !sc.Scan() || strings.TrimSpace(sc.Text()) != "yes" {
			return errors.New("access-limits apply: not applied")
		}
	}
	var ended int64
	for i, l := range wait {
		s, err := a.Apply(ctx, l.Workspace, l.Asked)
		if err != nil {
			return fmt.Errorf("workspace %s: %w (applied before that: %d of %d workspaces)", l.Workspace, err, i, len(wait))
		}
		wait[i].Holds, wait[i].Ends = s.Holds, s.Ends
		ended += s.Ends
	}
	if *asJSON {
		return printJSON(stdout, wait)
	}
	_, err = fmt.Fprintf(stdout, "Applied. %s ended.\n", accesses(ended))
	return err
}

func ptr[T any](v T) *T { return &v }

func accesses(n int64) string {
	if n == 1 {
		return "1 access"
	}
	return fmt.Sprintf("%d accesses", n)
}

func printAccessLimits(w io.Writer, all []workspaceLimits) error {
	p := termout.New(w)
	for _, l := range all {
		p.Section("Workspace " + string(l.Workspace))
		p.Note("An access ends: %s.", l.Holds)
		if l.Holds != l.Asked {
			p.Note("Waiting: %s. It would end %s now.", l.Asked, accesses(l.Ends))
		}
	}
	return p.Err()
}
