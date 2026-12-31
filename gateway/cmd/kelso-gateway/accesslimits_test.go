package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// The host's command shows the limits and what waits, and applies nothing without a yes: an access that has ended doesn't come back.
func TestAccessLimitsCommand(t *testing.T) {
	db := testkit.NewDB(t, migrations.FS)
	t.Setenv("KELSO_DATABASE_URL", db.AppDSN)
	t.Setenv("KELSO_IDENTITY_DATABASE_URL", db.IdentityDSN)
	t.Setenv("KELSO_STATE_DIR", filepath.Join(t.TempDir(), "state"))
	initJSON(t, "--origin", "https://gw.test", "--owner-handle", "alice")
	if out := cli(t, "admin", "access-limits", "show"); !strings.Contains(out, "without use 30d, at most without use never, at most in all never") ||
		strings.Contains(out, "Waiting") {
		t.Errorf("at first:\n%s", out)
	}
	if out := cli(t, "admin", "access-limits", "apply"); !strings.Contains(out, "Nothing waits") {
		t.Errorf("nothing to apply:\n%s", out)
	}
	storetest.AskAccessLimits(t, db, 86400)
	const waits = "Waiting: without use 1d, at most without use never, at most in all never. It would end 0 accesses now."
	if out := cli(t, "admin", "access-limits", "show"); !strings.Contains(strings.Join(strings.Fields(out), " "), waits) {
		t.Errorf("one waits:\n%s", out)
	}
	ask := func(answer io.Reader) error {
		return cmdAccessLimits(context.Background(), []string{"apply"}, answer, io.Discard, io.Discard)
	}
	if err := ask(strings.NewReader("yes\n")); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Errorf("applied without a terminal: %v", err)
	}
	if out := cli(t, "admin", "access-limits", "show"); !strings.Contains(out, "Waiting") {
		t.Errorf("applied without a yes:\n%s", out)
	}
	var out bytes.Buffer
	if err := cmdAccessLimits(context.Background(), []string{"apply", "--yes"}, strings.NewReader(""), &out, io.Discard); err != nil || !strings.Contains(out.String(), "Applied. 0 accesses ended.") {
		t.Errorf("applied: %v\n%s", err, out.String())
	}
	if out := cli(t, "admin", "access-limits", "show"); strings.Contains(out, "Waiting") || !strings.Contains(out, "without use 1d") {
		t.Errorf("after:\n%s", out)
	}
}

func TestAccessLimitsFromTheEnvironment(t *testing.T) {
	if l, err := accessLimitsFromEnv(); err != nil || l != tokens.DefaultAccessLimits {
		t.Errorf("none set: %+v %v", l, err)
	}
	t.Setenv("KELSO_ACCESS_IDLE_DEFAULT", "never")
	t.Setenv("KELSO_ACCESS_IDLE_MAX", "90d")
	t.Setenv("KELSO_ACCESS_AGE_MAX", "8760h")
	if l, err := accessLimitsFromEnv(); err != nil || l != (tokens.AccessLimits{IdleMax: 90 * 86400, AgeMax: 365 * 86400}) {
		t.Errorf("all set: %+v %v", l, err)
	}
	t.Setenv("KELSO_ACCESS_AGE_MAX", "12h")
	if _, err := accessLimitsFromEnv(); err == nil || !strings.Contains(err.Error(), "KELSO_ACCESS_AGE_MAX") {
		t.Errorf("less than a day: %v", err)
	}
}

// Every workspace of the process hears at the start what the settings say. A stricter limit waits where there are accesses, and
// the log says so.
func TestTheStartTellsEveryWorkspaceTheLimits(t *testing.T) {
	home, other, _ := newSides(t, func(f *serveFlags) { f.accessLimits = tokens.DefaultAccessLimits })
	ctx := t.Context()
	if err := home.st.WithWorkspace(ctx, other.cfg.Workspace, func(q *store.Queries) error {
		_, err := q.InsertTokenFamily(ctx, store.InsertTokenFamilyParams{WorkspaceID: string(other.cfg.Workspace), ID: ids.New(ids.PrefixFamily),
			PrincipalID: string(other.ownerID), RootPrincipalID: ptr(string(other.ownerID)), Level: "standard", Scopes: []string{}, Constraints: []byte("{}"), Refreshable: true})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	g := &gateway{idn: home.idn, st: home.st, log: slog.New(slog.NewTextHandler(&log, nil))}
	a := tokens.NewAccessLimiter(home.st, home.audit, time.Now)
	day, never := tokens.AccessLimits{IdleDefault: 86400}, tokens.AccessLimits{}
	for _, c := range []struct {
		want         tokens.AccessLimits
		empty, inUse tokens.AccessLimits // what holds then in a workspace without an access, and with one
		waits        bool
	}{
		{want: day, empty: day, inUse: tokens.DefaultAccessLimits, waits: true},
		{want: never, empty: never, inUse: never},
	} {
		log.Reset()
		if err := g.askAccessLimits(ctx, home.cfg.Workspace, a, c.want); err != nil {
			t.Fatal(err)
		}
		for wsp, holds := range map[core.WorkspaceID]tokens.AccessLimits{home.cfg.Workspace: c.empty, other.cfg.Workspace: c.inUse} {
			if s, err := a.Show(ctx, wsp); err != nil || s.Holds != holds || s.Asked != c.want {
				t.Errorf("asked for %s: %+v %v; want %s to hold", c.want, s, err, holds)
			}
		}
		if got := strings.Contains(log.String(), "workspaces=1"); got != c.waits {
			t.Errorf("asked for %s: the log says %q", c.want, log.String())
		}
	}
	// One that is made while the gateway runs has its limits at once, before somebody gets an access there that they would end.
	strict := tokens.AccessLimits{IdleDefault: 30 * 86400, IdleMax: 7 * 86400, AgeMax: 90 * 86400}
	if err := g.askAccessLimits(ctx, home.cfg.Workspace, a, strict); err != nil {
		t.Fatal(err)
	}
	made := storetest.NewWorkspace(t, home.db, home.st, "carol", func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		if err := home.keys.Backend(ctx, wsp); err != nil {
			return err
		}
		return home.keys.Provision(ctx, q, wsp)
	})
	if s, err := a.Show(ctx, made.ID); err != nil || s.Holds != strict || s.Waits() {
		t.Errorf("a new workspace: %+v %v", s, err)
	}
}
