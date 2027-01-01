package events

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"

	"viakelso.com/kelso/gateway/internal/core"
)

// A managing app has live workspace authority, not a row in the ordinary app's consent registry.
func TestManagingAppWatchNeedsNoOrdinaryConsent(t *testing.T) {
	w, p, _ := underCeiling(t)
	p.App = "app_board"
	p.ClientID = p.App
	w.watches.cfg.Apps = &fakesApps{}
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	if got, err := w.watches.Deliverable(w.ctx, p, sub, wt.Source); err != nil || got != Allow {
		t.Fatalf("delivery: %v, %v", got, err)
	}
	// A later ordinary principal still needs its own ordinary-app consent.
	ordinary := p
	ordinary.Ceiling = nil
	if got, err := w.watches.Deliverable(w.ctx, ordinary, sub, wt.Source); err != nil || got != Refuse {
		t.Fatalf("ordinary delivery: %v, %v", got, err)
	}
	if _, err := w.watches.Pause(w.ctx, p, wt.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := w.watches.Resume(w.ctx, p, wt.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := w.watches.Get(w.ctx, p, wt.ID); err != nil || got.Status != core.WatchActive {
		t.Fatalf("resume: %+v, %v", got, err)
	}
}

func managingWatch(t *testing.T) fed {
	t.Helper()
	w, p, _ := underCeiling(t)
	p.App, p.ClientID = "app_board", "app_board"
	w.watches.cfg.Apps = &fakesApps{}
	w.family(&p, p.Scopes...)
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	return fed{world: w, p: p, sub: sub, wt: wt}
}

// A stop removes the standing source and starting again cannot revive its watch or deliver its old data.
func TestManagingAppStopRemovesWatchSource(t *testing.T) {
	for _, stop := range []string{"app", "workspace", "user", "connection", "ceiling"} {
		t.Run(stop, func(t *testing.T) {
			f := managingWatch(t)
			switch stop {
			case "app", "workspace":
				f.stops++
				f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return false, nil }
			case "user":
				f.q(func(q *store.Queries) error {
					_, err := q.TeamSetUserStatus(f.ctx, "disabled", f.clock.Now(), string(f.wsp), string(f.owner))
					return err
				})
				f.cat.Hide = map[core.PrincipalID]bool{core.PrincipalID(f.owner): true}
			case "connection":
				f.q(func(q *store.Queries) error {
					return q.ConnectionSetStatus(f.ctx, "disabled", f.clock.Now(), string(f.wsp), string(f.con))
				})
			case "ceiling":
				f.ceiling = &core.AppCeiling{Scopes: []string{core.ScopeEventsRead, core.ScopeOpsRead}, Connectors: []string{"gitlab"}}
				f.lowered++
			}
			f.round()
			f.sync()
			proposals := f.tunnel.proposals()
			if len(proposals) < 2 || !isRemoval(t, proposals[len(proposals)-1]) {
				t.Fatal("stop sent no source removal")
			}
			if f.liveSources() != 0 || f.source(f.wt.Source).Status != "removed" {
				t.Fatal("ended authority retained a source")
			}
			if stop == "app" || stop == "workspace" {
				f.mayUse = nil
				f.clock.Advance(2 * RenewEvery)
				f.round()
				f.sync()
				now := f.p
				now.ManagedEpoch = f.stops
				if st, reason := f.status(now, f.wt.ID); st != core.WatchPaused || reason != core.PauseStopped {
					t.Fatalf("restarted: %s %s", st, reason)
				}
				if f.liveSources() != 0 {
					t.Fatal("restart silently renewed a source")
				}
			}
		})
	}
}

// A batch in progress at the stop is acknowledged without handing its content to the managing app.
func TestManagingAppStopDuringBatchWithholdsContent(t *testing.T) {
	f := managingWatch(t)
	base := f.intake.cfg.Screen
	f.intake.cfg.Screen = screenerFunc(func(ctx context.Context, p core.Principal, session core.SessionRef, def core.OpDef, items json.RawMessage, opts pipeline.ScreenOpts) (pipeline.Screened, error) {
		screened, err := base.ScreenItems(ctx, p, session, def, items, opts)
		f.stops++
		f.mayUse = func(context.Context, core.WorkspaceID) (bool, error) { return false, nil }
		return screened, err
	})
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:01:00Z", "", nil))))
	f.mayUse = nil
	now := f.p
	now.ManagedEpoch = f.stops
	for _, e := range f.readRaw(now, f.sub) {
		if strings.HasPrefix(e["type"].(string), "issue.") {
			t.Fatal("batch crossed the managing-app stop")
		}
	}
	f.round()
	f.sync()
	if f.liveSources() != 0 {
		t.Fatal("stopped source remained")
	}
}

// A managing app's helper still carries the user's connection selection and its own narrower scopes.
func TestManagingAppHelperWatchKeepsUserConstraints(t *testing.T) {
	f := managingWatch(t)
	helper := f.p
	helper.ID, helper.Kind = "agt_helper", ids.KindAgent
	helper.Chain.IDs = append(slices.Clone(helper.Chain.IDs), helper.ID)
	helper.Constraints.Connections = []string{core.NoConnection}
	if _, err := f.create(helper, f.sub, project42, "issue.updated"); codeOf(err) != problem.NotFound {
		t.Fatalf("helper gained a connection: %v", err)
	}
	helper.Constraints.Connections = nil
	helper.Scopes = []string{core.ScopeEventsRead}
	if _, err := f.create(helper, f.sub, project42, "issue.updated"); codeOf(err) != problem.InsufficientScope {
		t.Fatalf("helper gained watch scope: %v", err)
	}
}
