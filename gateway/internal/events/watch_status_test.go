package events

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
)

// The status a watch shows of its source: the cadence, the broker's last reported latency and reason, and when its
// newest batch and newest gap batch were accepted, the same through Get and List.
func TestWatchShowsSourceStatus(t *testing.T) {
	f := newFed(t)
	got, err := f.watches.Get(f.ctx, f.p, f.wt.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.CadenceMaxS <= 0 || got.CadenceMinS <= 0 || got.CadenceMinS > got.CadenceMaxS || got.CadenceMaxS > got.CapS {
		t.Fatalf("cadence = %d..%d, cap %d", got.CadenceMinS, got.CadenceMaxS, got.CapS)
	}
	if !got.LastBatchAt.IsZero() || !got.LastGapAt.IsZero() || got.SourceReason != "" || got.ExpectedLatencyS != 0 || got.App != "" {
		t.Fatalf("a new watch shows %+v", got)
	}

	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	first := f.clock.Now()
	f.clock.Advance(time.Hour)
	f.send(batch(f.wt.Source, 1, 2, true))
	gap := f.clock.Now()
	f.clock.Advance(time.Hour)
	f.send(batch(f.wt.Source, 1, 3, false))
	last := f.clock.Now()
	if err := f.intake.Status(f.ctx, f.wsp, "brk_test", SourceState{SourceID: string(f.wt.Source), State: StateDegraded,
		Reason: "retry_after", ExpectedLatencyS: 600}); err != nil {
		t.Fatal(err)
	}

	got, err = f.watches.Get(f.ctx, f.p, f.wt.ID)
	if err != nil {
		t.Fatal(err)
	}
	page, err := f.watches.List(f.ctx, f.p, core.WatchFilter{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("list = %+v, %v", page, err)
	}
	for _, w := range []core.Watch{got, page.Items[0]} {
		if !w.LastBatchAt.Equal(last) || !w.LastGapAt.Equal(gap) || w.LastBatchAt.Equal(first) {
			t.Fatalf("batches: last %v gap %v, want %v and %v", w.LastBatchAt, w.LastGapAt, last, gap)
		}
		if w.SourceStatus != core.SourceDegraded || w.SourceReason != "retry_after" || w.ExpectedLatencyS != 600 {
			t.Fatalf("state = %s %q %d", w.SourceStatus, w.SourceReason, w.ExpectedLatencyS)
		}
	}

	// A re-sent batch (the same epoch and seq, after a lost ack) doesn't move the times; pruning the dedupe records
	// doesn't lose them: they live on the source row.
	f.clock.Advance(time.Minute)
	f.send(batch(f.wt.Source, 1, 3, false))
	f.clock.Advance(BatchRetention + time.Hour)
	if _, err := f.intake.Prune(f.ctx, f.wsp); err != nil {
		t.Fatal(err)
	}
	got, _ = f.watches.Get(f.ctx, f.p, f.wt.ID)
	if !got.LastBatchAt.Equal(last) || !got.LastGapAt.Equal(gap) {
		t.Fatalf("after a re-send and pruning: last %v gap %v, want %v and %v", got.LastBatchAt, got.LastGapAt, last, gap)
	}

	// A paused watch shows no source details: they describe what it no longer receives.
	if _, err := f.watches.Pause(f.ctx, f.p, f.wt.ID); err != nil {
		t.Fatal(err)
	}
	got, _ = f.watches.Get(f.ctx, f.p, f.wt.ID)
	if got.SourceStatus != "" || !got.LastBatchAt.IsZero() || got.CadenceMaxS != 0 || got.SourceReason != "" {
		t.Fatalf("paused watch shows %+v", got)
	}
}

// An agent an app minted owns its watches and subscriptions under its own client (agt_…); they still name the app, and
// the same for every viewer: the agent and an admin.
func TestAgentOfAppNamesTheApp(t *testing.T) {
	w := newWorld(t)
	const app = "app_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	agent := w.user(w.owner, app)
	agent.ID, agent.Kind, agent.ClientID = "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", ids.KindAgent, "kelso-cli"
	agent.Chain = core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner), core.PrincipalID(app), agent.ID}}
	sub := w.subscription(agent, "full")
	wt := w.mustCreate(agent, sub, project42, "issue.updated")
	admin := w.user(w.owner, "")
	admin.Scopes = append(admin.Scopes, core.ScopeAdminConnections)
	for _, viewer := range []core.Principal{agent, admin} {
		got, err := w.watches.Get(w.ctx, viewer, wt.ID)
		if err != nil || got.App != app {
			t.Fatalf("viewer %s: watch app = %q, %v", viewer.ID, got.App, err)
		}
		page, err := w.sink.List(w.ctx, viewer, 50, "")
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, s := range page.Items {
			if s.ID == sub {
				found = true
				if s.App != app {
					t.Fatalf("viewer %s: subscription app = %q", viewer.ID, s.App)
				}
			}
		}
		if !found {
			t.Fatalf("viewer %s: subscription not listed", viewer.ID)
		}
	}
}

// A watch created under an app's token names the app; kelso's own clients name none.
func TestWatchNamesItsApp(t *testing.T) {
	w := newWorld(t)
	const app = "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	p := w.user(w.owner, app)
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	if wt.App != app {
		t.Fatalf("created watch app = %q", wt.App)
	}
	got, err := w.watches.Get(w.ctx, p, wt.ID)
	if err != nil || got.App != app {
		t.Fatalf("app = %q, %v", got.App, err)
	}
	for _, c := range []struct{ app, client, want string }{
		{"", "cli", ""}, {app, "agt_x", app}, {"", app, app}, {"", "agt_x", ""}, {"not_app", "", ""},
	} {
		if got := appOf(c.app, c.client); string(got) != c.want {
			t.Errorf("appOf(%q, %q) = %q, want %q", c.app, c.client, got, c.want)
		}
	}
}
