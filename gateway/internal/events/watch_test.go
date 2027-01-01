package events

import (
	"context"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

var project42 = map[string]any{"project": 42}

// Acceptance: a watch for a read op that policy answers with ask or deny is refused; the descriptor is the read
// op's with ctx.watch.
func TestWatchPolicyDecidesCreation(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	var seen []core.Descriptor
	for _, out := range []core.Outcome{core.OutcomeAsk, core.OutcomeAskJudge, core.OutcomeDeny} {
		w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
			seen = append(seen, d)
			return core.Decision{Outcome: out, Rules: []string{"r-" + string(out)}}
		}
		_, err := w.create(p, sub, project42, "issue.updated")
		if codeOf(err) != problem.WatchNotAllowed {
			t.Fatalf("%s: err = %v, want watch_not_allowed", out, err)
		}
	}
	for _, d := range seen {
		if d.Ctx == nil || !d.Ctx.Watch || d.Op == nil || d.Op.ID != testOp || d.Principal.ID != p.ID {
			t.Fatalf("descriptor = %+v", d)
		}
		if d.Args["project"] == nil {
			t.Fatalf("descriptor args = %v", d.Args)
		}
	}
	if w.liveSources() != 0 || len(w.audited(core.EventWatchCreated)) != 0 {
		t.Fatal("a refused watch left a source or an entry")
	}
	w.policy.Func = nil
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	if wt.Status != core.WatchActive || wt.CapS != 300 || wt.Subscription != sub {
		t.Fatalf("watch = %+v", wt)
	}
	if e := w.audited(core.EventWatchCreated); len(e) != 1 || e[0].Fields["watch"] != string(wt.ID) {
		t.Fatalf("watch.created = %+v", e)
	}
}

// Acceptance: a policy activation that denies a watch pauses it, and a later one that allows it resumes it.
func TestWatchReevaluation(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	deny := true
	w.policy.Func = func(d core.Descriptor, _ core.DecisionContext) core.Decision {
		if deny && d.Ctx != nil && d.Ctx.Watch {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-watch"}}
		}
		return core.Decision{Outcome: core.OutcomeAllow}
	}
	n, err := w.watches.Reevaluate(w.ctx, w.wsp, [32]byte{1})
	if err != nil || n != 1 {
		t.Fatalf("Reevaluate = %d, %v", n, err)
	}
	got, _ := w.watches.Get(w.ctx, p, wt.ID)
	if got.Status != core.WatchPaused || got.PausedReason != core.PausePolicy {
		t.Fatalf("after deny: %+v", got)
	}
	if w.liveSources() != 0 {
		t.Fatal("a paused watch still holds its source")
	}
	w.sync()
	if last := w.tunnel.proposals(); len(last) != 2 || !isRemoval(t, last[1]) {
		t.Fatalf("the source wasn't removed at the broker: %d proposals", len(last))
	}
	if evs := w.readRaw(p, sub); len(evs) != 1 || evs[0]["type"] != "watch.paused" || evs[0]["subject"] != string(wt.ID) {
		t.Fatalf("the subscriber wasn't told: %+v", evs)
	}
	deny = false
	if n, err := w.watches.Reevaluate(w.ctx, w.wsp, [32]byte{2}); err != nil || n != 0 {
		t.Fatalf("Reevaluate = %d, %v", n, err)
	}
	got, _ = w.watches.Get(w.ctx, p, wt.ID)
	if got.Status != core.WatchActive || got.Source == wt.Source || w.liveSources() != 1 {
		t.Fatalf("after allow: %+v (live %d)", got, w.liveSources())
	}
	if len(w.audited(core.EventWatchPaused)) != 1 || len(w.audited(core.EventWatchResumed)) != 1 {
		t.Fatal("pause and resume not audited")
	}
}

func isRemoval(t *testing.T, p *brokerv1.ChangeProposal) bool {
	t.Helper()
	rec, err := brokerlocal.DecodeSource(p.GetObject())
	if err != nil {
		t.Fatal(err)
	}
	return p.GetKind() == brokerv1.ChangeProposal_SOURCE && rec.Removal()
}

// Acceptance: two watches with equal arguments create one source; deleting both removes it at the broker. Watches
// of another root never share it.
func TestWatchesShareSourcePerRoot(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	a := w.mustCreate(p, sub, map[string]any{"project": 42, "labels": []any{"b", "a"}}, "issue.updated")
	b := w.mustCreate(p, sub, map[string]any{"project": 42.0, "labels": []any{"a", "b", "a"}}, "issue.closed")
	if a.Source != b.Source {
		t.Fatalf("equal canonical arguments got two sources: %s %s", a.Source, b.Source)
	}
	other := w.user(w.newUser(), "")
	osub := w.subscription(other, "full")
	c := w.mustCreate(other, osub, map[string]any{"project": 42, "labels": []any{"a", "b"}}, "issue.updated")
	if c.Source == a.Source {
		t.Fatal("two roots share a source")
	}
	w.sync()
	props := w.tunnel.proposals()
	if len(props) != 2 {
		t.Fatalf("%d proposals, want 2", len(props))
	}
	rec, err := brokerlocal.DecodeSource(props[0].GetObject())
	if err != nil || rec.Removal() || rec.Kind != testKind || rec.Root == "" || rec.CapS != 300 ||
		rec.Cadence.MinS != 30 || rec.Cadence.MaxS != 294 || props[0].GetConnectionId() != string(w.con) {
		t.Fatalf("record = %+v, %v", rec, err)
	}
	if s := w.source(a.Source); s.Status != "active" || s.BrokerID == nil || *s.BrokerID != "brk_test" || s.Sync != "none" {
		t.Fatalf("source after sync = %+v", s)
	}
	if err := w.watches.Delete(w.ctx, p, a.ID); err != nil {
		t.Fatal(err)
	}
	if s := w.source(a.Source); s.Status == "removed" {
		t.Fatal("the source went while a watch holds it")
	}
	if err := w.watches.Delete(w.ctx, p, b.ID); err != nil {
		t.Fatal(err)
	}
	if s := w.source(a.Source); s.Status != "removed" {
		t.Fatalf("source = %s after its last watch", s.Status)
	}
	w.sync()
	props = w.tunnel.proposals()
	if len(props) != 3 || !isRemoval(t, props[2]) {
		t.Fatalf("no removal at the broker: %d", len(props))
	}
	if rec, _ := brokerlocal.DecodeSource(props[2].GetObject()); rec.ID != string(a.Source) {
		t.Fatalf("removed %s", rec.ID)
	}
}

// An app's watch has a source of its own, also for the same user and arguments, and the broker is told whose it is. That of the
// person's own programs names nobody, as before. A broker that doesn't know the field isn't given the app's until it is
// updated, but goes on with one it has.
func TestAnAppsWatchHasItsOwnSource(t *testing.T) {
	w := newWorld(t)
	p, a, b := w.user(w.owner, ""), w.user(w.owner, "app_one"), w.user(w.owner, "app_two")
	w.tunnel.Old = true
	mine := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	ones := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	again := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	if ones.Source == mine.Source || again.Source != mine.Source {
		t.Fatalf("the person's %s and %s, the app's %s", mine.Source, again.Source, ones.Source)
	}
	named := func() map[string]string {
		t.Helper()
		out := map[string]string{}
		for _, c := range w.tunnel.proposals() {
			rec, err := brokerlocal.DecodeSource(c.GetObject())
			if err != nil {
				t.Fatal(err)
			}
			out[rec.ID] = rec.Consumer
		}
		return out
	}
	w.sync()
	if got := named(); !maps.Equal(got, map[string]string{string(mine.Source): ""}) {
		t.Fatalf("an older broker got %v", got)
	}
	w.tunnel.Old = false
	twos := w.mustCreate(b, w.subscription(b, "full"), project42, "issue.updated")
	if err := w.sources.BrokerUp(w.ctx, w.wsp, "brk_test", 1); err != nil {
		t.Fatal(err)
	}
	w.sync()
	if got := named(); !maps.Equal(got, map[string]string{string(mine.Source): "", string(ones.Source): "app_one", string(twos.Source): "app_two"}) {
		t.Fatalf("the updated broker got %v", got)
	}

	// As after the upgrade: the broker has it, and is still to hear whose it is.
	w.tunnel.Old = true
	w.q(func(q *store.Queries) error {
		return q.SourceSetState(w.ctx, store.SourceSetStateParams{Status: "active", Repropose: true, Now: w.clock.Now(),
			WorkspaceID: string(w.wsp), ID: string(ones.Source)})
	})
	w.clock.Advance(RenewEvery + time.Minute)
	w.tunnel.Renewals = nil
	if err := w.sources.Renew(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	w.sync()
	if !slices.ContainsFunc(w.tunnel.Renewals, func(r *brokerv1.SourceRenew) bool { return r.GetSourceId() == string(ones.Source) }) {
		t.Error("a source that waits for the broker's update isn't renewed")
	}
	if s := w.source(ones.Source); s.Sync != "await" || s.Status != "active" || s.StateReason != "" {
		t.Errorf("it is %+v", s)
	}
}

// A broker that is updated after the gateway still has an app's source from before, without its name, and takes the people's
// own for the same one. Theirs waits and says why, isn't paused for failing, and starts once the updated broker has the
// app's name.
func TestAWatchWaitsForItsBrokersUpdate(t *testing.T) {
	w := newWorld(t)
	p, a := w.user(w.owner, ""), w.user(w.owner, "app_one")
	apps := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	w.sync()
	w.q(func(q *store.Queries) error {
		return q.SourceSetState(w.ctx, store.SourceSetStateParams{Status: "active", Repropose: true, Now: w.clock.Now(),
			WorkspaceID: string(w.wsp), ID: string(apps.Source)})
	})
	w.tunnel.Old = true
	proposed := len(w.tunnel.proposals())
	mine := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	other := w.mustCreate(p, w.subscription(p, "full"), map[string]any{"project": 43}, "issue.updated")
	w.sync()
	for range 26 {
		w.clock.Advance(time.Hour + time.Minute)
		if err := w.sources.Renew(w.ctx, w.wsp); err != nil {
			t.Fatal(err)
		}
		w.sync()
	}
	w.round()
	for _, c := range w.tunnel.proposals()[proposed:] {
		if rec, err := brokerlocal.DecodeSource(c.GetObject()); err != nil || rec.ID != string(other.Source) {
			t.Fatalf("the older broker got %+v, %v", rec, err)
		}
	}
	if got, err := w.watches.Get(w.ctx, p, mine.ID); err != nil || got.Status != core.WatchActive ||
		got.SourceStatus != core.SourcePending || got.SourceReason != "broker_outdated" {
		t.Fatalf("while it waits: %+v, %v", got, err)
	}
	if err := w.sources.BrokerUp(w.ctx, w.wsp, "brk_test", 1); err != nil {
		t.Fatal(err)
	}
	if s := w.source(mine.Source); s.Sync != "await" {
		t.Fatalf("the older broker came back: %+v", s)
	}

	w.tunnel.Old = false
	proposed = len(w.tunnel.proposals())
	if err := w.sources.BrokerUp(w.ctx, w.wsp, "brk_test", 1); err != nil {
		t.Fatal(err)
	}
	w.sync()
	var order []string
	for _, c := range w.tunnel.proposals()[proposed:] {
		rec, err := brokerlocal.DecodeSource(c.GetObject())
		if err != nil {
			t.Fatal(err)
		}
		order = append(order, rec.ID)
	}
	if !slices.Equal(order, []string{string(apps.Source), string(mine.Source)}) {
		t.Errorf("the updated broker got %v, want the app's %s first, then %s", order, apps.Source, mine.Source)
	}
	if got, err := w.watches.Get(w.ctx, p, mine.ID); err != nil || got.SourceStatus != core.SourceActive || got.SourceReason != "" {
		t.Errorf("after the update: %+v, %v", got, err)
	}
}

// What waits for a broker's update takes no place among what goes out, and a removal goes before anything else: with more
// waiting than one Sync takes, the others would never be told.
func TestWaitingSourcesHoldUpNobody(t *testing.T) {
	w := newWorld(t)
	p, a := w.user(w.owner, ""), w.user(w.owner, "app_one")
	gone := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	w.sync()
	w.tunnel.Old = true
	waits := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	w.sync()
	w.tunnel.Unavailable = true
	w.clock.Advance(time.Minute)
	next := w.mustCreate(p, w.subscription(p, "full"), map[string]any{"project": 43}, "issue.updated")
	w.clock.Advance(time.Minute)
	if err := w.watches.Delete(w.ctx, p, gone.ID); err != nil {
		t.Fatal(err)
	}
	w.sources.Wait()
	w.q(func(q *store.Queries) error {
		// The removal's own sync may have gone out: mark it again, as when its broker was away.
		return q.SourceRemove(w.ctx, w.clock.Now(), string(w.wsp), string(gone.Source))
	})
	var got []string
	w.q(func(q *store.Queries) error {
		rows, err := q.SourcesToSync(w.ctx, store.SourcesToSyncParams{WorkspaceID: string(w.wsp), Propose: true, Lim: 10})
		for _, r := range rows {
			got = append(got, r.ID)
		}
		return err
	})
	if !slices.Equal(got, []string{string(gone.Source), string(next.Source)}) {
		t.Errorf("to tell: %v, want the removed %s, then %s, and not the waiting %s", got, gone.Source, next.Source, waits.Source)
	}
}

// The source's cap is the tightest of its watches' event types, and loosens when that watch goes.
func TestSourceCapFollowsWatches(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	a := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	b := w.mustCreate(p, sub, project42, "issue.commented")
	if b.CapS != 60 || b.Source != a.Source {
		t.Fatalf("watch = %+v", b)
	}
	// max_s leaves the poll and the margin under the cap (latency.PollInterval: 60 − 0.5 − 5).
	if s := w.source(a.Source); s.CapS != 60 || s.MaxS != 54 || s.MinS != 30 {
		t.Fatalf("tightened source = %+v", s)
	}
	w.sync()
	props := w.tunnel.proposals()
	if rec, _ := brokerlocal.DecodeSource(props[len(props)-1].GetObject()); rec.CapS != 60 || rec.ID != string(a.Source) {
		t.Fatalf("tightened record = %+v", rec)
	}
	if err := w.watches.Delete(w.ctx, p, b.ID); err != nil {
		t.Fatal(err)
	}
	if s := w.source(a.Source); s.CapS != 300 || s.MaxS != 294 {
		t.Fatalf("loosened source = %+v", s)
	}
	// An update to a tighter event set moves the cap the same way.
	if _, err := w.watches.Update(w.ctx, p, a.ID, core.WatchPatch{Events: []string{"issue.commented", "issue.updated"}}); err != nil {
		t.Fatal(err)
	}
	if s := w.source(a.Source); s.CapS != 60 {
		t.Fatalf("updated source cap = %d", s.CapS)
	}
}

// Acceptance (isolation): a watch can feed only a subscription of its own chain, and another chain can't see,
// change or delete it (not_found); an admin sees its metadata and may pause and delete it.
func TestWatchOwnership(t *testing.T) {
	w := newWorld(t)
	y := w.newUser()
	appX, appZ, pat, other := w.user(y, "app_x"), w.user(y, "app_z"), w.user(y, ""), w.user(w.newUser(), "")
	pat.ClientID = "pat_" + string(y)[4:]
	subX := w.subscription(appX, "full")
	for _, c := range []core.Principal{appZ, pat, other} {
		if _, err := w.create(c, subX, project42, "issue.updated"); codeOf(err) != problem.NotFound {
			t.Fatalf("%s attached a watch to app X's subscription: %v", c.ClientID, err)
		}
	}
	wt := w.mustCreate(appX, subX, project42, "issue.updated")
	for _, c := range []core.Principal{appZ, pat, other} {
		if _, err := w.watches.Get(w.ctx, c, wt.ID); codeOf(err) != problem.NotFound {
			t.Fatalf("get by %s: %v", c.ClientID, err)
		}
		if _, err := w.watches.Pause(w.ctx, c, wt.ID); codeOf(err) != problem.NotFound {
			t.Fatalf("pause by %s: %v", c.ClientID, err)
		}
		if err := w.watches.Delete(w.ctx, c, wt.ID); codeOf(err) != problem.NotFound {
			t.Fatalf("delete by %s: %v", c.ClientID, err)
		}
		subZ := w.subscription(c, "full")
		if _, err := w.watches.Update(w.ctx, appX, wt.ID, core.WatchPatch{Subscription: &subZ}); codeOf(err) != problem.NotFound {
			t.Fatalf("moved to %s's subscription: %v", c.ClientID, err)
		}
		if page, err := w.watches.List(w.ctx, c, core.WatchFilter{}); err != nil || len(page.Items) != 0 {
			t.Fatalf("list by %s: %d, %v", c.ClientID, len(page.Items), err)
		}
	}
	if page, err := w.watches.List(w.ctx, appX, core.WatchFilter{}); err != nil || len(page.Items) != 1 || !page.Complete {
		t.Fatalf("own list: %+v, %v", page, err)
	}
	admin := w.user(w.newUser(), "")
	admin.Scopes = append(admin.Scopes, core.ScopeAdminConnections)
	if got, err := w.watches.Get(w.ctx, admin, wt.ID); err != nil || got.ID != wt.ID {
		t.Fatalf("admin get: %v", err)
	}
	if _, err := w.watches.Resume(w.ctx, admin, wt.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("admin resumed another chain's watch: %v", err)
	}
	if got, err := w.watches.Pause(w.ctx, admin, wt.ID); err != nil || got.PausedReason != core.PauseUser {
		t.Fatalf("admin pause: %+v %v", got, err)
	}
	if _, err := w.watches.Get(w.ctx, appX, "wat_nonsense"); codeOf(err) != problem.NotFound {
		t.Fatalf("malformed id: %v", err)
	}
	if err := w.watches.Delete(w.ctx, admin, wt.ID); err != nil {
		t.Fatal(err)
	}
}

// WatchRequest.Created runs in the creating transaction: it sees the new watch, and its error undoes the creation.
func TestWatchCreatedHook(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.newUser(), "")
	sub := w.subscription(p, "full")
	var seen string
	req := core.WatchRequest{Connection: string(w.con), Kind: testKind, Args: project42,
		Events: []string{"issue.updated"}, Subscription: sub}
	req.Created = func(ctx context.Context, q *store.Queries, id string) error {
		rows, err := q.WatchGet(ctx, string(w.wsp), id)
		if err != nil || len(rows) != 1 {
			t.Errorf("the hook doesn't see the watch: %d %v", len(rows), err)
		}
		seen = id
		return errors.New("undo")
	}
	if _, err := w.watches.Create(w.ctx, p, req); err == nil || seen == "" {
		t.Fatalf("created: %q %v", seen, err)
	}
	if page, err := w.watches.List(w.ctx, p, core.WatchFilter{}); err != nil || len(page.Items) != 0 {
		t.Fatalf("left behind: %+v %v", page, err)
	}
}

// Concurrent creations under one Idempotency-Key, recorded in the creating transaction as the API does: one watch
// exists, its key names it, and a creation the service refuses leaves its key unfinished.
func TestWatchCreationsUnderOneKey(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.newUser(), "")
	sub := w.subscription(p, "full")
	k, err := idempotency.New(w.st.WithWorkspace, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	scope, h := idempotency.Scope(p), sha256.Sum256([]byte("one"))
	create := func(key string, events ...string) error {
		prior, err := k.Begin(w.ctx, w.wsp, scope, key, h)
		if err != nil || prior != nil {
			return err
		}
		defer k.Running(w.wsp, scope, key)()
		_, err = w.watches.Create(w.ctx, p, core.WatchRequest{Connection: string(w.con), Kind: testKind, Args: project42,
			Events: events, Subscription: sub, Created: func(ctx context.Context, q *store.Queries, id string) error {
				return k.FinishIn(ctx, q, w.wsp, scope, key, h, idempotency.Outcome{Status: 201, Ref: id})
			}})
		return err
	}
	const n = 8
	errs := make(chan error)
	for range n {
		go func() { errs <- create("k1", "issue.updated") }()
	}
	for range n {
		if err := <-errs; err != nil && codeOf(err) != problem.Conflict {
			t.Errorf("create: %v", err)
		}
	}
	page, err := w.watches.List(w.ctx, p, core.WatchFilter{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("watches: %+v %v", page.Items, err)
	}
	e, err := k.Lookup(w.ctx, w.wsp, scope, "k1")
	if err != nil || e.State != idempotency.Finished || e.Outcome.Ref != string(page.Items[0].ID) {
		t.Fatalf("lookup: %+v %v", e, err)
	}
	if err := create("k2", "nope"); codeOf(err) != problem.InvalidInput {
		t.Fatalf("refused: %v", err)
	}
	if e, err := k.Lookup(w.ctx, w.wsp, scope, "k2"); err != nil || e.State != idempotency.InFlight {
		t.Fatalf("lookup of a refused one: %+v %v", e, err)
	}
}

// Without events:watch, or for a chain not rooted at a user, no watch is created.
func TestWatchNeedsScopeAndUserRoot(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	ro := p
	ro.Scopes = []string{core.ScopeEventsRead}
	if _, err := w.create(ro, sub, project42, "issue.updated"); codeOf(err) != problem.InsufficientScope {
		t.Fatalf("err = %v", err)
	}
	svc := p
	svc.Chain.IDs = []core.PrincipalID{"svc_x"}
	if _, err := w.create(svc, sub, project42, "issue.updated"); codeOf(err) != problem.WatchNotAllowed {
		t.Fatalf("err = %v", err)
	}
}

// Bad requests: an unknown kind, events outside the kind, arguments the connector refuses.
func TestWatchRequestChecks(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	if _, err := w.watches.Create(w.ctx, p, core.WatchRequest{Connection: string(w.con), Kind: "gitlab.pull.changed",
		Args: project42, Events: []string{"issue.updated"}, Subscription: sub}); codeOf(err) != problem.WatchKindUnknown {
		t.Fatalf("unknown kind: %v", err)
	}
	for _, evs := range [][]string{nil, {"pull.merged"}, {"issue.updated", "nope"}} {
		if _, err := w.create(p, sub, project42, evs...); codeOf(err) != problem.InvalidInput {
			t.Fatalf("events %v: %v", evs, err)
		}
	}
	for _, args := range []map[string]any{nil, {"project": "x"}, {"project": -1}, {"project": 1, "labels": []any{1}}} {
		if _, err := w.create(p, sub, args, "issue.updated"); codeOf(err) != problem.InvalidInput {
			t.Fatalf("args %v: %v", args, err)
		}
	}
	if _, err := w.create(p, "sub_nope", project42, "issue.updated"); codeOf(err) != problem.NotFound {
		t.Fatalf("unknown subscription: %v", err)
	}
	w.cat.Hide[p.Root()] = true
	if _, err := w.create(p, sub, project42, "issue.updated"); codeOf(err) != problem.NotFound {
		t.Fatalf("invisible connection: %v", err)
	}
}

// An app chain needs the user's consent to the connection (consent_required otherwise).
func TestWatchConsent(t *testing.T) {
	w := newWorld(t)
	apps := &fakesApps{}
	w.watches.cfg.Apps = apps
	app := w.user(w.owner, "app_board")
	sub := w.subscription(app, "full")
	if _, err := w.create(app, sub, project42, "issue.updated"); codeOf(err) != problem.ConsentRequired {
		t.Fatalf("no consent: %v", err)
	}
	apps.consents = []core.AppConsent{{App: "app_board", Connections: []core.ConnectionID{"con_other"}}}
	if _, err := w.create(app, sub, project42, "issue.updated"); codeOf(err) != problem.ConsentRequired {
		t.Fatalf("unticked connection: %v", err)
	}
	apps.consents[0].Connections = append(apps.consents[0].Connections, w.con)
	wt := w.mustCreate(app, sub, project42, "issue.updated")
	if n, err := w.watches.PauseForChain(w.ctx, w.wsp, app.Root(), "app_board", []core.ConnectionID{"con_other"}, core.PauseConsent); err != nil || n != 0 {
		t.Fatalf("PauseForChain of another connection = %d, %v", n, err)
	}
	if n, err := w.watches.PauseForChain(w.ctx, w.wsp, app.Root(), "app_board", []core.ConnectionID{w.con}, core.PauseConsent); err != nil || n != 1 {
		t.Fatalf("PauseForChain = %d, %v", n, err)
	}
	if got, _ := w.watches.Get(w.ctx, app, wt.ID); got.PausedReason != core.PauseConsent {
		t.Fatalf("watch = %+v", got)
	}
	apps.consents = nil
	if _, err := w.watches.Resume(w.ctx, app, wt.ID); codeOf(err) != problem.ConsentRequired {
		t.Fatalf("resumed without consent: %v", err)
	}
}

// Acceptance (limits): each limit answers limit_exceeded naming it.
func TestWatchLimits(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")

	// poll_budget: 0.056 polls a second fit three sources at the 60 s cap (each polled every 54.5 s,
	// latency.PollRate).
	for i := 1; i <= 3; i++ {
		w.mustCreate(p, sub, map[string]any{"project": i}, "issue.commented")
	}
	if _, err := w.create(p, sub, map[string]any{"project": 4}, "issue.commented"); codeOf(err) != problem.LimitExceeded ||
		detailOf(err) != problem.LimitPollBudget {
		t.Fatalf("poll budget: %v", err)
	}
	// A looser source at the 300 s cap (1/294.5) doesn't fit in what is left (0.056 - 3/54.5) either.
	if _, err := w.create(p, sub, map[string]any{"project": 5}, "issue.updated"); codeOf(err) != problem.LimitExceeded {
		t.Fatalf("poll budget at 300 s: %v", err)
	}
	// Another watch on an existing source costs no budget.
	w.mustCreate(p, sub, map[string]any{"project": 1}, "issue.updated")

	// watches per source.
	w.watches.cfg.Limits.PerSource = 3
	w.mustCreate(p, sub, map[string]any{"project": 1}, "issue.closed")
	if _, err := w.create(p, sub, map[string]any{"project": 1}, "issue.updated", "issue.closed"); codeOf(err) != problem.LimitExceeded ||
		detailOf(err) != problem.LimitWatchesPerSource {
		t.Fatalf("watches per source: %v", err)
	}
	// watches per owner and per workspace.
	w.watches.cfg.Limits.PerOwner = 6
	if _, err := w.create(p, sub, map[string]any{"project": 2}, "issue.updated"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.create(p, sub, map[string]any{"project": 2}, "issue.closed"); codeOf(err) != problem.LimitExceeded ||
		detailOf(err) != problem.LimitWatches || settingOf(err) != core.SettingWatchesPerPrincipal {
		t.Fatalf("watches per owner: %v", err)
	}
	w.watches.cfg.Limits.PerWorkspace = 6
	q := w.user(w.newUser(), "")
	qsub := w.subscription(q, "full")
	if _, err := w.create(q, qsub, map[string]any{"project": 2}, "issue.updated"); codeOf(err) != problem.LimitExceeded ||
		detailOf(err) != problem.LimitWatches || settingOf(err) != core.SettingWatchesPerWorkspace {
		t.Fatalf("watches per workspace: %v", err)
	}
	// sources per connection.
	w.watches.cfg.Limits.PerWorkspace, w.watches.cfg.Limits.PerOwner = 100, 100
	w.sources.cfg.PerConnection = 3
	if _, err := w.create(q, qsub, map[string]any{"project": 2}, "issue.updated"); codeOf(err) != problem.LimitExceeded ||
		detailOf(err) != problem.LimitSources {
		t.Fatalf("sources per connection: %v", err)
	}
}

// The watches per principal and per workspace are workspace settings, not a cap fixed in code. The workspace's value
// replaces the gateway's default; a refusal names the setting and its value; reaching four fifths of a limit is audited
// once, a refusal at most once an hour.
func TestWatchLimitSettings(t *testing.T) {
	w := newWorld(t)
	w.watches.cfg.Limits.PerOwner = 5 // the gateway's default here
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	for range 4 {
		w.mustCreate(p, sub, project42, "issue.updated")
	}
	near := w.audited(EventWatchLimitNear)
	if len(near) != 1 || near[0].Fields["setting"] != core.SettingWatchesPerPrincipal || near[0].Fields["limit"] != 5 ||
		near[0].Fields["count"] != 3 || near[0].Fields["principal"] != string(w.owner) {
		t.Fatalf("near: %+v", near)
	}
	w.mustCreate(p, sub, project42, "issue.updated")
	refused := func(setting string, limit int) {
		t.Helper()
		_, err := w.create(p, sub, project42, "issue.updated")
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.LimitExceeded || ke.Detail != problem.LimitWatches ||
			ke.Setting != setting || ke.Limit != limit {
			t.Fatalf("refusal: %v", err)
		}
	}
	refused(core.SettingWatchesPerPrincipal, 5)
	refused(core.SettingWatchesPerPrincipal, 5)
	if r := w.audited(EventWatchLimitReached); len(r) != 1 || r[0].Fields["setting"] != core.SettingWatchesPerPrincipal ||
		r[0].Fields["count"] != 5 || r[0].Fields["suppressed"] != 0 {
		t.Fatalf("reached, once: %+v", r)
	}
	refused(core.SettingWatchesPerPrincipal, 5)
	w.clock.Advance(LimitReachedEvery)
	refused(core.SettingWatchesPerPrincipal, 5)
	// The entry an hour later counts the two refusals the throttle left unaudited: retrying hides no number.
	if r := w.audited(EventWatchLimitReached); len(r) != 2 || r[1].Fields["suppressed"] != 2 {
		t.Fatalf("reached, an hour later: %+v", r)
	}
	// A caller that goes away as the refused transaction ends is audited all the same.
	w.clock.Advance(LimitReachedEvery)
	tx, was := w.watches.cfg.Tx, w.ctx
	ctx, leave := context.WithCancel(was)
	defer leave()
	w.ctx, w.watches.cfg.Tx = ctx, func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		err := tx(ctx, wsp, fn)
		if err != nil {
			leave()
		}
		return err
	}
	refused(core.SettingWatchesPerPrincipal, 5)
	w.ctx, w.watches.cfg.Tx = was, tx
	if r := w.audited(EventWatchLimitReached); ctx.Err() == nil || len(r) != 3 {
		t.Fatalf("reached, the caller gone: %+v", r)
	}
	if len(w.audited(EventWatchLimitNear)) != 1 {
		t.Fatal("near audited again")
	}

	// The workspace raises the setting: its value replaces the gateway's default.
	ten, six := int32(10), int32(6)
	w.q(func(q *store.Queries) error {
		_, err := q.WorkspaceSetLimits(w.ctx, store.WorkspaceSetLimitsParams{WorkspaceID: string(w.wsp), WatchesPerPrincipal: &ten})
		return err
	})
	w.mustCreate(p, sub, project42, "issue.updated")
	// And sets the workspace's: six watches are there, the seventh is refused naming it.
	w.q(func(q *store.Queries) error {
		_, err := q.WorkspaceSetLimits(w.ctx, store.WorkspaceSetLimitsParams{WorkspaceID: string(w.wsp), WatchesPerPrincipal: &ten,
			WatchesPerWorkspace: &six})
		return err
	})
	refused(core.SettingWatchesPerWorkspace, 6)
	// A refusal at the workspace's limit names the principal whose create it was, throttled per principal: another
	// principal's refusal is audited too, so one principal's retries can't hide who else runs into the limit.
	if r := w.audited(EventWatchLimitReached); len(r) != 4 || r[3].Fields["principal"] != string(w.owner) ||
		r[3].Fields["count"] != 6 {
		t.Fatalf("workspace reached: %+v", r)
	}
	q := w.user(w.newUser(), "")
	if _, err := w.create(q, w.subscription(q, "full"), project42, "issue.updated"); settingOf(err) != core.SettingWatchesPerWorkspace {
		t.Fatalf("another principal at the workspace's limit: %v", err)
	}
	if r := w.audited(EventWatchLimitReached); len(r) != 5 || r[4].Fields["principal"] != string(q.Root()) {
		t.Fatalf("another principal's refusal: %+v", r)
	}
}

// Pause and resume by the owner: a paused watch holds no source; resuming evaluates policy again.
func TestWatchPauseResume(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	got, err := w.watches.Pause(w.ctx, p, wt.ID)
	if err != nil || got.Status != core.WatchPaused || got.PausedReason != core.PauseUser || got.SourceStatus != "" {
		t.Fatalf("pause: %+v %v", got, err)
	}
	if w.liveSources() != 0 {
		t.Fatal("paused watch holds a source")
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeAsk}
	}
	if _, err := w.watches.Resume(w.ctx, p, wt.ID); codeOf(err) != problem.WatchNotAllowed {
		t.Fatalf("resume under ask: %v", err)
	}
	w.policy.Func = nil
	got, err = w.watches.Resume(w.ctx, p, wt.ID)
	if err != nil || got.Status != core.WatchActive || got.SourceStatus == "" {
		t.Fatalf("resume: %+v %v", got, err)
	}
	w.sync()
	if got, _ = w.watches.Get(w.ctx, p, wt.ID); got.SourceStatus != core.SourceActive {
		t.Fatalf("source status = %s", got.SourceStatus)
	}
}

// Enforcement: a disabled connection and a revoked token family pause the watches they carry.
func TestWatchEnforce(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	a := w.mustCreate(p, sub, project42, "issue.updated")
	fam := "fam_" + "aaaaaaaaaaaaaaaaaaaaaaaaaa"
	pf := w.user(w.newUser(), "")
	pf.Family = core.FamilyID(fam)
	fsub := w.subscription(pf, "full")
	b := w.mustCreate(pf, fsub, project42, "issue.updated")
	// The family doesn't exist (gone counts as revoked): Enforce pauses b only.
	if n, err := w.watches.Enforce(w.ctx, w.wsp); err != nil || n != 1 {
		t.Fatalf("Enforce = %d, %v", n, err)
	}
	if got, _ := w.watches.Get(w.ctx, pf, b.ID); got.PausedReason != core.PauseRevoked {
		t.Fatalf("b = %+v", got)
	}
	w.q(func(q *store.Queries) error {
		return q.ConnectionSetStatus(w.ctx, "disabled", w.clock.Now(), string(w.wsp), string(w.con))
	})
	if n, err := w.watches.Enforce(w.ctx, w.wsp); err != nil || n != 1 {
		t.Fatalf("Enforce = %d, %v", n, err)
	}
	if got, _ := w.watches.Get(w.ctx, p, a.ID); got.PausedReason != core.PauseConnection {
		t.Fatalf("a = %+v", got)
	}
}

// Sync: a refused proposal fails the source with the broker's code; an unreachable broker leaves it for later;
// BrokerUp proposes what is pending; Renew renews live sources and proposes lapsed ones again.
func TestSourceSync(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.tunnel.Unavailable = true
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sources.Wait()
	if s := w.source(wt.Source); s.Sync != "propose" || s.Status != "pending" {
		t.Fatalf("source = %+v", s)
	}
	w.tunnel.Unavailable = false
	if err := w.sources.BrokerUp(w.ctx, w.wsp, "brk_test", 0); err != nil || len(w.tunnel.proposals()) != 0 {
		t.Fatalf("a broker without the watch protocol got sources: %v", err)
	}
	if err := w.sources.BrokerUp(w.ctx, w.wsp, "brk_test", 1); err != nil {
		t.Fatal(err)
	}
	if s := w.source(wt.Source); s.Sync != "none" || s.Status != "active" {
		t.Fatalf("after BrokerUp: %+v", s)
	}
	w.clock.Advance(time.Hour)
	if err := w.sources.Renew(w.ctx, w.wsp); err != nil || len(w.tunnel.Renewals) != 1 ||
		w.tunnel.Renewals[0].GetExpUnix() != w.clock.Now().Add(SourceLifetime).Unix() {
		t.Fatalf("renew: %v %+v", err, w.tunnel.Renewals)
	}
	w.clock.Advance(2 * SourceLifetime)
	if err := w.sources.Renew(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if s := w.source(wt.Source); s.Sync != "propose" || s.StateReason != "lapsed" {
		t.Fatalf("lapsed source = %+v", s)
	}
	w.sources.Wait()
	w.tunnel.Status, w.tunnel.Code = "refused", "ceiling_denies\x00!"
	w.sync()
	s := w.source(wt.Source)
	if s.Status != "failing" || s.StateReason != "ceiling_denies" || s.Sync != "none" {
		t.Fatalf("refused source = %+v", s)
	}
	if e := w.audited(core.EventSourceFailing); len(e) != 1 {
		t.Fatalf("source.failing = %d", len(e))
	}
}

// More sources than one read takes can't be told to their broker, and never will be. One that comes after them all is, in the same
// Sync.
func TestSourcesThatFailDontKeepTheOthers(t *testing.T) {
	w := newWorld(t)
	srcs := w.untold(5)
	w.sources.batch = 2
	w.tunnel.Hook = func(_ context.Context, source string) error {
		if source != srcs[4] {
			return kelso.New(problem.BrokerUnavailable, "")
		}
		return nil
	}
	w.sync()
	for n, id := range srcs {
		if got, want := w.source(core.SourceID(id)).Sync, map[bool]string{true: "none", false: "propose"}[n == 4]; got != want {
			t.Errorf("source %d is %q, want %q", n, got, want)
		}
	}
}

// A broker that lets a proposal run out of time isn't asked again in the same Sync.
func TestASilentBrokerIsAskedOnce(t *testing.T) {
	w := newWorld(t)
	w.untold(3)
	w.sources.timeout = 50 * time.Millisecond
	asked := 0
	w.tunnel.Hook = func(ctx context.Context, _ string) error {
		asked++
		<-ctx.Done()
		return ctx.Err()
	}
	w.sync()
	if asked != 1 {
		t.Errorf("asked %d times", asked)
	}
}

// A Sync whose time is over goes on behind the last source in the next one, and then around.
func TestASyncGoesOnWhereTheLastOneEnded(t *testing.T) {
	w := newWorld(t)
	srcs := w.untold(3)
	ctx, cancel := context.WithCancel(w.ctx)
	var asked []string
	w.tunnel.Hook = func(_ context.Context, source string) error {
		asked = append(asked, source)
		if len(asked) == 1 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if _, err := w.sources.Sync(ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	w.sync()
	if want := []string{srcs[0], srcs[1], srcs[2], srcs[0]}; !slices.Equal(asked, want) {
		t.Errorf("asked about %v, want %v", asked, want)
	}
}

// A Sync tries nothing twice: when it comes around to what the one before had tried, what failed a moment ago waits for the next.
func TestASyncTriesNoSourceTwice(t *testing.T) {
	w := newWorld(t)
	srcs := w.untold(3)
	ctx, cancel := context.WithCancel(w.ctx)
	var asked []string
	w.tunnel.Hook = func(_ context.Context, source string) error {
		asked = append(asked, source)
		switch {
		case len(asked) == 1:
			cancel()
			return context.Canceled
		case source == srcs[1]:
			return kelso.New(problem.BrokerUnavailable, "")
		}
		return nil
	}
	if _, err := w.sources.Sync(ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	w.sync()
	if want := []string{srcs[0], srcs[1], srcs[2], srcs[0]}; !slices.Equal(asked, want) {
		t.Errorf("asked about %v, want %v", asked, want)
	}
}

// A source that its broker was told of in a Sync that was cut off, and whose last watch goes then, is removed there before anything
// else is told.
func TestARemovalWaitsForNoOtherSource(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.tunnel.Unavailable = true
	var made []core.Watch
	for i := range 3 {
		w.clock.Advance(time.Second)
		made = append(made, w.mustCreate(p, sub, map[string]any{"project": i + 1}, "issue.updated"))
	}
	w.tunnel.Unavailable = false
	ctx, cancel := context.WithCancel(w.ctx)
	var asked []string
	w.tunnel.Hook = func(_ context.Context, source string) error {
		if asked = append(asked, source); len(asked) == 2 && ctx.Err() == nil {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if n, err := w.sources.Sync(ctx, w.wsp); n != 1 || err != nil {
		t.Fatalf("%d settled, %v", n, err)
	}
	asked = nil
	if err := w.watches.Delete(w.ctx, p, made[0].ID); err != nil {
		t.Fatal(err)
	}
	w.sync() // after the one that the removal has begun
	if len(asked) != 3 || asked[0] != string(made[0].Source) {
		t.Errorf("asked about %v, want %s first", asked, made[0].Source)
	}
}

// untold makes n sources that no broker was told about, in the order in which a Sync takes them.
func (w *world) untold(n int) (srcs []string) {
	w.t.Helper()
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.tunnel.Unavailable = true
	for i := range n {
		w.clock.Advance(time.Second)
		srcs = append(srcs, string(w.mustCreate(p, sub, map[string]any{"project": i + 1}, "issue.updated").Source))
	}
	w.tunnel.Unavailable = false
	return srcs
}

// The broker clips a source's lifetime by its own clock. The gateway goes by what the broker stored: once that is over the
// source has lapsed there, and is proposed again instead of renewed.
func TestAClippedSourceLapsesWithTheBrokers(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	w.tunnel.Status = "clipped"
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	w.sync()
	if s := w.source(wt.Source); s.Sync != "propose" || s.Status != "pending" {
		t.Fatalf("clipped to an unknown lifetime: %+v", s)
	}
	w.tunnel.Status, w.tunnel.Behind = "", time.Hour
	w.sync()
	want := w.clock.Now().Add(SourceLifetime - time.Hour)
	if s := w.source(wt.Source); s.Sync != "none" || s.Status != "active" || s.Exp.Unix() != want.Unix() {
		t.Fatalf("source = %+v, want it until %v", s, want)
	}
	w.clock.Advance(SourceLifetime - 30*time.Minute)
	if err := w.sources.Renew(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if s := w.source(wt.Source); s.StateReason != "lapsed" || len(w.tunnel.Renewals) != 0 {
		t.Fatalf("after the broker dropped it: %+v, %d renewals", s, len(w.tunnel.Renewals))
	}
}

// The source record proposed is valid for the broker, and its args are the dCBOR of the canonical arguments.
func TestSourceRecordShape(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	w.mustCreate(p, sub, map[string]any{"labels": []any{"z", "y"}, "project": 7}, "issue.commented")
	w.sync()
	props := w.tunnel.proposals()
	rec, err := brokerlocal.DecodeSource(props[0].GetObject())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := brokerlocal.Marshal(map[string]any{"labels": []any{"y", "z"}, "project": int64(7)})
	if string(rec.Args) != string(want) || rec.CapS != 60 || rec.Exp != uint64(w.clock.Now().Add(SourceLifetime).Unix()) {
		t.Fatalf("record = %+v", rec)
	}
	s := w.source(core.SourceID(rec.ID))
	if h := sha256.Sum256(rec.Args); !slices.Equal(h[:], s.ArgsHash) {
		t.Fatal("args hash")
	}
}

// fakesApps is an AppRegistry with only ConsentOf.
type fakesApps struct {
	core.AppRegistry
	consents []core.AppConsent
}

func (a *fakesApps) ConsentOf(_ context.Context, _ core.WorkspaceID, _ core.UserID, app core.AppID) (core.AppConsent, error) {
	for _, c := range a.consents {
		if c.App == app {
			return c, nil
		}
	}
	return core.AppConsent{}, kelso.New(problem.NotFound, "")
}

// A user acting as themself in a web session (a member's: events:read, no events:watch) lists, pauses and deletes
// every watch rooted at them, whichever of their apps created it, but no one else's, and can't resume or change one.
func TestWatchesOfTheUsersOwnWebSession(t *testing.T) {
	w := newWorld(t)
	y := w.newUser()
	appX := w.user(y, "app_x")
	mine := w.mustCreate(appX, w.subscription(appX, "full"), project42, "issue.updated")
	z := w.newUser()
	appZ := w.user(z, "app_x")
	theirs := w.mustCreate(appZ, w.subscription(appZ, "full"), project42, "issue.updated")

	web := core.Principal{Workspace: w.wsp, ID: core.PrincipalID(y), Kind: ids.KindUser, Level: "standard",
		Roles: []string{"member"}, Scopes: []string{core.ScopeEventsRead, core.ScopeOpsRead}, WebSession: "wss_y",
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(y)}}}
	page, err := w.watches.List(w.ctx, web, core.WatchFilter{})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != mine.ID {
		t.Fatalf("the user's list: %+v %v", page, err)
	}
	if _, err := w.watches.Pause(w.ctx, web, theirs.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("paused another user's watch: %v", err)
	}
	if err := w.watches.Delete(w.ctx, web, theirs.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("deleted another user's watch: %v", err)
	}
	if got, err := w.watches.Pause(w.ctx, web, mine.ID); err != nil || got.PausedReason != core.PauseUser {
		t.Fatalf("pause own: %+v %v", got, err)
	}
	if _, err := w.watches.Resume(w.ctx, web, mine.ID); codeOf(err) != problem.InsufficientScope {
		t.Fatalf("resume without events:watch: %v", err)
	}
	// A token of the same user (not their web session) controls only its own client's watches.
	token := w.user(y, "")
	if err := w.watches.Delete(w.ctx, token, mine.ID); codeOf(err) != problem.NotFound {
		t.Fatalf("a token deleted its app's watch: %v", err)
	}
	// And only with events:watch: events:read, which every token holds, doesn't pause or delete even the client's own.
	appRead := appX
	appRead.Scopes = []string{core.ScopeEventsRead}
	if _, err := w.watches.Pause(w.ctx, appRead, mine.ID); codeOf(err) != problem.InsufficientScope {
		t.Fatalf("pause with events:read alone: %v", err)
	}
	if err := w.watches.Delete(w.ctx, appRead, mine.ID); codeOf(err) != problem.InsufficientScope {
		t.Fatalf("delete with events:read alone: %v", err)
	}
	if err := w.watches.Delete(w.ctx, web, mine.ID); err != nil {
		t.Fatalf("delete own: %v", err)
	}
}

// Two creates at once at one below a limit: the workspace's lock serialises the count, so one is created and the
// other refused, never both (per principal and per workspace).
func TestWatchLimitConcurrentCreates(t *testing.T) {
	w := newWorld(t)
	w.watches.cfg.Limits.PerOwner = 4
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	for range 3 {
		w.mustCreate(p, sub, project42, "issue.updated")
	}
	race := func(ps []core.Principal, subs []core.SubscriptionID) (created, refused int) {
		t.Helper()
		errs := make(chan error, len(ps))
		for i := range ps {
			go func() {
				_, err := w.create(ps[i], subs[i], project42, "issue.updated")
				errs <- err
			}()
		}
		for range ps {
			switch err := <-errs; {
			case err == nil:
				created++
			case codeOf(err) == problem.LimitExceeded:
				refused++
			default:
				t.Fatalf("create: %v", err)
			}
		}
		return created, refused
	}
	if c, r := race([]core.Principal{p, p}, []core.SubscriptionID{sub, sub}); c != 1 || r != 1 {
		t.Fatalf("per principal at limit-1: %d created, %d refused", c, r)
	}
	// The workspace holds 4; at 5 two other principals race for the last.
	w.watches.cfg.Limits.PerWorkspace = 5
	a, b := w.user(w.newUser(), ""), w.user(w.newUser(), "")
	if c, r := race([]core.Principal{a, b}, []core.SubscriptionID{w.subscription(a, "full"), w.subscription(b, "full")}); c != 1 || r != 1 {
		t.Fatalf("per workspace at limit-1: %d created, %d refused", c, r)
	}
}

// The refusal of the subscription limit is audited also when its caller went away as the refused create rolled back.
func TestSubscriptionLimitAuditedWhenTheCallerIsGone(t *testing.T) {
	w := newWorld(t)
	gone, leave := context.WithCancel(w.ctx)
	leave()
	w.sink.limitReached(gone, w.wsp, limitHit{setting: core.SettingSubscriptionsPerPrincipal, limit: 2, count: 2,
		owner: core.OwnerKey{Root: core.PrincipalID(w.owner), Client: "cli"}}, w.clock.Now())
	if r := w.audited(EventSubscriptionLimitReached); len(r) != 1 || r[0].Fields["count"] != 2 {
		t.Fatalf("reached, the caller gone: %+v", r)
	}
}

// Pausing, resuming or saving a watch that is so already changes nothing, so it is no use: a client may repeat it on a timer.
func TestOnlyAChangeOfAWatchIsUse(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.newUser(), "app_x")
	id := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated").ID
	pause := func(ctx context.Context) error { _, err := w.watches.Pause(ctx, p, id); return err }
	resume := func(ctx context.Context) error { _, err := w.watches.Resume(ctx, p, id); return err }
	save := func(evs ...string) func(context.Context) error {
		return func(ctx context.Context) error {
			_, err := w.watches.Update(ctx, p, id, core.WatchPatch{Events: evs})
			return err
		}
	}
	for _, c := range []struct {
		what string
		do   func(context.Context) error
		used bool
	}{
		{"saved as it was", save("issue.updated"), false}, {"other events", save("issue.commented", "issue.updated"), true},
		{"resumed while active", resume, false}, {"paused", pause, true}, {"paused again", pause, false}, {"resumed", resume, true},
	} {
		ctx, used := accessuse.With(w.ctx)
		if err := c.do(ctx); err != nil || used() != c.used {
			t.Errorf("%s: %v, use %v", c.what, err, used())
		}
	}
}
