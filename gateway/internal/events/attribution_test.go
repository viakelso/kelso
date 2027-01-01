package events

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"testing"
	"testing/fstest"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/attribution"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// attributedWorld is a world whose kind declares a subject ({project} from the watch, {issue} from the item's id),
// whose connection's account is "u-self", and whose intake finds write marks.
func attributedWorld(t *testing.T) (*world, *attribution.Log) {
	t.Helper()
	w := newWorld(t)
	k, err := w.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	k.Spec.Subject = &manifest.WatchSubject{ID: "the issue's id",
		Args: map[string]string{"project": "{args.project}", "issue": "/id"}, Ops: []string{"gitlab.issue.close"}}
	m := testManifest()
	ws := m.Watches[testKind]
	ws.Subject = k.Spec.Subject
	m.Watches[testKind] = ws
	log := attribution.NewLog(attribution.NewIndex(&m), w.clock)
	w.intake.cfg.Writes = log
	if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"account.sql": {Data: []byte(
		"-- +goose Up\nUPDATE connections SET account_id = 'u-self' WHERE id = '" + string(w.con) + "';\n")}}); err != nil {
		t.Fatal(err)
	}
	return w, log
}

// mark records a write of issue 1 of project 42 by p, now.
func (w *world) mark(log *attribution.Log, p core.Principal) {
	w.t.Helper()
	d := core.Descriptor{Workspace: w.wsp, Principal: p, Connection: core.ConnectionRef{ID: w.con, Connector: "gitlab"},
		Op: &core.OpRef{ID: "gitlab.issue.close", Version: 1, Kind: "write"}, Args: map[string]any{"project": 42, "issue": "1"}}
	w.q(func(q *store.Queries) error {
		return log.RecordWrite(w.ctx, q, core.CallID(ids.New(ids.PrefixCall)), d)
	})
}

// TestIntakeAttribution: an event carries subject.args from the watch's arguments and its item, and actor.self when the
// service names the connection's account. actor.via names a write kelso executed on the item within the window for
// another chain of the subscriber's own user: an app's own write is not shown to that app but is to the user's CLI; an
// agent's write is shown to both; another user sees no via; a change by someone else or outside the window gets none.
func TestIntakeAttribution(t *testing.T) {
	w, log := attributedWorld(t)
	cli := w.user(w.owner, "")
	board := w.user(w.owner, "app_board")
	other := w.user(w.newUser(), "")
	subCLI, subBoard, subOther := w.subscription(cli, "full"), w.subscription(board, "full"), w.subscription(other, "full")
	wt := w.mustCreate(cli, subCLI, project42, "issue.updated")
	wb := w.mustCreate(board, subBoard, project42, "issue.updated")
	wo := w.mustCreate(other, subOther, project42, "issue.updated")
	w.sync()
	infos, err := w.watches.Kinds(w.ctx, cli, string(w.con))
	if err != nil || len(infos) != 1 || infos[0].Subject == nil ||
		!slices.Equal(infos[0].Subject.Args, []string{"issue", "project"}) ||
		!slices.Equal(infos[0].Subject.Ops, []string{"gitlab.issue.close"}) {
		t.Fatalf("kinds = %+v, %v", infos, err)
	}
	agent := core.Principal{Workspace: w.wsp, ID: "agt_runner", Kind: ids.KindAgent, App: "app_board",
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner), "agt_runner"}}}
	w.mark(log, board)

	f := fed{world: w}
	// The app's watch has its own source: both poll the same changes.
	both := func(seq uint64, items ...json.RawMessage) {
		t.Helper()
		for _, src := range []core.SourceID{wt.Source, wb.Source} {
			f.send(batch(src, 1, seq, false, page(items...)))
		}
	}
	both(1,
		issue(1, "2026-12-06T09:00:30Z", "", map[string]any{"author": "u-self"}),
		issue(2, "2026-12-06T09:00:30Z", "", map[string]any{"author": "u-self"}))
	f.send(batch(wo.Source, 1, 1, false, page(issue(1, "2026-12-06T09:00:30Z", "", map[string]any{"author": "u-self"}))))
	byID := func(bs []Body) map[string]Body {
		m := map[string]Body{}
		for _, b := range bs {
			m[b.Subject.ID] = b
		}
		return m
	}
	c, b, o := byID(w.read(cli, subCLI)), byID(w.read(board, subBoard)), byID(w.read(other, subOther))
	if len(c) != 2 || len(b) != 2 || len(o) != 1 {
		t.Fatalf("queued %d, %d, %d", len(c), len(b), len(o))
	}
	want := map[string]any{"project": float64(42), "issue": float64(1)}
	for name, ev := range map[string]Body{"cli": c["1"], "board": b["1"], "other": o["1"]} {
		if ev.Actor == nil || !ev.Actor.Self || len(ev.Subject.Args) != 2 || ev.Subject.Args["project"] != want["project"] ||
			ev.Subject.Args["issue"] != want["issue"] {
			t.Fatalf("%s: actor %+v args %v", name, ev.Actor, ev.Subject.Args)
		}
	}
	if v := c["1"].Actor.Via; v == nil || *v != (attribution.Via{Kind: "app", App: "app_board"}) {
		t.Fatalf("cli via = %+v", v)
	}
	if v := b["1"].Actor.Via; v != nil {
		t.Fatalf("the board sees its own write: %+v", v)
	}
	if v := o["1"].Actor.Via; v != nil {
		t.Fatalf("another user sees %+v", v)
	}
	if v := c["2"].Actor.Via; v != nil {
		t.Fatalf("an unwritten item has via %+v", v)
	}

	// An agent's write is shown to the app too; a change by someone else, or later than the window, has none.
	w.mark(log, agent)
	both(2,
		issue(1, "2026-12-06T09:01:00Z", "", map[string]any{"author": "u-self"}))
	evs := w.read(board, subBoard)
	if last := evs[len(evs)-1]; last.Actor.Via == nil || *last.Actor.Via != (attribution.Via{Kind: "agent", App: "app_board"}) {
		t.Fatalf("board via = %+v", last.Actor.Via)
	}
	both(3,
		issue(1, "2026-12-06T09:01:10Z", "", map[string]any{"author": "u-else"}),
		issue(3, "2026-12-06T09:01:10Z", "", nil))
	evs = w.read(cli, subCLI)
	for _, ev := range evs[len(evs)-2:] {
		if ev.Actor != nil && (ev.Actor.Self || ev.Actor.Via != nil) {
			t.Fatalf("someone else's change: %+v", ev.Actor)
		}
	}
	both(4, issue(1, "2026-12-06T09:30:00Z", "", map[string]any{"author": "u-self"}))
	evs = w.read(cli, subCLI)
	if last := evs[len(evs)-1]; !last.Actor.Self || last.Actor.Via != nil {
		t.Fatalf("outside the window: %+v", last.Actor)
	}

	// Prune sweeps expired marks with the batch records.
	w.clock.Advance(attribution.Retention + BatchRetention)
	if _, err := w.intake.Prune(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	var left []attribution.Mark
	w.q(func(q *store.Queries) error {
		var err error
		left, err = log.Marks(w.ctx, q, w.wsp, w.con, core.PrincipalID(w.owner),
			[][32]byte{attribution.Key(w.con, testItem, map[string]string{"project": "42", "issue": "1"})},
			w.clock.Now().Add(-48*BatchRetention), w.clock.Now())
		return err
	})
	if len(left) != 0 {
		t.Fatalf("marks left: %+v", left)
	}
}

// A kind without a subject gives no args and no via, and an unknown account no self.
func TestIntakeAttributionAbsent(t *testing.T) {
	f := newFed(t)
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:00:30Z", "", map[string]any{"author": "u-self"}))))
	evs := f.read(f.p, f.sub)
	if len(evs) != 1 || evs[0].Actor == nil || evs[0].Actor.Self || evs[0].Actor.Via != nil || evs[0].Subject.Args != nil {
		t.Fatalf("event = %+v", evs)
	}
}

// maskingFilter is the content filter with a data rule per app: for a principal acting with one of masks' apps, it
// masks every value of the named keys in the item, as a data rule masks an email or an id.
type maskingFilter struct {
	core.ContentFilter
	masks map[string]string // app → key
}

func (f maskingFilter) FilterResponse(ctx context.Context, conn screen.Connection, op screen.Op, fm screen.FieldMap,
	output []byte) (screen.FilteredOutput, screen.Screening) {
	out, sc := f.ContentFilter.FilterResponse(ctx, conn, op, fm, output)
	key, ok := f.masks[op.App]
	if !ok {
		return out, sc
	}
	var v any
	if err := json.Unmarshal(out.JSON, &v); err != nil {
		return out, sc
	}
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, e := range t {
				if k == key {
					t[k] = "[kelso:masked]"
					continue
				}
				walk(e)
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	out.JSON, _ = json.Marshal(v)
	return out, sc
}

// TestIntakeAttributionFollowsScreening: on one batch, a subscriber whose screening masks the item's id gets no
// subject.args while one whose screening leaves it gets them; a subscriber whose screening masks the actor's id gets
// neither actor.self nor actor.via (they would disclose the masked actor as the connection's own account); a thin
// subscriber gets no args, no actor and so no self or via.
func TestIntakeAttributionFollowsScreening(t *testing.T) {
	w, log := attributedWorld(t)
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: &fakes.OpRuntime{}, Policy: w.policy,
		Approvals: &fakes.ApprovalService{}, Audit: w.audit, Tx: w.st.WithWorkspace, Clock: w.clock,
		Filter: maskingFilter{ContentFilter: filter.New(), masks: map[string]string{"app_maskid": "id", "app_maskactor": "author"}}})
	if err != nil {
		t.Fatal(err)
	}
	w.intake.cfg.Screen = pl
	cli, maskID, maskActor := w.user(w.owner, ""), w.user(w.owner, "app_maskid"), w.user(w.owner, "app_maskactor")
	subs := map[string]core.SubscriptionID{"cli": w.subscription(cli, "full"), "maskid": w.subscription(maskID, "full"),
		"maskactor": w.subscription(maskActor, "full"), "thin": w.subscription(cli, "none")}
	owners := map[string]core.Principal{"cli": cli, "maskid": maskID, "maskactor": maskActor, "thin": cli}
	srcs := map[core.SourceID]bool{} // the workspace's and each app's
	for name, sub := range subs {
		srcs[w.mustCreate(owners[name], sub, project42, "issue.updated").Source] = true
	}
	w.sync()
	w.mark(log, core.Principal{Workspace: w.wsp, ID: "agt_runner", Kind: ids.KindAgent,
		Chain: core.Chain{IDs: []core.PrincipalID{core.PrincipalID(w.owner), "agt_runner"}}})

	f := fed{world: w}
	for src := range srcs {
		f.send(batch(src, 1, 1, false, page(issue(1, "2026-12-06T09:00:30Z", "", map[string]any{"author": "u-self"}))))
	}
	got := map[string]Body{}
	for name, sub := range subs {
		evs := w.read(owners[name], sub)
		if len(evs) != 1 {
			t.Fatalf("%s: %d events", name, len(evs))
		}
		// The item's version is metadata like the event's time: every subscriber gets it, a thin one too.
		if evs[0].Subject.Version == "" {
			t.Errorf("%s: no subject.version", name)
		}
		got[name] = evs[0]
	}
	if c := got["cli"]; len(c.Subject.Args) != 2 || c.Actor == nil || !c.Actor.Self || c.Actor.Via == nil {
		t.Fatalf("cli: args %v actor %+v", c.Subject.Args, c.Actor)
	}
	if m := got["maskid"]; m.Subject.Args != nil || m.Actor == nil || !m.Actor.Self {
		t.Fatalf("masked id: args %v actor %+v", m.Subject.Args, m.Actor)
	}
	if m := got["maskactor"]; m.Actor == nil || m.Actor.ID != "" || m.Actor.Self || m.Actor.Via != nil || len(m.Subject.Args) != 2 {
		t.Fatalf("masked actor: args %v actor %+v", m.Subject.Args, m.Actor)
	}
	if th := got["thin"]; th.Subject.Args != nil || th.Actor != nil || th.Item != nil {
		t.Fatalf("thin: %+v", th)
	}
}

// accountKind is the test kind recording the connection account and config its normaliser sees.
type accountKind struct {
	testWatchKind
	seen    []string
	configs []map[string]string
}

func (a *accountKind) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	a.seen = append(a.seen, ctx.Connection().Account)
	a.configs = append(a.configs, ctx.Connection().Config)
	return a.testWatchKind.Normalize(ctx, page)
}

// TestIntakeNormalizeGetsConfig: the intake hands the normaliser the connection's config, as op code gets it, so a
// watch's items follow the connection's settings (Google's sizes) and its events the settings that type them (mail's
// sent folder).
func TestIntakeNormalizeGetsConfig(t *testing.T) {
	w := newWorld(t)
	if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"config.sql": {Data: []byte(
		"-- +goose Up\nUPDATE connections SET config = '{\"max_items\": \"7\"}' WHERE id = '" + string(w.con) + "';\n")}}); err != nil {
		t.Fatal(err)
	}
	k, err := w.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	ak := &accountKind{}
	k.Impl = ak
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	f := fed{world: w}
	f.send(batch(wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:00:30Z", "", nil))))
	if len(ak.configs) != 1 || !maps.Equal(ak.configs[0], map[string]string{"max_items": "7"}) {
		t.Fatalf("normaliser saw config %v", ak.configs)
	}
}

// TestIntakeNormalizeGetsAccount: the intake hands the normaliser the connection's pinned account, as canonicalisation
// gets it, so a kind can tell its account's items from others' (jira's left_involvement); with no account reported it
// sees "".
func TestIntakeNormalizeGetsAccount(t *testing.T) {
	w, _ := attributedWorld(t)
	k, err := w.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	ak := &accountKind{}
	k.Impl = ak
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	f := fed{world: w}
	f.send(batch(wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:00:30Z", "", nil))))
	if !slices.Equal(ak.seen, []string{"u-self"}) {
		t.Fatalf("normaliser saw accounts %q", ak.seen)
	}
	if evs := w.read(p, sub); len(evs) != 1 {
		t.Fatalf("queued %d", len(evs))
	}

	g := newFed(t)
	gk, err := g.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		t.Fatal(err)
	}
	none := &accountKind{}
	gk.Impl = none
	g.send(batch(g.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:00:30Z", "", nil))))
	if !slices.Equal(none.seen, []string{""}) {
		t.Fatalf("without an account the normaliser saw %q", none.seen)
	}
}

// TestIntakeKnowsTheAccountByTheIDItActsAs: Notion names the integration's bot as the author of kelso's own writes, not
// the workspace and person the account id is. Compared with the account id, they would all look like somebody else's.
func TestIntakeKnowsTheAccountByTheIDItActsAs(t *testing.T) {
	w, _ := attributedWorld(t)
	if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"acts.sql": {Data: []byte(
		"-- +goose Up\nUPDATE connections SET account_id = 'workspace:person', account_acts_as = 'u-self' WHERE id = '" + string(w.con) + "';\n")}}); err != nil {
		t.Fatal(err)
	}
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	f := fed{world: w}
	f.send(batch(wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:00:30Z", "", map[string]any{"author": "u-self"}))))
	if evs := w.read(p, sub); len(evs) != 1 || evs[0].Actor == nil || !evs[0].Actor.Self {
		t.Fatalf("the connection's own change: %+v", evs)
	}
}
