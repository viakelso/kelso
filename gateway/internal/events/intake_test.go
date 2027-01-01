package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"

	"pgregory.net/rapid"
	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// fed is a world with one active, synced watch of project 42 feeding a full subscription.
type fed struct {
	*world
	p   core.Principal
	sub core.SubscriptionID
	wt  core.Watch
}

func newFed(t *testing.T, evs ...string) fed {
	t.Helper()
	return newWorld(t).fed(evs...)
}

func (w *world) fed(evs ...string) fed {
	w.t.Helper()
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	if len(evs) == 0 {
		evs = []string{"issue.updated", "issue.closed", "issue.commented"}
	}
	wt := w.mustCreate(p, sub, project42, evs...)
	w.sync()
	return fed{world: w, p: p, sub: sub, wt: wt}
}

func (f fed) send(b *brokerv1.WatchBatch) *brokerv1.WatchAck {
	f.t.Helper()
	ack, err := f.intake.Batch(f.ctx, f.wsp, "brk_test", b)
	if err != nil {
		f.t.Fatal(err)
	}
	return ack
}

// Events that arrive go to the workspace of the broker that sent them, and to no other: also when a broker and a
// connection of another workspace have the same ids and it names that workspace's source.
func TestEventsArriveInTheirWorkspace(t *testing.T) {
	f := newFed(t)
	o := f.second().fed("issue.updated")
	b := batch(o.wt.Source, 1, 1, false, page(issue(1, "2026-12-06T09:01:00Z", "updated", nil)))
	if ack := f.send(b); !ack.GetRejected() || ack.GetReason() != RejectForeignSource {
		t.Fatalf("a batch for another workspace's source: %+v", ack)
	}
	if n, m := len(f.read(f.p, f.sub)), len(o.read(o.p, o.sub)); n != 0 || m != 0 {
		t.Fatalf("%d and %d events of a refused batch", n, m)
	}
	if ack := o.send(b); ack.GetRejected() {
		t.Fatalf("a batch of the second workspace: %+v", ack)
	}
	if n, m := len(f.read(f.p, f.sub)), len(o.read(o.p, o.sub)); n != 0 || m != 1 {
		t.Fatalf("%d events in the other workspace, %d in its own, want 0 and 1", n, m)
	}
}

func eventIDs(bs []Body) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = b.ID
	}
	return out
}

// Acceptance (at-least-once): a batch re-sent after a crash before WatchAck gives the same ids, and the queue keeps
// one copy; re-sent under a new epoch with extra items, the new items are queued and the old kept once.
func TestIntakeAtLeastOnce(t *testing.T) {
	f := newFed(t)
	pg := page(issue(1, "2026-12-01T10:00:00Z", "", nil), issue(2, "2026-12-01T10:01:00Z", "close", nil))
	b := batch(f.wt.Source, 1, 1, false, pg)
	ack := f.send(b)
	if ack.GetRejected() || ack.GetSeq() != 1 || ack.GetEpoch() != 1 || ack.GetSourceId() != string(f.wt.Source) {
		t.Fatalf("ack = %+v", ack)
	}
	first := f.read(f.p, f.sub)
	if len(first) != 2 || first[0].Type != "issue.updated" || first[1].Type != "issue.closed" {
		t.Fatalf("queued = %+v", first)
	}
	// Re-sent unchanged (the ack was lost): acked, nothing new.
	if ack := f.send(batch(f.wt.Source, 1, 1, false, pg)); ack.GetRejected() {
		t.Fatalf("re-sent ack = %+v", ack)
	}
	if len(f.audited(core.EventWatchBatch)) != 1 {
		t.Fatal("a re-sent batch was processed again")
	}
	// The gateway's dedupe record is gone (a crash between enqueue and the commit can't happen in one tx; the
	// queue's own dedupe is what holds then): processed again, same ids, one copy.
	f.q(func(q *store.Queries) error {
		_, err := q.WatchBatchPrune(f.ctx, string(f.wsp), f.clock.Now().Add(time.Hour))
		return err
	})
	f.send(batch(f.wt.Source, 1, 1, false, pg))
	again := f.read(f.p, f.sub)
	if strings.Join(eventIDs(again), ",") != strings.Join(eventIDs(first), ",") {
		t.Fatalf("ids changed: %v then %v", eventIDs(first), eventIDs(again))
	}
	// A new epoch re-polls from the stored cursor and finds one more change.
	pg2 := page(issue(1, "2026-12-01T10:00:00Z", "", nil), issue(2, "2026-12-01T10:01:00Z", "close", nil),
		issue(3, "2026-12-01T10:02:00Z", "comment", nil))
	f.send(batch(f.wt.Source, 2, 1, false, pg2))
	all := f.read(f.p, f.sub)
	if len(all) != 3 || all[2].Subject.ID != "3" || strings.Join(eventIDs(all[:2]), ",") != strings.Join(eventIDs(first), ",") {
		t.Fatalf("after new epoch: %v", eventIDs(all))
	}
	if s := f.source(f.wt.Source); s.Epoch != 2 {
		t.Fatalf("source epoch = %d", s.Epoch)
	}
	// An updated issue is a new event (its version is part of the id).
	f.send(batch(f.wt.Source, 2, 2, false, page(issue(1, "2026-12-01T11:00:00Z", "", nil))))
	if all = f.read(f.p, f.sub); len(all) != 4 || all[3].ID == all[0].ID || all[3].Subject.Ref != all[0].Subject.Ref {
		t.Fatalf("new version: %+v", all)
	}
}

// A batch re-using (source, epoch, seq) with other content is processed (the queue dedupes) and audited as a
// mismatch.
func TestIntakeBatchMismatch(t *testing.T) {
	f := newFed(t)
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil), issue(9, "2026-12-01T10:00:00Z", "", nil))))
	if e := f.audited(core.EventWatchBatchMismatch); len(e) != 1 || e[0].Fields["source"] != string(f.wt.Source) {
		t.Fatalf("mismatch = %+v", e)
	}
	if evs := f.read(f.p, f.sub); len(evs) != 2 {
		t.Fatalf("queued %d, want 2", len(evs))
	}
}

// Rejections: a source another broker holds (or nobody does), a hash that doesn't match, an unparseable page.
func TestIntakeRejects(t *testing.T) {
	f := newFed(t)
	good := page(issue(1, "2026-12-01T10:00:00Z", "", nil))
	if ack, err := f.intake.Batch(f.ctx, f.wsp, "brk_other", batch(f.wt.Source, 1, 1, false, good)); err != nil ||
		ack.GetReason() != RejectForeignSource {
		t.Fatalf("foreign broker: %+v %v", ack, err)
	}
	if ack := f.send(batch("src_unknown", 1, 1, false, good)); ack.GetReason() != RejectForeignSource {
		t.Fatalf("unknown source: %+v", ack)
	}
	b := batch(f.wt.Source, 1, 1, false, good)
	b.BatchHash[0] ^= 1
	if ack := f.send(b); ack.GetReason() != RejectMalformed {
		t.Fatalf("bad hash: %+v", ack)
	}
	if ack := f.send(batch(f.wt.Source, 1, 2, false, []byte("{not json"))); ack.GetReason() != RejectMalformed {
		t.Fatalf("bad page: %+v", ack)
	}
	if ack := f.send(batch(f.wt.Source, 1<<63, 1, false, good)); ack.GetReason() != RejectMalformed {
		t.Fatalf("epoch out of range: %+v", ack)
	}
	if evs := f.read(f.p, f.sub); len(evs) != 0 {
		t.Fatalf("a rejected batch queued %d events", len(evs))
	}
	if _, err := f.intake.Batch(f.ctx, f.wsp, "brk_test", nil); err == nil {
		t.Fatal("nil batch")
	}
}

// Only the event types a watch asked for reach its subscription; types outside the kind are dropped,
// with a gap (TestIntakeRefusedEventIsAGap).
func TestIntakeEventTypes(t *testing.T) {
	f := newFed(t, "issue.closed")
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil),
		issue(2, "2026-12-01T10:00:00Z", "close", nil), issue(3, "2026-12-01T10:00:00Z", "bogus", nil))))
	evs := f.readRaw(f.p, f.sub)
	if len(evs) != 2 || evs[0]["type"] != "issue.closed" || evs[1]["type"] != "subscription.gap" {
		t.Fatalf("queued = %+v", evs)
	}
	if src, _ := evs[0]["source"].(map[string]any); src["watch"] != string(f.wt.ID) ||
		src["connection"] != string(f.con) || src["kind"] != testKind {
		t.Fatalf("queued = %+v", evs)
	}
	if e := f.audited(core.EventWatchBatch); len(e) != 1 || e[0].Fields["dropped"] != 1 || e[0].Fields["items"] != 2 {
		t.Fatalf("watch.batch = %+v", e)
	}
}

// Acceptance: an OTP in an event's item is removed with a marker, as a read would remove it; intake taints nothing
// (no session is raised, the taint is a classification of the item).
func TestIntakeScreensItems(t *testing.T) {
	f := newFed(t)
	taints := &countingTaints{Taints: &fakes.Taints{Clock: f.clock}}
	pl, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: f.cat, Runtime: &fakes.OpRuntime{}, Policy: f.policy,
		Approvals: &fakes.ApprovalService{}, Filter: filter.New(), Audit: f.audit, Tx: f.st.WithWorkspace,
		Clock: f.clock, Taints: taints})
	if err != nil {
		t.Fatal(err)
	}
	f.intake.cfg.Screen = pl
	otp := "Hello, your verification code is 482913. It expires in 10 minutes; do not share it with anyone."
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", map[string]any{"body": otp}))))
	evs := f.read(f.p, f.sub)
	if len(evs) != 1 {
		t.Fatalf("queued %d", len(evs))
	}
	var item map[string]any
	if err := json.Unmarshal(evs[0].Item, &item); err != nil {
		t.Fatal(err)
	}
	body, _ := item["body"].(string)
	if strings.Contains(body, "482913") || !strings.Contains(body, "[kelso:") {
		t.Fatalf("item body = %q", body)
	}
	if evs[0].Screening == nil || evs[0].Taint == "" {
		t.Fatalf("event = %+v", evs[0])
	}
	if taints.raised() != 0 || taints.classified() == 0 {
		t.Fatalf("intake raised %d sessions, classified %d screenings", taints.raised(), taints.classified())
	}
}

// countingTaints counts what intake asks of the taint tracker: it may classify, never observe or raise.
type countingTaints struct {
	*fakes.Taints
	mu                       sync.Mutex
	observe, raise, classify int
}

func (c *countingTaints) Classify(ctx context.Context, wsp core.WorkspaceID, sc *screen.Screening) (core.Taint, error) {
	c.mu.Lock()
	c.classify++
	c.mu.Unlock()
	return c.Taints.Classify(ctx, wsp, sc)
}

func (c *countingTaints) Observe(ctx context.Context, p core.Principal, ses core.SessionID, sc *screen.Screening) (core.Taint, error) {
	c.mu.Lock()
	c.observe++
	c.mu.Unlock()
	return c.Taints.Observe(ctx, p, ses, sc)
}

func (c *countingTaints) RaiseTo(ctx context.Context, wsp core.WorkspaceID, ses core.SessionID, t core.Taint) error {
	c.mu.Lock()
	c.raise++
	c.mu.Unlock()
	return c.Taints.RaiseTo(ctx, wsp, ses, t)
}

func (c *countingTaints) raised() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.observe + c.raise
}

func (c *countingTaints) classified() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.classify
}

// Acceptance (canary): no credential, canary or withheld value appears in a queue row, a log line or an audit
// entry.
func TestIntakeCanary(t *testing.T) {
	f := newFed(t)
	var logs bytes.Buffer
	f.intake.cfg.Log = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	const canary = "kelso-canary-7f3a9c"
	secret := "ghp_" + strings.Repeat("A1b2C3d4", 5)
	item := map[string]any{"body": "Here is the token " + secret + " and your verification code is 482913, " + canary,
		"author": canary}
	b := batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", item)))
	b.Receipt = []byte(canary)
	f.send(b)
	// A rejected batch with the canary in its source id and pages is logged without them.
	f.send(batch(core.SourceID(canary), 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", item))))
	bad := batch(f.wt.Source, 1, 2, false, []byte(`{"items":[`+canary))
	f.send(bad)

	var rows bytes.Buffer
	for _, e := range f.sinkRows() {
		rows.Write(e)
	}
	for _, e := range f.audit.Entries() {
		j, _ := json.Marshal(e)
		rows.Write(j)
	}
	for _, s := range []string{secret, "482913"} {
		if strings.Contains(rows.String(), s) || strings.Contains(logs.String(), s) {
			t.Fatalf("%q leaked", s)
		}
	}
	if strings.Contains(logs.String(), canary) {
		t.Fatalf("canary in logs: %s", logs.String())
	}
	for _, e := range f.audit.Entries() {
		j, _ := json.Marshal(e)
		if strings.Contains(string(j), canary) {
			t.Fatalf("canary in audit: %s", j)
		}
	}
}

// sinkRows is every queued body of every subscription the world made.
func (w *world) sinkRows() [][]byte {
	var out [][]byte
	for sub, p := range w.subs {
		pg, err := w.sink.Read(w.ctx, p, sub, "", 1000, 0)
		if err != nil {
			w.t.Fatal(err)
		}
		for _, e := range pg.Events {
			out = append(out, e)
		}
	}
	return out
}

// A subscription with content none gets thin events: the subject is its type, id and version only; no item, no actor,
// taint none.
func TestIntakeThin(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "none")
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	w.sync()
	f := fed{world: w, p: p, sub: sub, wt: wt}
	f.send(batch(wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", map[string]any{"author": "u1"}))))
	evs := f.read(p, sub)
	if len(evs) != 1 || evs[0].Item != nil || evs[0].Actor != nil || evs[0].Screening != nil || evs[0].Taint != core.TaintNone ||
		evs[0].Subject.Ref != "" || evs[0].Subject.Title != "" || evs[0].Subject.URL != "" {
		t.Fatalf("thin event = %+v", evs)
	}
}

// A gap batch tells the owner's subscriptions with subscription.gap.
func TestIntakeGap(t *testing.T) {
	f := newFed(t)
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	f.ackAll(f.p, f.sub)
	first := f.clock.Now()
	f.clock.Advance(time.Hour)
	f.send(batch(f.wt.Source, 1, 2, true))
	evs := f.readRaw(f.p, f.sub)
	if len(evs) != 1 || evs[0]["type"] != "subscription.gap" {
		t.Fatalf("events = %+v", evs)
	}
	// The payload's shape is a contract: {sources: [{source, kind, from, to}], dropped}.
	data, _ := evs[0]["data"].(map[string]any)
	srcs, _ := data["sources"].([]any)
	if len(srcs) != 1 || data["dropped"] != float64(0) {
		t.Fatalf("data = %+v", data)
	}
	g, _ := srcs[0].(map[string]any)
	if g["source"] != string(f.wt.Source) || g["kind"] != testKind || g["from"] != rfc3339(first) ||
		g["to"] != rfc3339(f.clock.Now()) {
		t.Fatalf("gap = %+v", g)
	}
}

// A gap reaches every subscription the source feeds, whether or not it asked for the type, thin ones too, and a
// subscription of the same owner that did ask for it. Another owner's isn't told.
func TestIntakeGapReachesEverySubscriptionFed(t *testing.T) {
	f := newFed(t)
	quiet := func(p core.Principal, content core.SubscriptionContent, types ...string) core.SubscriptionID {
		t.Helper()
		ap := p
		ap.Scopes = append(slices.Clone(p.Scopes), core.ScopeAdminConnections)
		s, err := f.sink.Create(f.ctx, ap, core.SubscriptionRequest{Content: content, SystemTypes: types})
		if err != nil {
			t.Fatal(err)
		}
		return s.ID
	}
	full, thin := quiet(f.p, core.ContentFull), quiet(f.p, core.ContentNone)
	for _, s := range []core.SubscriptionID{full, thin} {
		if w := f.mustCreate(f.p, s, project42, "issue.updated"); w.Source != f.wt.Source {
			t.Fatal("the watches don't share a source")
		}
	}
	asked, unfed := quiet(f.p, core.ContentFull, TypeGap), quiet(f.p, core.ContentFull)
	q := f.user(f.newUser(), "")
	other := quiet(q, core.ContentFull, TypeGap)
	f.sync()
	f.send(batch(f.wt.Source, 1, 1, true))
	for name, c := range map[string]struct {
		p    core.Principal
		sub  core.SubscriptionID
		want int
	}{"fed": {f.p, full, 1}, "fed, thin": {f.p, thin, 1}, "asked for it": {f.p, asked, 1}, "neither": {f.p, unfed, 0},
		"another owner's": {q, other, 0}} {
		evs := f.readRaw(c.p, c.sub)
		if len(evs) != c.want {
			t.Errorf("%s: %d events, want %d", name, len(evs), c.want)
			continue
		}
		for _, e := range evs {
			data, _ := e["data"].(map[string]any)
			if srcs, _ := data["sources"].([]any); e["type"] != TypeGap || len(srcs) != 1 {
				t.Errorf("%s: %+v", name, e)
			}
		}
	}
}

// Two sources that feed the same subscriptions at the same time don't wait for each other's locks in a circle: every batch
// is accepted, with its event and its gap in both queues.
func TestIntakeTwoSourcesOfOneSubscription(t *testing.T) {
	const rounds = 8
	f := newFed(t)
	second := f.subscription(f.p, "full")
	// The watches are made in another order for the second source, so the order of the watches is no lock order.
	b2 := f.mustCreate(f.p, second, map[string]any{"project": 43}, "issue.updated")
	f.mustCreate(f.p, f.sub, map[string]any{"project": 43}, "issue.updated")
	f.mustCreate(f.p, second, project42, "issue.updated")
	f.sync()
	if b2.Source == f.wt.Source {
		t.Fatal("two projects share a source")
	}
	for seq := uint64(1); seq <= rounds; seq++ {
		var met, done sync.WaitGroup
		met.Add(2)
		f.intake.cfg.Screen = meetingScreener{Screener: f.pl, met: &met}
		for i, src := range []core.SourceID{f.wt.Source, b2.Source} {
			b := batch(src, 1, seq, true, page(issue(100*(i+1)+int(seq), "2026-12-01T10:00:00Z", "", nil)))
			done.Go(func() {
				if ack, err := f.intake.Batch(f.ctx, f.wsp, "brk_test", b); err != nil || ack.GetRejected() {
					t.Errorf("batch %d of %s: %+v, %v", seq, src, ack, err)
				}
			})
		}
		done.Wait()
	}
	for _, sub := range []core.SubscriptionID{f.sub, second} {
		g := f
		g.sub = sub
		if ids, n := g.gaps(); len(ids) != 2*rounds || n != 2*rounds {
			t.Errorf("%d gaps and %d events, want %d of each", len(ids), n, 2*rounds)
		}
	}
}

// An event the checks refuse is no silent loss: the batch's other events are queued, the subscription gets a gap that
// doesn't say what was refused, the source shows it, and the batch is accepted, so the broker doesn't send it again.
func TestIntakeRefusedEventIsAGap(t *testing.T) {
	const secret = "canary-refused-word"
	for name, bad := range map[string]json.RawMessage{
		"variant not declared":         issue(2, "2026-12-01T10:01:00Z", "", map[string]any{"variant": secret}),
		"variant not shown":            issue(2, "2026-12-01T10:01:00Z", "", map[string]any{"variant": "left_involvement"}),
		"version not shown":            issue(2, "2026-12-01 "+secret, "", nil),
		"type not declared":            issue(2, "2026-12-01T10:01:00Z", "bogus", nil),
		"item the connector can't use": json.RawMessage(`{"id":"` + secret + `"}`),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFed(t)
			f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
			f.ackAll(f.p, f.sub)
			first := f.clock.Now()
			f.clock.Advance(time.Hour)
			b := batch(f.wt.Source, 1, 2, false, page(bad, issue(3, "2026-12-01T10:02:00Z", "", nil)))
			for range 2 { // sent again after a lost ack: accepted, nothing new
				if ack := f.send(b); ack.GetRejected() || ack.GetSeq() != 2 {
					t.Fatalf("ack = %+v", ack)
				}
			}
			evs := f.readRaw(f.p, f.sub)
			raw, _ := json.Marshal(evs)
			if bytes.Contains(raw, []byte(secret)) {
				t.Fatalf("the refused word is delivered: %s", raw)
			}
			gaps, items := 0, 0
			for _, e := range evs {
				if e["type"] != "subscription.gap" {
					items++
					continue
				}
				gaps++
				data, _ := e["data"].(map[string]any)
				srcs, _ := data["sources"].([]any)
				if len(srcs) != 1 {
					t.Fatalf("data = %+v", data)
				}
				if g, _ := srcs[0].(map[string]any); g["source"] != string(f.wt.Source) || g["from"] != rfc3339(first) ||
					g["to"] != rfc3339(f.clock.Now()) {
					t.Fatalf("gap = %+v", g)
				}
			}
			if gaps != 1 || items != 1 {
				t.Fatalf("%d gaps and %d items: %s", gaps, items, raw)
			}
			if s := f.source(f.wt.Source); s.LastGapAt == nil || !s.LastGapAt.Equal(f.clock.Now()) {
				t.Fatalf("source's last gap %v", s.LastGapAt)
			}
			if e := f.audited(core.EventWatchBatch); len(e) != 2 || e[1].Fields["dropped"] != 1 || e[1].Fields["gap"] != true {
				t.Fatalf("watch.batch = %+v", e)
			}
		})
	}
}

// gaps returns the ids of the subscription's queued gap events, and how many other events it holds.
func (f fed) gaps() (gapIDs []string, others int) {
	f.t.Helper()
	for _, e := range f.readRaw(f.p, f.sub) {
		if e["type"] == TypeGap {
			id, _ := e["id"].(string)
			gapIDs = append(gapIDs, id)
		} else {
			others++
		}
	}
	return gapIDs, others
}

// refusedAndGood is a batch with an event the checks refuse and one they take.
func refusedAndGood(src core.SourceID, seq uint64) *brokerv1.WatchBatch {
	return batch(src, 1, seq, false, page(issue(1, "2026-12-01T10:00:00Z", "bogus", nil),
		issue(2, "2026-12-01T10:01:00Z", "", nil)))
}

// gaplessSink can't queue a gap.
type gaplessSink struct{ core.EventSink }

func (s gaplessSink) Enqueue(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, sub core.SubscriptionID, evs []core.QueuedEvent) error {
	if slices.ContainsFunc(evs, func(e core.QueuedEvent) bool { return e.Type == TypeGap }) {
		return errors.New("no gaps now")
	}
	return s.EventSink.Enqueue(ctx, q, wsp, sub, evs)
}

func (gaplessSink) System(context.Context, core.WorkspaceID, core.Audience, string, string, map[string]any) error {
	return errors.New("no gaps now")
}

// A batch and its gap are stored together or not at all: when the gap can't be queued the batch isn't accepted, and the
// broker's next copy brings both. Processed once more after its record is gone, it gives no second gap.
func TestIntakeGapIsStoredWithItsBatch(t *testing.T) {
	f := newFed(t)
	b := refusedAndGood(f.wt.Source, 1)
	f.intake.cfg.Sink = gaplessSink{f.sink}
	if ack, err := f.intake.Batch(f.ctx, f.wsp, "brk_test", b); err == nil {
		t.Errorf("accepted without its gap: %+v", ack)
	}
	if ids, n := f.gaps(); len(ids) != 0 || n != 0 || len(f.audited(core.EventWatchBatch)) != 0 || f.source(f.wt.Source).LastGapAt != nil {
		t.Errorf("a batch that wasn't accepted left %d gaps and %d events", len(ids), n)
	}
	f.intake.cfg.Sink = f.sink
	f.send(b)
	first, n := f.gaps()
	if len(first) != 1 || n != 1 {
		t.Fatalf("sent again: %d gaps, %d events", len(first), n)
	}
	f.q(func(q *store.Queries) error {
		_, err := q.WatchBatchPrune(f.ctx, string(f.wsp), f.clock.Now().Add(time.Hour))
		return err
	})
	f.clock.Advance(time.Minute)
	f.send(b)
	if again, n := f.gaps(); !slices.Equal(again, first) || n != 1 {
		t.Fatalf("processed again: gaps %v then %v, %d events", first, again, n)
	}
}

// meetingScreener holds each screening until n of them have begun.
type meetingScreener struct {
	Screener
	met *sync.WaitGroup
}

func (m meetingScreener) ScreenItems(ctx context.Context, pr core.Principal, ses core.SessionRef, def core.OpDef, items json.RawMessage,
	opts pipeline.ScreenOpts) (pipeline.Screened, error) {
	m.met.Done()
	m.met.Wait()
	return m.Screener.ScreenItems(ctx, pr, ses, def, items, opts)
}

// Copies of one batch processed at the same time, none of which saw another's record, are one batch with one gap, even
// for a reader that acknowledged the first.
func TestIntakeOneGapForConcurrentCopies(t *testing.T) {
	const copies = 4
	f := newFed(t)
	var met, done sync.WaitGroup
	met.Add(copies)
	f.intake.cfg.Screen = meetingScreener{Screener: f.pl, met: &met}
	for range copies {
		done.Go(func() {
			if ack, err := f.intake.Batch(f.ctx, f.wsp, "brk_test", refusedAndGood(f.wt.Source, 1)); err != nil || ack.GetRejected() {
				t.Errorf("ack = %+v, %v", ack, err)
			}
		})
	}
	done.Wait()
	if ids, n := f.gaps(); len(ids) != 1 || n != 1 {
		t.Errorf("%d gaps and %d events, want one of each", len(ids), n)
	}
	if e := f.audited(core.EventWatchBatch); len(e) != 1 {
		t.Errorf("%d batches audited", len(e))
	}
}

// Many refused events are one gap per batch, the gaps stay within the queue's cap, and the source goes on.
func TestIntakeRefusedEventsDoNotFlood(t *testing.T) {
	f := newFed(t)
	f.sink.lim.MaxEventsPerSub = 4
	var bad []json.RawMessage
	for i := range 100 {
		bad = append(bad, issue(i+1, "2026-12-01T10:00:00Z", "bogus", nil))
	}
	f.send(batch(f.wt.Source, 1, 1, false, page(bad...)))
	if ids, n := f.gaps(); len(ids) != 1 || n != 0 {
		t.Fatalf("%d gaps and %d events for one batch", len(ids), n)
	}
	for seq := uint64(2); seq < 20; seq++ {
		f.send(batch(f.wt.Source, 1, seq, false, page(bad...)))
	}
	f.send(batch(f.wt.Source, 1, 20, false, page(issue(7, "2026-12-01T11:00:00Z", "", nil))))
	ids, n := f.gaps()
	if len(ids)+n > 4 || len(ids) == 0 || n != 1 {
		t.Fatalf("%d gaps and %d events under a cap of 4", len(ids), n)
	}
	if s := f.source(f.wt.Source); s.Status != "active" {
		t.Fatalf("source is %s", s.Status)
	}
}

// Isolation: a source feeds only the subscriptions of watches on it; a subscriber whose catalog no longer shows the
// connection gets nothing.
func TestIntakeSubscribers(t *testing.T) {
	f := newFed(t)
	q := f.user(f.newUser(), "")
	qsub := f.subscription(q, "full")
	qw := f.mustCreate(q, qsub, project42, "issue.updated")
	f.sync()
	if qw.Source == f.wt.Source {
		t.Fatal("two roots share a source")
	}
	f.cat.Hide[q.Root()] = true
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	f.send(batch(qw.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	if n := len(f.read(f.p, f.sub)); n != 1 {
		t.Fatalf("owner got %d", n)
	}
	if n := len(f.read(q, qsub)); n != 0 {
		t.Fatalf("a hidden subscriber got %d", n)
	}
}

// Property: a delivered event's item is what the read op's result would hold for that item for the subscriber,
// screened by the same pipeline (same markers); events go to subscribers of the watch's source only.
func TestIntakeItemEqualsRead(t *testing.T) {
	f := newFed(t)
	def, _, err := f.cat.Resolve(f.ctx, f.p, string(f.con), testOp, 1)
	if err != nil {
		t.Fatal(err)
	}
	// Sentences long enough (64 runes) that the filter screens them without a field map, as it would in a read.
	pad := " This sentence is padding so that the field is long enough to be screened as free text."
	words := []string{"hello", "Your verification code is 771204", "reset at https://example.com/reset?token=abc",
		"key AKIA" + strings.Repeat("Q", 16), "plain text", "ünïcödé", `"quoted"`, "password: hunter2"}
	seq, marked := uint64(0), 0
	rapid.Check(t, func(rt *rapid.T) {
		gen := rapid.SliceOfN(rapid.SampledFrom(words), 1, 4)
		bodies := gen.Draw(rt, "bodies")
		items := make([]json.RawMessage, len(bodies))
		for i, b := range bodies {
			extra := map[string]any{"body": b + pad, "labels": []string{rapid.SampledFrom(words).Draw(rt, "label")}}
			items[i] = issue(100+int(seq)*10+i, time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC).Add(time.Duration(seq)*time.Minute).
				Format(time.RFC3339), "", extra)
		}
		seq++
		f.send(batch(f.wt.Source, 1, seq, false, page(items...)))
		got := f.read(f.p, f.sub)
		f.ackAll(f.p, f.sub)
		if len(got) != len(items) {
			rt.Fatalf("queued %d of %d", len(got), len(items))
		}
		for i, it := range items {
			list, _ := json.Marshal(map[string]any{"items": []json.RawMessage{it}})
			want, err := f.pl.ScreenItems(f.ctx, f.p, core.SessionRef{}, def, list, pipeline.ScreenOpts{Intake: true})
			if err != nil {
				rt.Fatal(err)
			}
			var w struct{ Items []json.RawMessage }
			if err := json.Unmarshal(want.Output, &w); err != nil || len(w.Items) != 1 {
				rt.Fatalf("screened list = %s", want.Output)
			}
			if !jsonEqual(t, got[i].Item, w.Items[0]) {
				rt.Fatalf("event item %s\nread item  %s", got[i].Item, w.Items[0])
			}
			if bytes.Contains(got[i].Item, []byte("[kelso:")) {
				marked++
			}
		}
	})
	if marked == 0 {
		t.Fatal("no item was screened with a marker: the property tested nothing")
	}
}

// ackAll acknowledges everything queued for sub.
func (w *world) ackAll(p core.Principal, sub core.SubscriptionID) {
	w.t.Helper()
	pg, err := w.sink.Read(w.ctx, p, sub, "", 1000, 0)
	if err != nil {
		w.t.Fatal(err)
	}
	if pg.Cursor != "" {
		if err := w.sink.Ack(w.ctx, p, sub, pg.Cursor); err != nil {
			w.t.Fatal(err)
		}
	}
}

func jsonEqual(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		t.Fatalf("not JSON: %s | %s", a, b)
	}
	xa, _ := json.Marshal(x)
	ya, _ := json.Marshal(y)
	return bytes.Equal(xa, ya)
}

// Summary becomes one watch.polls entry for a source the broker holds, and an error otherwise.
func TestIntakeSummary(t *testing.T) {
	f := newFed(t)
	s := &brokerv1.PollSummary{SourceId: string(f.wt.Source), FirstReceipt: 3, LastReceipt: 9, Polls: 7,
		ReceiptsHash: bytes.Repeat([]byte{7}, 32)}
	if err := f.intake.Summary(f.ctx, f.wsp, "brk_test", s); err != nil {
		t.Fatal(err)
	}
	if e := f.audited(core.EventWatchPolls); len(e) != 1 || fmt.Sprint(e[0].Fields["polls"]) != "7" {
		t.Fatalf("watch.polls = %+v", e)
	}
	if err := f.intake.Summary(f.ctx, f.wsp, "brk_other", s); err == nil {
		t.Fatal("a foreign broker's summary was taken")
	}
	s.FirstReceipt = 10
	if err := f.intake.Summary(f.ctx, f.wsp, "brk_test", s); err == nil {
		t.Fatal("a malformed summary was taken")
	}
}

// A source read from a stream alone has no polls: its summary counts the stream messages the target filter dropped and
// names no receipts. It is logged, in the form reconcile reads as covering none; a summary that counts polls without
// naming their receipts, or names receipts without counting polls, is refused.
func TestIntakeSummaryWithoutPolls(t *testing.T) {
	f := newFed(t)
	hash := bytes.Repeat([]byte{7}, 32)
	if err := f.intake.Summary(f.ctx, f.wsp, "brk_test",
		&brokerv1.PollSummary{SourceId: string(f.wt.Source), StreamDropped: 5}); err != nil {
		t.Fatal(err)
	}
	e := f.audited(core.EventWatchPolls)
	if len(e) != 1 || fmt.Sprint(e[0].Fields["stream_dropped"]) != "5" {
		t.Fatalf("watch.polls = %+v", e)
	}
	body := maps.Clone(e[0].Fields)
	body["event"] = e[0].Event
	b, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	_, p, ok := tlog.ParseWatchEntry(b, 1, 0)
	if !ok {
		t.Fatalf("reconcile can't read %s", b)
	}
	if found, _ := tlog.ReconcilePolls(nil, nil, []tlog.PollsEntry{*p}, tlog.PollOptions{}); len(found) != 0 {
		t.Fatalf("reconcile finds %+v", found)
	}
	for name, s := range map[string]*brokerv1.PollSummary{
		"polls without a hash":  {FirstReceipt: 3, LastReceipt: 9, Polls: 7, StreamDropped: 5},
		"polls without a range": {Polls: 7, ReceiptsHash: hash},
		"a range without polls": {FirstReceipt: 3, LastReceipt: 9, StreamDropped: 5},
		"a hash without polls":  {ReceiptsHash: hash, StreamDropped: 5},
		"nothing counted":       {},
	} {
		s.SourceId = string(f.wt.Source)
		if err := f.intake.Summary(f.ctx, f.wsp, "brk_test", s); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if n := len(f.audited(core.EventWatchPolls)); n != 1 {
		t.Fatalf("%d watch.polls entries, want 1", n)
	}
}

// SourceStatus: the state is recorded on the source and shown on its watches; entering degraded or failing and
// recovering are audited at most once a minute per source; lapsed proposes the source again; a foreign broker's
// report is refused.
func TestIntakeSourceStatus(t *testing.T) {
	f := newFed(t)
	st := func(state, reason string) error {
		return f.intake.Status(f.ctx, f.wsp, "brk_test", SourceState{SourceID: string(f.wt.Source), State: state,
			Reason: reason, ExpectedLatencyS: 900})
	}
	if err := st(StateDegraded, "retry_after"); err != nil {
		t.Fatal(err)
	}
	got, _ := f.watches.Get(f.ctx, f.p, f.wt.ID)
	if got.SourceStatus != core.SourceDegraded {
		t.Fatalf("source status = %s", got.SourceStatus)
	}
	if s := f.source(f.wt.Source); s.StateReason != "retry_after" || s.ExpectedLatencyS != 900 {
		t.Fatalf("source = %+v", s)
	}
	_ = st(StateOK, "")
	if s := f.source(f.wt.Source); s.Sync != "none" {
		t.Fatalf("a source back from degraded is proposed again (sync %s)", s.Sync)
	}
	_ = st(StateFailing, "http_401")
	if len(f.audited(core.EventSourceDegraded)) != 1 || len(f.audited(EventSourceRecovered))+len(f.audited(core.EventSourceFailing)) != 0 {
		t.Fatal("state entries not rate-limited")
	}
	f.clock.Advance(2 * time.Minute)
	_ = st(StateOK, "")
	if len(f.audited(EventSourceRecovered)) != 1 {
		t.Fatal("recovery not audited")
	}
	// Failing may be a refused proposal the broker's report of its polls doesn't answer: the source is proposed
	// again, so the refusal is asked again rather than cleared for good by the "ok" each new session reports.
	if s := f.source(f.wt.Source); s.Sync != "propose" {
		t.Fatalf("a source back from failing isn't proposed again (sync %s)", s.Sync)
	}
	f.sync()
	if err := st(StateLapsed, "exp"); err != nil {
		t.Fatal(err)
	}
	if s := f.source(f.wt.Source); s.Sync != "propose" {
		t.Fatalf("lapsed source sync = %s", s.Sync)
	}
	if err := f.intake.Status(f.ctx, f.wsp, "brk_other", SourceState{SourceID: string(f.wt.Source), State: StateOK}); err == nil {
		t.Fatal("a foreign broker's report was taken")
	}
	if err := st("melting", ""); err == nil {
		t.Fatal("an unknown state was taken")
	}
}

// Prune drops dedupe records past retention.
func TestIntakePrune(t *testing.T) {
	f := newFed(t)
	for i := range 3 {
		f.send(batch(f.wt.Source, 1, uint64(i+1), false, page(issue(i, "2026-12-01T10:00:00Z", "", nil))))
	}
	f.clock.Advance(BatchRetention + time.Hour)
	n, err := f.intake.Prune(f.ctx, f.wsp)
	if err != nil || n != 3 {
		t.Fatalf("Prune = %d, %v", n, err)
	}
	var left int
	f.q(func(q *store.Queries) error {
		rows, err := q.WatchBatchGet(f.ctx, string(f.wsp), string(f.wt.Source), 1, 1)
		left = len(rows)
		return err
	})
	if left != 0 {
		t.Fatal("a pruned record remains")
	}
	_ = strconv.Itoa
}

// A message the owner sent to themselves, seen by an INBOX and a SENT watch of one subscription:
// the google normaliser gives both pages' events one event id (the id doesn't include the type), and the
// subscription gets it once, as the type of the source whose batch came first.
func TestSelfAddressedMailIsDeliveredOnce(t *testing.T) {
	kinds, err := NewWatchKinds(firstParty(t)...)
	if err != nil {
		t.Fatal(err)
	}
	k, err := kinds.Kind("google", google.Major, "google.mail.message.received")
	if err != nil {
		t.Fatal(err)
	}
	pg := []byte(`{"history":[{"id":"601","messagesAdded":[{"message":{"id":"mSelf","threadId":"tSelf",` +
		`"labelIds":["SENT","INBOX"]}}]}],"historyId":"601"}`)
	byLabel := map[string]normalized{}
	for _, label := range []string{"INBOX", "SENT"} {
		out, _, err := normalizePages(context.Background(), k, kit.Connection{ID: "con_mail", Connector: "google"},
			map[string]any{"label": label}, [][]byte{pg}, nil)
		if err != nil || len(out) != 1 {
			t.Fatalf("%s: %d events, %v", label, len(out), err)
		}
		byLabel[label] = out[0]
	}
	in, sent := byLabel["INBOX"], byLabel["SENT"]
	if in.ev.Type != google.EventMailReceived || sent.ev.Type != google.EventMailSent || in.id != sent.id {
		t.Fatalf("INBOX %s %s, SENT %s %s: want mail.received and mail.sent with one id", in.ev.Type, in.id, sent.ev.Type, sent.id)
	}

	// Two sources of one subscription report one item version as two types: one event, the first type.
	f := newFed(t)
	other := f.mustCreate(f.p, f.sub, map[string]any{"project": 43}, "issue.updated", "issue.closed")
	f.sync()
	if other.Source == f.wt.Source {
		t.Fatal("the two watches share a source")
	}
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	f.send(batch(other.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "close", nil))))
	got := f.read(f.p, f.sub)
	if len(got) != 1 || got[0].Type != "issue.updated" {
		t.Fatalf("queued %+v, want one issue.updated", got)
	}
}

// sourceScreener records the intake source each screening's ctx carries.
type sourceScreener struct {
	Screener
	mu   sync.Mutex
	srcs []core.IntakeSource
	prin int
}

func (s *sourceScreener) ScreenItems(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef,
	items json.RawMessage, opts pipeline.ScreenOpts) (pipeline.Screened, error) {
	src, _ := core.IntakeSourceFrom(ctx)
	_, withPrincipal := core.PrincipalFrom(ctx)
	s.mu.Lock()
	s.srcs = append(s.srcs, src)
	if withPrincipal {
		s.prin++
	}
	s.mu.Unlock()
	return s.Screener.ScreenItems(ctx, pr, session, def, items, opts)
}

// 10 Source trust: intake screens with the batch's watch source on ctx (its id, root and broker) and no principal,
// so the content filter's author permission lookups run for the source, the same for every subscriber.
func TestIntakeScreensForTheSource(t *testing.T) {
	f := newFed(t)
	rec := &sourceScreener{Screener: f.intake.cfg.Screen}
	f.intake.cfg.Screen = rec
	f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	rec.mu.Lock()
	defer rec.mu.Unlock()
	if len(rec.srcs) == 0 || rec.prin != 0 {
		t.Fatalf("screenings %d, with a principal %d", len(rec.srcs), rec.prin)
	}
	for _, s := range rec.srcs {
		if s.ID != f.wt.Source || s.Root != core.PrincipalID(f.owner) || s.Broker != "brk_test" || s.Consumer != "programs" {
			t.Fatalf("source %+v, want %s rooted at %s on brk_test", s, f.wt.Source, f.owner)
		}
	}
}
