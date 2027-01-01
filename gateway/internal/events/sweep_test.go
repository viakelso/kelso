package events_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/events"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

type gapEvent struct {
	Type    string `json:"type"`
	Subject string `json:"subject"`
	Data    struct {
		Sources []struct {
			Source string `json:"source"`
			Kind   string `json:"kind"`
			From   string `json:"from"`
			To     string `json:"to"`
		} `json:"sources"`
		Dropped int    `json:"dropped"`
		Reason  string `json:"reason"`
	} `json:"data"`
}

func gaps(t *testing.T, page core.EventPage) []gapEvent {
	t.Helper()
	var out []gapEvent
	for _, e := range page.Events {
		var head struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(e, &head); err != nil {
			t.Fatal(err)
		}
		if head.Type != events.TypeGap {
			continue
		}
		var g gapEvent
		if err := json.Unmarshal(e, &g); err != nil {
			t.Fatal(err)
		}
		out = append(out, g)
	}
	return out
}

// overflow: past the subscription's cap the oldest events go, with exactly one gap event
// naming the sources that lost events.
func TestOverflowDropsTheOldestWithOneGap(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.MaxEventsPerSub = 5 })
	sub := w.create(w.appX, core.SubscriptionRequest{})
	a, b := newSource(), newSource() // only a's events are dropped
	w.seedSource(a, "github.issue.changed")
	var evs []core.QueuedEvent
	for i := range 3 {
		evs = append(evs, w.event(a, "a", itoa(i), "x", core.TaintNone))
	}
	for i := range 4 {
		evs = append(evs, w.event(b, "b", itoa(i), "x", core.TaintNone))
	}
	w.enqueue(sub.ID, evs[:4]...)
	w.enqueue(sub.ID, evs[4:]...) // 7 > 5: the three oldest (all of source a) go, and the gap takes one place
	page := w.read(w.appX, sub.ID, "", 100)
	got := pageIDs(t, page)
	if len(got) != 5 || !slices.Equal(got[:4], fmtIDs(evs[3:]...)) {
		t.Fatalf("kept %v", got)
	}
	g := gaps(t, page)
	if len(g) != 1 || g[0].Data.Dropped != 3 || g[0].Data.Reason != "overflow" || g[0].Subject != string(sub.ID) ||
		len(g[0].Data.Sources) != 1 {
		t.Fatalf("gap events %+v", g)
	}
	for _, s := range g[0].Data.Sources {
		switch core.SourceID(s.Source) {
		case a:
			if s.Kind != "github.issue.changed" || s.From == "" || s.To == "" {
				t.Fatalf("source a %+v", s)
			}
		default:
			t.Fatalf("unexpected source %+v", s)
		}
	}
	if n := len(w.auditEvents(core.EventSubscriptionGap)); n != 1 {
		t.Fatalf("gap audit entries %d", n)
	}
}

func TestByteCapDropsTheOldest(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.MaxBytesPerSub = 64<<10 + 6000 })
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	for i := range 6 {
		w.enqueue(sub.ID, w.event(src, "a", itoa(i), longText(20000), core.TaintNone))
	}
	page := w.read(w.appX, sub.ID, "", 100)
	if g := gaps(t, page); len(g) == 0 {
		t.Fatal("no gap after the byte cap")
	}
	var bytes int
	w.tx(func(q *store.Queries) error {
		st, err := q.EventStats(w.ctx, string(w.wsp), string(sub.ID))
		bytes = int(st.Bytes)
		return err
	})
	if bytes > 64<<10+6000 {
		t.Fatalf("%d bytes queued", bytes)
	}
}

// expiry: expired rows are gone with one gap event; dead letters expire too.
func TestSweepExpiresWithAGap(t *testing.T) {
	w := newWorld(t, nil)
	sub := w.create(w.appX, core.SubscriptionRequest{TTL: time.Hour})
	other := w.create(w.appZ, core.SubscriptionRequest{})
	src := newSource()
	w.enqueue(sub.ID, w.event(src, "1", "v1", "a", core.TaintNone), w.event(src, "2", "v1", "b", core.TaintNone))
	w.enqueue(other.ID, w.event(src, "1", "v1", "a", core.TaintNone))
	w.clock.Advance(2 * time.Hour)
	n, err := w.q.Sweep(w.ctx, w.wsp)
	if err != nil || n != 2 {
		t.Fatalf("Sweep = %d, %v", n, err)
	}
	page := w.read(w.appX, sub.ID, "", 10)
	g := gaps(t, page)
	if len(page.Events) != 1 || len(g) != 1 || g[0].Data.Dropped != 2 || g[0].Data.Reason != "expired" {
		t.Fatalf("after sweep: %d events, gaps %+v", len(page.Events), g)
	}
	if p := w.read(w.appZ, other.ID, "", 10); len(p.Events) != 1 {
		t.Fatal("a 3-day subscription lost an event after 2 hours")
	}
	// The gap itself expiring makes no new gap.
	w.clock.Advance(2 * time.Hour)
	if _, err := w.q.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if p := w.read(w.appX, sub.ID, "", 10); len(p.Events) != 0 {
		t.Fatalf("after the gap expired: %d events", len(p.Events))
	}
}

// expiring makes n subscriptions of app Z, in the order of their ids, each with an event that goes after an hour.
func (w *world) expiring(src core.SourceID, n int) (subs []core.SubscriptionID) {
	w.t.Helper()
	for i := range n {
		subs = append(subs, w.create(w.appZ, core.SubscriptionRequest{TTL: time.Hour}).ID)
		w.enqueue(subs[i], w.event(src, "item", itoa(i), "a", core.TaintNone))
	}
	slices.Sort(subs)
	return subs
}

// More subscriptions than one read takes can't expire their events, and never will. They keep neither one that comes after them all
// nor the rest of the round.
func TestSubscriptionsThatFailDontKeepTheOthers(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.WorkspaceQueueBytes = 20000 })
	src := newSource()
	w.q.ReadExpired(2)
	big, subs := w.create(w.appZ, core.SubscriptionRequest{}), w.expiring(src, 6)
	good := subs[5]
	for i := range 10 {
		w.enqueue(big.ID, w.event(src, "b", itoa(i), longText(2500), core.TaintNone))
	}
	w.audit.Fail = func(e core.AuditEntry) error {
		if e.Event == core.EventSubscriptionGap && e.Fields["reason"] == "expired" && e.Fields["subscription"] != string(good) {
			return errors.New("no entry")
		}
		return nil
	}
	w.clock.Advance(2 * time.Hour)
	if _, err := w.q.Sweep(w.ctx, w.wsp); err == nil {
		t.Error("nobody is told of what failed")
	}
	if g := gaps(t, w.read(w.appZ, good, "", 10)); len(g) != 1 || g[0].Data.Reason != "expired" {
		t.Errorf("the events of the last one didn't expire: %+v", g)
	}
	if g := gaps(t, w.read(w.appZ, big.ID, "", 100)); len(g) != 1 || g[0].Data.Reason != "workspace_storage" {
		t.Errorf("the workspace's limit didn't hold: %+v", g)
	}
}

// A subscription that somebody else has locked is passed over soon. The others' events expire meanwhile, and its own in the next round
// after the lock is gone.
func TestALockedSubscriptionDoesntKeepTheOthers(t *testing.T) {
	w := newWorld(t, nil)
	subs := w.expiring(newSource(), 2)
	w.clock.Advance(2 * time.Hour)
	release := storetest.HoldRows(t, w.db, "subscriptions", string(subs[0]))
	sweep := func() error {
		ctx, cancel := context.WithTimeout(w.ctx, 12*time.Second)
		defer cancel()
		_, err := w.q.Sweep(ctx, w.wsp)
		return err
	}
	if err := sweep(); err == nil || !strings.Contains(err.Error(), string(subs[0])) || strings.Contains(err.Error(), string(subs[1])) {
		t.Errorf("%v, want the locked one named", err)
	}
	if g := gaps(t, w.read(w.appZ, subs[1], "", 10)); len(g) != 1 {
		t.Errorf("the events of the other one didn't expire: %+v", g)
	}
	release()
	if err := sweep(); err != nil {
		t.Error(err)
	}
	if g := gaps(t, w.read(w.appZ, subs[0], "", 10)); len(g) != 1 {
		t.Errorf("its events didn't expire after the lock was gone: %+v", g)
	}
}

func TestSweepEnforcesTheWorkspaceCap(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.WorkspaceQueueBytes = 20000 })
	big := w.create(w.appX, core.SubscriptionRequest{})
	small := w.create(w.appZ, core.SubscriptionRequest{})
	src := newSource()
	for i := range 10 {
		w.enqueue(big.ID, w.event(src, "b", itoa(i), longText(2500), core.TaintNone))
	}
	w.enqueue(small.ID, w.event(src, "s", "1", longText(1000), core.TaintNone))
	if _, err := w.q.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	var bytes int
	w.tx(func(q *store.Queries) error {
		b, err := q.EventWorkspaceBytes(w.ctx, string(w.wsp))
		bytes = int(b)
		return err
	})
	if bytes > 20000 {
		t.Fatalf("workspace holds %d bytes", bytes)
	}
	if p := w.read(w.appZ, small.ID, "", 10); len(p.Events) != 1 || len(gaps(t, p)) != 0 {
		t.Fatal("the small backlog lost events")
	}
	g := gaps(t, w.read(w.appX, big.ID, "", 100))
	if len(g) != 1 || g[0].Data.Reason != "workspace_storage" {
		t.Fatalf("gaps %+v", g)
	}
}

// The largest backlog can't drop its events, and never will. The next largest drops its own, but only until the others are within the
// limit without it: none loses events in its place.
func TestABacklogThatCantDropKeepsNoOther(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.WorkspaceQueueBytes = 50000 })
	src := newSource()
	stuck, large, small := w.create(w.appX, core.SubscriptionRequest{}), w.create(w.appZ, core.SubscriptionRequest{}), w.create(w.appZ, core.SubscriptionRequest{})
	for i := range 12 {
		w.enqueue(stuck.ID, w.event(src, "s", itoa(i), longText(2500), core.TaintNone))
	}
	for i := range 10 {
		w.enqueue(large.ID, w.event(src, "l", itoa(i), longText(2500), core.TaintNone))
	}
	w.enqueue(small.ID, w.event(src, "1", "v1", "a", core.TaintNone))
	w.audit.Fail = func(e core.AuditEntry) error {
		if e.Event == core.EventSubscriptionGap && e.Fields["subscription"] == string(stuck.ID) {
			return errors.New("no entry")
		}
		return nil
	}
	if _, err := w.q.Sweep(w.ctx, w.wsp); err == nil || !strings.Contains(err.Error(), string(stuck.ID)) {
		t.Errorf("%v, want the stuck one named", err)
	}
	p := w.read(w.appZ, large.ID, "", 100)
	if g := gaps(t, p); len(g) != 1 || g[0].Data.Reason != "workspace_storage" || len(p.Events) < 5 {
		t.Errorf("the next largest has %d events and the gaps %+v", len(p.Events), g)
	}
	if p := w.read(w.appZ, small.ID, "", 10); len(p.Events) != 1 || len(gaps(t, p)) != 0 {
		t.Error("the small backlog lost events")
	}
}

// One overflow is one gap: a subscription that keeps overflowing over several batches while no reader has been given
// its gap gets one gap event, whose dropped count and source ranges grow; once a reader has been given it, the next
// overflow makes a new gap.
func TestOverflowOverManyBatchesIsOneGap(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.MaxEventsPerSub = 5 })
	sub := w.create(w.appX, core.SubscriptionRequest{})
	a, b := newSource(), newSource()
	w.seedSource(a, "github.issue.changed")
	n := 0
	batch := func(src core.SourceID, name string, k int) {
		var evs []core.QueuedEvent
		for range k {
			evs = append(evs, w.event(src, name, itoa(n), "x", core.TaintNone))
			n++
		}
		w.enqueue(sub.ID, evs...)
	}
	batch(a, "a", 4)
	for range 10 { // ten overflowing batches, the first ones losing a's events, the later ones b's too
		batch(b, "b", 2)
	}
	page := w.read(w.appX, sub.ID, "", 100)
	g := gaps(t, page)
	if len(g) != 1 || g[0].Data.Reason != "overflow" || len(g[0].Data.Sources) != 2 {
		t.Fatalf("gap events %+v", g)
	}
	// A merging overflow keeps no place free for a gap it doesn't add: the queue holds as many events as the cap.
	if got := len(pageIDs(t, page)); got != 5 {
		t.Fatalf("%d events queued after merged overflows, want the cap (5)", got)
	}
	kept := len(pageIDs(t, page)) - len(g)
	if want := n - kept; g[0].Data.Dropped != want {
		t.Fatalf("gap dropped %d, want %d (%d queued, %d kept)", g[0].Data.Dropped, want, n, kept)
	}
	for _, s := range g[0].Data.Sources {
		if s.From == "" || s.To == "" || (core.SourceID(s.Source) == a) != (s.Kind == "github.issue.changed") {
			t.Fatalf("gap source %+v", s)
		}
	}
	if n := len(w.auditEvents(core.EventSubscriptionGap)); n != 10 {
		t.Fatalf("gap audit entries %d, want one per overflowing batch", n)
	}
	// The gap has been given to a reader: the next overflow is a new gap.
	batch(a, "a", 3)
	g = gaps(t, w.read(w.appX, sub.ID, "", 100))
	if len(g) != 2 || g[1].Data.Dropped == 0 {
		t.Fatalf("gap events after delivery %+v", g)
	}
}

// A batch larger than the cap drops the pending overflow gap itself (the oldest events go first): the overflow then
// queues a new gap, and the queue holds the cap with that gap among it.
func TestOverflowThatDropsThePendingGapQueuesANewOne(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.MaxEventsPerSub = 5 })
	sub := w.create(w.appX, core.SubscriptionRequest{})
	src := newSource()
	n := 0
	batch := func(k int) {
		var evs []core.QueuedEvent
		for range k {
			evs = append(evs, w.event(src, "a", itoa(n), "x", core.TaintNone))
			n++
		}
		w.enqueue(sub.ID, evs...)
	}
	batch(4)
	batch(2) // 6 > 5: an overflow gap, at the tail
	batch(2) // merges into it: 5 queued
	first := w.clock.Now()
	w.clock.Advance(time.Hour)
	batch(7) // drops the 5 queued, the gap among them, and 2 of the batch's own
	page := w.read(w.appX, sub.ID, "", 100)
	g := gaps(t, page)
	if got := len(pageIDs(t, page)); got != 5 || len(g) != 1 {
		t.Fatalf("%d events and gaps %+v queued, want the cap (5) with one gap", got, g)
	}
	// The new gap carries what the dropped one reported, so dropped counts every event lost (11 of 15; 4 kept) and the
	// source's range starts at the first events lost.
	kept := len(pageIDs(t, page)) - len(g)
	if want := n - kept; g[0].Data.Dropped != want || want != 11 {
		t.Fatalf("gap dropped %d, want %d (%d queued, %d kept)", g[0].Data.Dropped, want, n, kept)
	}
	if len(g[0].Data.Sources) != 1 || g[0].Data.Sources[0].From != first.UTC().Format(time.RFC3339Nano) {
		t.Fatalf("gap sources %+v, want one from %s", g[0].Data.Sources, first.UTC().Format(time.RFC3339Nano))
	}
}

// An expiry that takes an overflow gap no reader was given carries its count and range into the expiry's gap.
func TestExpiryCarriesAnUnreadGap(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.MaxEventsPerSub = 3 })
	sub := w.create(w.appX, core.SubscriptionRequest{TTL: time.Hour})
	src := newSource()
	var evs []core.QueuedEvent
	for i := range 5 {
		evs = append(evs, w.event(src, "a", itoa(i), "x", core.TaintNone))
	}
	w.enqueue(sub.ID, evs...) // 5 > 3: 3 dropped, an overflow gap and 2 events queued
	w.clock.Advance(2 * time.Hour)
	if _, err := w.q.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	g := gaps(t, w.read(w.appX, sub.ID, "", 100))
	if len(g) != 1 || g[0].Data.Dropped != 5 || g[0].Data.Reason != "expired" {
		t.Fatalf("gaps after expiry %+v, want one expired gap with the 5 lost", g)
	}
}

// TestUnreadExpiredGapDoesNotRenew: a gap no reader has been given doesn't expire on its own, so an unread
// subscription's gap isn't replaced by a new expired gap (and audit entry) every TTL; it stays as it is until a reader
// takes it, or until other events expire and it is carried into their gap.
func TestUnreadExpiredGapDoesNotRenew(t *testing.T) {
	w := newWorld(t, func(c *events.QueueConfig) { c.Limits.MaxEventsPerSub = 3 })
	sub := w.create(w.appX, core.SubscriptionRequest{TTL: time.Hour})
	src := newSource()
	var evs []core.QueuedEvent
	for i := range 5 {
		evs = append(evs, w.event(src, "a", itoa(i), "x", core.TaintNone))
	}
	w.enqueue(sub.ID, evs...) // 3 dropped: an overflow gap and 2 events queued
	w.clock.Advance(2 * time.Hour)
	if n, err := w.q.Sweep(w.ctx, w.wsp); err != nil || n != 3 {
		t.Fatalf("first expiry: %d, %v; want the 2 events and the overflow gap", n, err)
	}
	audits := len(w.auditEvents(core.EventSubscriptionGap))
	for range 3 {
		w.clock.Advance(2 * time.Hour)
		if n, err := w.q.Sweep(w.ctx, w.wsp); err != nil || n != 0 {
			t.Fatalf("an unread expired gap alone: %d expired, %v", n, err)
		}
	}
	if n := len(w.auditEvents(core.EventSubscriptionGap)); n != audits {
		t.Fatalf("gap audit entries %d after the quiet TTLs, want %d", n, audits)
	}
	// Another event expires: the unread gap is carried into the new one.
	w.enqueue(sub.ID, w.event(src, "a", "late", "x", core.TaintNone))
	w.clock.Advance(2 * time.Hour)
	if n, err := w.q.Sweep(w.ctx, w.wsp); err != nil || n != 2 {
		t.Fatalf("expiry with an event: %d, %v; want the event and the carried gap", n, err)
	}
	g := gaps(t, w.read(w.appX, sub.ID, "", 100))
	if len(g) != 1 || g[0].Data.Dropped != 6 || g[0].Data.Reason != "expired" {
		t.Fatalf("gaps %+v, want one expired gap with the 6 lost", g)
	}
}
