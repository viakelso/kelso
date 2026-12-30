package watch_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/pollspec"
)

// TestItemWithoutIDIsDeliveredOnce: an item without an id that the service lists at every poll reaches the gateway once,
// also over a restart of the broker, and once more when it changes; the other items are delivered as always. What the
// broker keeps of it doesn't show its content, and goes with the source.
func TestItemWithoutIDIsDeliveredOnce(t *testing.T) {
	h := newHarness(t)
	list := func(title string) {
		h.svc.mu.Lock()
		defer h.svc.mu.Unlock()
		h.svc.listed = []json.RawMessage{json.RawMessage(`{"title":"` + title + `","updated_at":"soon"}`)}
	}
	const first, second = "the first content", "the second content"
	list(first)
	h.svc.putIssue("p1", 1, "one")
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))

	want := func(when string, bad int, ids ...string) {
		t.Helper()
		b, _, _ := h.gw.received()
		var got []string
		n := 0
		seen := map[[2]uint64]bool{}
		for _, x := range b {
			if k := [2]uint64{x.GetEpoch(), x.GetSeq()}; seen[k] {
				continue
			} else {
				seen[k] = true
			}
			if x.GetGap() {
				t.Fatalf("%s: the broker itself says gap", when)
			}
			for _, id := range itemIDs(t, []*brokerv1.WatchBatch{x}, rec.ID, "", "/id") {
				if id == "<nil>" {
					n++
				} else {
					got = append(got, id)
				}
			}
		}
		if n != bad || !slices.Equal(got, ids) {
			t.Fatalf("%s: %d items without an id and items %v, want %d and %v", when, n, got, bad, ids)
		}
	}
	h.advance(2*time.Hour, 20*time.Second)
	want("many polls", 1, "1")
	h.restart()
	h.advance(10*time.Minute, 20*time.Second)
	want("after a restart", 1, "1")
	list(second)
	h.svc.putIssue("p1", 2, "two")
	h.advance(2*time.Hour, 20*time.Second)
	want("changed", 2, "1", "2")
	h.restart()
	h.advance(10*time.Minute, 20*time.Second)
	want("after another restart", 2, "1", "2")

	u, err := h.srcs.Unnamed(h.st, rec.ID)
	if err != nil || len(u.Digests) != 2 {
		t.Fatalf("stored: %v %v", u, err)
	}
	db, err := os.ReadFile(h.st.Path())
	if err != nil {
		t.Fatal(err)
	}
	if s := string(db); strings.Contains(s, first) || strings.Contains(s, second) {
		t.Fatal("the store shows the item's content")
	}
	rec.Exp = 0
	expectApplied(t, h.source(rec))
	if u, err := h.srcs.Unnamed(h.st, rec.ID); err != nil || len(u.Digests) != 0 {
		t.Fatalf("stored after the source is gone: %v %v", u, err)
	}
}

// TestItemWithoutIDOfAnUnackedBatch: what a batch delivered is remembered only once the gateway has the batch, so an
// item in one that a restart loses is delivered again.
func TestItemWithoutIDOfAnUnackedBatch(t *testing.T) {
	h := newHarness(t)
	h.gw.autoAck = false
	h.svc.listed = []json.RawMessage{json.RawMessage(`{"title":"x"}`)}
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	b, _, _ := h.gw.received()
	if len(b) != 1 {
		t.Fatalf("%d batches", len(b))
	}
	if u, err := h.srcs.Unnamed(h.st, rec.ID); err != nil || len(u.Digests) != 0 {
		t.Fatalf("stored before the ack: %v %v", u, err)
	}
	h.restart()
	h.advance(time.Minute, 5*time.Second)
	b, _, _ = h.gw.received()
	if last := b[len(b)-1]; last.GetEpoch() == b[0].GetEpoch() || len(last.GetPages()) != 1 {
		t.Fatalf("after the restart: %v", last)
	}
	h.sch.Ack(&brokerv1.WatchAck{SourceId: rec.ID, Seq: b[len(b)-1].GetSeq(), Epoch: b[len(b)-1].GetEpoch()})
	h.settle()
	if u, err := h.srcs.Unnamed(h.st, rec.ID); err != nil || len(u.Digests) != 1 {
		t.Fatalf("stored after the ack: %v %v", u, err)
	}
}

// TestAckBeforeTheSendReturns: a gateway that acks a batch at once gets nothing of it again after a restart, neither the
// items with an id nor the one without.
func TestAckBeforeTheSendReturns(t *testing.T) {
	h := newHarness(t)
	h.gw.onBatch = func(b *brokerv1.WatchBatch) {
		h.sch.Ack(&brokerv1.WatchAck{SourceId: b.GetSourceId(), Seq: b.GetSeq(), Epoch: b.GetEpoch()})
	}
	h.svc.listed = []json.RawMessage{json.RawMessage(`{"title":"x"}`)}
	h.svc.putIssue("p1", 1, "one")
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	h.restart()
	h.advance(2*time.Minute, 5*time.Second)
	b, _, _ := h.gw.received()
	if got := itemIDs(t, b, rec.ID, "", "/id"); !slices.Equal(got, []string{"<nil>", "1"}) {
		t.Fatalf("items %v, want each once", got)
	}
}

// listTitles makes every issue listing start with items without an id, one for each title.
func (s *service) listTitles(titles ...string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.listed = nil
	for _, t := range titles {
		s.listed = append(s.listed, json.RawMessage(`{"title":"`+t+`"}`))
	}
}

func fullList() []string {
	out := make([]string, pollspec.MaxUnnamed+1)
	for i := range out {
		out[i] = fmt.Sprint(i)
	}
	return out
}

// gaps counts the batches that say gap, a batch sent twice once.
func gaps(h *harness) int {
	b, _, _ := h.gw.received()
	seen := map[[2]uint64]bool{}
	for _, x := range b {
		if x.GetGap() {
			seen[[2]uint64{x.GetEpoch(), x.GetSeq()}] = true
		}
	}
	return len(seen)
}

// TestOwedGapSurvivesARestart: an item left out within the hour after a full list's gap is reported when the hour is
// over, though the poll that left it out delivered nothing, the service no longer lists it and the broker restarted.
func TestOwedGapSurvivesARestart(t *testing.T) {
	h := newHarness(t)
	h.svc.listTitles(fullList()...)
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	h.advance(5*time.Minute, 20*time.Second)
	if n := gaps(h); n != 1 {
		t.Fatalf("%d gaps for the full list", n)
	}
	h.svc.listTitles("late")
	h.advance(5*time.Minute, 20*time.Second)
	h.svc.listTitles()
	h.restart()
	h.advance(10*time.Minute, 20*time.Second)
	if n := gaps(h); n != 1 {
		t.Fatalf("%d gaps within the hour", n)
	}
	h.advance(time.Hour, 20*time.Second)
	if n := gaps(h); n != 2 {
		t.Fatalf("%d gaps after the hour, want one more", n)
	}
	h.restart()
	h.advance(2*time.Hour, 20*time.Second)
	if n := gaps(h); n != 2 {
		t.Fatalf("%d gaps, but the last one was acked", n)
	}
}

// TestOwedGapSurvivesAFailedWrite: a gap whose poll couldn't be recorded (the store refused the owed gap, or the receipt)
// is owed all the same: the next poll stores it, though the service no longer lists the item, and it is told in its time,
// also after a restart.
func TestOwedGapSurvivesAFailedWrite(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(h *harness) (left func() int)
	}{
		{"owed gap", func(h *harness) func() int { return h.sch.FailOwed(1) }},
		{"receipt", func(h *harness) func() int { return h.failReceipts(1) }},
	} {
		// left out within the hour after a full list's gap: told when the hour is over
		t.Run(tc.name+", item left out", func(t *testing.T) {
			h := newHarness(t)
			h.svc.listTitles(fullList()...)
			rec := h.issueSource(h.conA, usrA, "p1", 60)
			expectApplied(t, h.source(rec))
			h.svc.listTitles()
			h.advance(5*time.Minute, 20*time.Second)
			if u, err := h.srcs.Unnamed(h.st, rec.ID); err != nil || u.Owed || gaps(h) != 1 {
				t.Fatalf("after the full list: owed %v, %d gaps, %v", u.Owed, gaps(h), err)
			}
			left := tc.fail(h)
			h.svc.listTitles("late")
			h.untilLeft(left, 0)
			h.svc.listTitles()
			h.advance(5*time.Minute, 20*time.Second)
			if u, err := h.srcs.Unnamed(h.st, rec.ID); err != nil || !u.Owed {
				t.Fatalf("stored after the next polls: owed %v, %v", u.Owed, err)
			}
			if n := gaps(h); n != 1 {
				t.Fatalf("%d gaps within the hour", n)
			}
			h.restart()
			h.advance(time.Hour, 20*time.Second)
			if n := gaps(h); n != 2 {
				t.Fatalf("%d gaps after the hour, want one more", n)
			}
		})
		// the first gap of a full list: told by the next poll
		t.Run(tc.name+", full list", func(t *testing.T) {
			h := newHarness(t)
			rec := h.issueSource(h.conA, usrA, "p1", 60)
			expectApplied(t, h.source(rec))
			left := tc.fail(h)
			h.svc.listTitles(fullList()...)
			h.untilLeft(left, 0)
			h.svc.listTitles()
			h.advance(5*time.Minute, 20*time.Second)
			if n := gaps(h); n != 1 {
				t.Fatalf("%d gaps for the full list", n)
			}
			if u, err := h.srcs.Unnamed(h.st, rec.ID); err != nil || u.Owed {
				t.Fatalf("stored after the ack: owed %v, %v", u.Owed, err)
			}
		})
	}
}

// TestNoPollWhileAnOwedGapIsNotStored: while the store refuses an owed gap, the source sends the service no request.
func TestNoPollWhileAnOwedGapIsNotStored(t *testing.T) {
	h := newHarness(t)
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	left := h.sch.FailOwed(3)
	h.svc.listTitles(fullList()...)
	h.untilLeft(left, 2)
	before := len(h.svc.requests())
	h.untilLeft(left, 0)
	if n := len(h.svc.requests()); n != before {
		t.Fatalf("%d requests while the gap wasn't stored", n-before)
	}
	h.advance(5*time.Minute, 20*time.Second)
	if n := gaps(h); n != 1 {
		t.Fatalf("%d gaps once the store works", n)
	}
}

// untilLeft advances until left gives n or less.
func (h *harness) untilLeft(left func() int, n int) {
	h.t.Helper()
	for i := 0; left() > n; i++ {
		if i > 600 {
			h.t.Fatalf("%d writes still to fail, want %d", left(), n)
		}
		h.advance(time.Second, time.Second)
	}
}

// TestOwedGapBesideAnUnackedBatch: a gap owed while a batch waits for its ack is stored without that batch's cursor and
// stays when the batch is acked. The gap that a batch carries is owed until that batch is acked.
func TestOwedGapBesideAnUnackedBatch(t *testing.T) {
	h := newHarness(t)
	h.gw.autoAck = false
	h.svc.listTitles(fullList()...)
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	stored := func() (cursor []byte, u pollspec.Unnamed) {
		t.Helper()
		cursor, _, _, err := h.srcs.Committed(h.st, rec.ID)
		if err != nil {
			t.Fatal(err)
		}
		if u, err = h.srcs.Unnamed(h.st, rec.ID); err != nil {
			t.Fatal(err)
		}
		return cursor, u
	}
	ack := func(b *brokerv1.WatchBatch) {
		h.sch.Ack(&brokerv1.WatchAck{SourceId: rec.ID, Seq: b.GetSeq(), Epoch: b.GetEpoch()})
		h.settle()
	}
	b, _, _ := h.gw.received()
	if c, u := stored(); len(b) != 1 || !b[0].GetGap() || len(c) != 0 || len(u.Digests) != 0 || !u.Owed {
		t.Fatalf("before the ack: %d batches, cursor %q, %+v", len(b), c, u)
	}
	h.svc.listTitles("late")
	h.advance(2*time.Minute, 5*time.Second)
	if c, u := stored(); len(c) != 0 || len(u.Digests) != 0 || !u.Owed {
		t.Fatalf("after an empty poll: cursor %q, %+v", c, u)
	}
	ack(b[0])
	if c, u := stored(); !bytes.Equal(c, b[0].GetCursorAfter()) || len(u.Digests) != pollspec.MaxUnnamed || !u.Owed {
		t.Fatalf("after the ack: cursor %q, %d digests, owed %v", c, len(u.Digests), u.Owed)
	}
	h.svc.listTitles()
	h.advance(time.Hour, 20*time.Second)
	b, _, _ = h.gw.received()
	last := b[len(b)-1]
	if _, u := stored(); !last.GetGap() || last.GetSeq() != 2 || !u.Owed {
		t.Fatalf("the hour's gap, unacked: seq %d, gap %v, owed %v", last.GetSeq(), last.GetGap(), u.Owed)
	}
	ack(last)
	if _, u := stored(); u.Owed {
		t.Fatal("owed after the ack")
	}
}
