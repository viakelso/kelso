package watch_test

import (
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// TestNewSourceStartsAtCreation: a new source's first poll reads start_s back from when the source was created, not
// from the poll: a source that delivered nothing yet (no committed cursor) and was down longer than start_s still
// reports a change made while it was down. A source stored before creation times were recorded keeps the old start
// (start_s before its first poll).
func TestNewSourceStartsAtCreation(t *testing.T) {
	h := newHarness(t)
	h.svc.putIssue("p1", 1, "history")
	h.clk.Advance(time.Hour)
	created := h.clk.Now()
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	rec.Kind = "sample.issue.recent"
	expectApplied(t, h.source(rec))
	if b, _, _ := h.gw.received(); len(b) != 0 {
		t.Fatalf("the first poll delivered %d batches of history", len(b))
	}
	born, err := h.srcs.Born(h.st, rec.ID)
	if err != nil || !born.Equal(created.Truncate(time.Second)) {
		t.Fatalf("born %v %v, want %v", born, err, created)
	}

	// The broker is down for 20 minutes; an issue changes 10 minutes in.
	h.stop()
	h.clk.Advance(10 * time.Minute)
	h.svc.putIssue("p1", 2, "while the broker was down")
	h.clk.Advance(10 * time.Minute)
	h.open()
	h.start()
	h.advance(time.Minute, 5*time.Second)
	b, _, _ := h.gw.received()
	if got := itemIDs(t, b, rec.ID, "", "/id"); len(got) != 1 || got[0] != "2" {
		t.Fatalf("after the restart: items %v, want the change made while the broker was down", got)
	}
}

// TestBornKeptAndDropped: the creation time is written once, kept on renewal and dropped with the source.
func TestBornKeptAndDropped(t *testing.T) {
	h := newHarness(t)
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	expectApplied(t, h.source(rec))
	first, _ := h.srcs.Born(h.st, rec.ID)
	h.clk.Advance(time.Hour)
	rec.Exp += 3600
	expectApplied(t, h.source(rec)) // a renewal by the same id
	if again, _ := h.srcs.Born(h.st, rec.ID); first.IsZero() || !again.Equal(first) {
		t.Fatalf("born %v after renewal, was %v", again, first)
	}
	rm := rec
	rm.Exp = 0
	expectApplied(t, h.source(rm))
	if born, _ := h.srcs.Born(h.st, rec.ID); !born.IsZero() {
		t.Fatalf("born %v after removal", born)
	}
}

// TestBornRecordedWithTheRecord: the creation time is stored in the transaction that applies the source record, so
// a broker stopped before the source's first poll still counts start_s from the creation after its restart.
func TestBornRecordedWithTheRecord(t *testing.T) {
	h := newHarness(t)
	h.svc.putIssue("p1", 1, "history")
	h.stop()
	h.open() // the store, no scheduler: nothing polls the new source
	h.clk.Advance(time.Hour)
	created := h.clk.Now()
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	rec.Kind = "sample.issue.recent"
	b, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	expectApplied(t, h.state.Apply(h.ctx, &brokerv1.ChangeProposal{ChangeId: "chg_born_with_record",
		Kind: state.KindSource, ConnectionId: rec.Con, Object: b}))
	if born, err := h.srcs.Born(h.st, rec.ID); err != nil || !born.Equal(created.Truncate(time.Second)) {
		t.Fatalf("born %v %v, want %v", born, err, created)
	}
	h.clk.Advance(2 * time.Minute)
	h.svc.putIssue("p1", 2, "after the creation, before the first poll")
	h.out.CloseIdle()
	_ = h.st.Close()
	h.clk.Advance(20 * time.Minute) // longer than start_s
	h.open()
	h.start()
	h.advance(time.Minute, 5*time.Second)
	got, _, _ := h.gw.received()
	if ids := itemIDs(t, got, rec.ID, "", "/id"); len(ids) != 1 || ids[0] != "2" {
		t.Fatalf("items %v, want the change after the creation only", ids)
	}
}
