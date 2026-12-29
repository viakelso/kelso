package watch_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/pkg/pollspec"
)

// TestPrimedCursorSurvivesRestart: a new etag source's first poll primes (delivers none of the listing) and its
// cursor and seen-set are stored then, not only once a batch is acked: after a restart the source doesn't prime
// again, so a change made while the broker was down is delivered, and the listing it primed on is not.
func TestPrimedCursorSurvivesRestart(t *testing.T) {
	h := newHarness(t)
	h.svc.putIssue("p1", 1, "history")
	h.svc.putIssue("p1", 2, "more history")
	h.clk.Advance(time.Minute)
	rec := h.issueSource(h.conA, usrA, "p1", 60)
	rec.Kind = "sample.issue.all"
	expectApplied(t, h.source(rec))
	h.advance(time.Minute, 5*time.Second)
	if b, _, _ := h.gw.received(); len(b) != 0 {
		t.Fatalf("the priming poll delivered %d batches", len(b))
	}
	cb, sb, _, err := h.srcs.Committed(h.st, rec.ID)
	if err != nil || len(cb) == 0 || len(sb) == 0 {
		t.Fatalf("the primed cursor wasn't stored: cursor %q, %d seen bytes, %v", cb, len(sb), err)
	}
	seen, err := pollspec.DecodeSeen(sb, 0)
	if err != nil || seen.Len() != 2 {
		t.Fatalf("stored seen-set: %v %v", seen, err)
	}

	// The broker is down; issue 2 changes meanwhile.
	h.stop()
	h.clk.Advance(5 * time.Minute)
	h.svc.putIssue("p1", 2, "changed while the broker was down")
	h.clk.Advance(5 * time.Minute)
	h.open()
	h.start()
	h.advance(2*time.Minute, 5*time.Second)
	b, _, _ := h.gw.received()
	if got := itemIDs(t, b, rec.ID, "", "/id"); len(got) != 1 || got[0] != "2" {
		t.Fatalf("after the restart: items %v, want the change made while the broker was down", got)
	}
}
