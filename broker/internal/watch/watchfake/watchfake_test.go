package watchfake

import (
	"errors"
	"testing"

	"viakelso.com/kelso/broker/internal/watch"
	"viakelso.com/kelso/pkg/watchwire"
)

func TestEmitter(t *testing.T) {
	out := &Sender{}
	e := &Emitter{Epoch: 7, Out: out}
	t1, err := e.Emit(t.Context(), "src_a", watch.Batch{Pages: [][]byte{[]byte("p")}})
	if err != nil {
		t.Fatal(err)
	}
	t2, _ := e.Emit(t.Context(), "src_a", watch.Batch{})
	t3, _ := e.Emit(t.Context(), "src_b", watch.Batch{})
	if t1.Seq() != 1 || t2.Seq() != 2 || t3.Seq() != 1 || t1.Epoch() != 7 {
		t.Fatalf("seqs %d %d %d", t1.Seq(), t2.Seq(), t3.Seq())
	}
	h, _ := watchwire.BatchHash(nil, [][]byte{[]byte("p")}, false)
	if len(out.Batches) != 3 || !watchwire.Equal(out.Batches[0].GetBatchHash(), h) {
		t.Fatal("batch hash differs from watchwire")
	}
	if !e.Commit("src_a", 1) || e.Commit("src_a", 9) {
		t.Fatal("commit")
	}
	select {
	case <-t1.Committed():
	default:
		t.Fatal("ticket 1 not committed")
	}
	select {
	case <-t2.Committed():
		t.Fatal("ticket 2 committed")
	default:
	}
	if _, err := e.Emit(t.Context(), "src_a", watch.Batch{CursorAfter: make([]byte, watchwire.MaxCursorBytes+1)}); err == nil {
		t.Fatal("an oversize cursor was emitted")
	}
	out.Fail = true
	if _, err := e.Emit(t.Context(), "src_a", watch.Batch{}); !errors.Is(err, watch.ErrNoSession) {
		t.Fatalf("err %v", err)
	}
}

func TestSourcesEpoch(t *testing.T) {
	s := NewSources()
	a, _ := s.NextEpoch(nil)
	b, _ := s.NextEpoch(nil)
	if a != 1 || b != 2 {
		t.Fatalf("epochs %d %d", a, b)
	}
}

func TestSummaries(t *testing.T) {
	var s Summaries
	s.Count("src_a", 4)
	s.Count("src_a", 5)
	s.Dropped("src_a", 3)
	if p, d := s.Of("src_a"); len(p) != 2 || d != 3 {
		t.Fatalf("%v %d", p, d)
	}
}
