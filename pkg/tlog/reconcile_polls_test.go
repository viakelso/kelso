package tlog_test

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/tlog"
	"viakelso.com/kelso/pkg/watchwire"
)

// pollWorld is a broker's poll receipts and the gateway's watch entries for them, built as an honest broker and
// gateway would: a poll with pages sends a batch, which the gateway logs; a poll without sends none and is counted
// in its source's open summary, which is sent every few polls and logged.
type pollWorld struct {
	receipts  []tlog.PollReceipt
	batches   []tlog.BatchEntry
	summaries []tlog.PollsEntry
	open      map[string][]tlog.PollReceipt
	pos, seq  uint64
}

func newPollWorld() *pollWorld { return &pollWorld{open: map[string][]tlog.PollReceipt{}} }

func conOf(src string) string { return "con_" + src[len(src)-1:] }

func (w *pollWorld) poll(src string, pages bool) tlog.PollReceipt {
	w.pos++
	id := binary.BigEndian.AppendUint64(nil, w.pos)
	signed := fmt.Appendf(nil, "cose(%s,%d,%v)", src, w.pos, pages)
	h := sha256.Sum256(signed)
	r := tlog.PollReceipt{Pos: w.pos, Poll: id, Source: src, Con: conOf(src), Signed: signed, Hash: h[:], SentBatch: pages}
	w.receipts = append(w.receipts, r)
	if pages {
		w.seq++
		w.batches = append(w.batches, tlog.BatchEntry{Seq: w.seq, Source: src, Con: r.Con, Receipt: r.Hash})
	} else {
		w.open[src] = append(w.open[src], r)
	}
	return r
}

// other is a receipt log position taken by a call or another broker's business.
func (w *pollWorld) other() { w.pos++ }

func (w *pollWorld) flush(src string) {
	rs := w.open[src]
	delete(w.open, src)
	if len(rs) == 0 {
		return
	}
	signed := make([][]byte, len(rs))
	for i, r := range rs {
		signed[i] = r.Signed
	}
	h := watchwire.ReceiptsHash(signed)
	w.seq++
	w.summaries = append(w.summaries, tlog.PollsEntry{Seq: w.seq, Source: src, Con: conOf(src), First: rs[0].Pos,
		Last: rs[len(rs)-1].Pos, Polls: uint64(len(rs)), ReceiptsHash: h[:]})
}

func (w *pollWorld) flushAll() {
	for _, s := range []string{"src_a", "src_b", "src_c"} {
		w.flush(s)
	}
}

func (w *pollWorld) reconcile() ([]tlog.Finding, []tlog.PollReceipt) {
	return tlog.ReconcilePolls(w.receipts, w.batches, w.summaries, tlog.PollOptions{})
}

func pollKinds(fs []tlog.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Kind)
	}
	return out
}

// stream is a deterministic pseudo-random stream for the property tests: SHA-256 over a seed and a counter, so
// failures reproduce by seed (the repository draws randomness from crypto/rand only).
type stream struct {
	seed, n uint64
}

func newStream(seed, salt uint64) *stream { return &stream{seed: seed<<8 ^ salt} }

func (s *stream) Uint64() uint64 {
	s.n++
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], s.seed)
	binary.BigEndian.PutUint64(b[8:], s.n)
	h := sha256.Sum256(b[:])
	return binary.BigEndian.Uint64(h[:8])
}

// IntN returns a value in [0, n); the bias is negligible for the small n used here.
func (s *stream) IntN(n int) int { return int(s.Uint64() % uint64(n)) }

func (s *stream) Shuffle(n int, swap func(i, j int)) {
	for i := n - 1; i > 0; i-- {
		swap(i, s.IntN(i+1))
	}
}

// random builds an honest world of interleaved sources, calls, batches and summaries.
func randomPollWorld(r *stream, n int) *pollWorld {
	w := newPollWorld()
	srcs := []string{"src_a", "src_b", "src_c"}
	for range n {
		switch r.IntN(6) {
		case 0:
			w.other()
		case 1:
			w.flush(srcs[r.IntN(len(srcs))])
		default:
			w.poll(srcs[r.IntN(len(srcs))], r.IntN(4) == 0)
		}
	}
	w.flushAll()
	return w
}

func TestReconcilePollsHonest(t *testing.T) {
	w := newPollWorld()
	w.poll("src_a", false)
	w.other()
	w.poll("src_b", true)
	w.poll("src_a", false)
	w.poll("src_a", true) // a batch inside src_a's open summary range
	w.poll("src_b", false)
	w.poll("src_a", false)
	w.flushAll()
	w.summaries = append(w.summaries, tlog.PollsEntry{Seq: 99, Source: "src_c", Con: "con_c"}) // stream drops only
	f, left := w.reconcile()
	if len(f) != 0 || len(left) != 0 {
		t.Fatalf("%+v %+v", f, left)
	}
	if f, left := tlog.ReconcilePolls(nil, nil, nil, tlog.PollOptions{}); len(f) != 0 || len(left) != 0 {
		t.Fatal(f, left)
	}
}

// Property: an honest world reconciles with nothing left over, whatever the interleaving; and dropping any one
// entry, or changing a summary, is seen.
func TestReconcilePollsProperty(t *testing.T) {
	for i := range 300 {
		r := newStream(uint64(i), 7)
		w := randomPollWorld(r, 5+r.IntN(80))
		f, left := w.reconcile()
		if len(f) != 0 || len(left) != 0 {
			t.Fatalf("seed %d: honest world: %+v %+v", i, f, left)
		}
		// Shuffled input order changes nothing: receipts are matched by position, entries one by one.
		rs := slices.Clone(w.receipts)
		r.Shuffle(len(rs), func(a, b int) { rs[a], rs[b] = rs[b], rs[a] })
		if f, left := tlog.ReconcilePolls(rs, w.batches, w.summaries, tlog.PollOptions{}); len(f) != 0 || len(left) != 0 {
			t.Fatalf("seed %d: shuffled: %+v %+v", i, f, left)
		}
		if len(w.batches) > 0 {
			k := r.IntN(len(w.batches))
			hidden := w.batches[k]
			_, left := tlog.ReconcilePolls(w.receipts, slices.Delete(slices.Clone(w.batches), k, k+1), w.summaries, tlog.PollOptions{})
			if len(left) != 1 || string(left[0].Hash) != string(hidden.Receipt) {
				t.Fatalf("seed %d: hidden batch: %+v", i, left)
			}
		}
		if len(w.summaries) > 0 {
			k := r.IntN(len(w.summaries))
			hidden := w.summaries[k]
			_, left := tlog.ReconcilePolls(w.receipts, w.batches, slices.Delete(slices.Clone(w.summaries), k, k+1), tlog.PollOptions{})
			if uint64(len(left)) != hidden.Polls {
				t.Fatalf("seed %d: hidden summary of %d polls left %d", i, hidden.Polls, len(left))
			}
			for _, mut := range []func(*tlog.PollsEntry){
				func(s *tlog.PollsEntry) { s.Polls-- },
				func(s *tlog.PollsEntry) { s.Polls++ },
				func(s *tlog.PollsEntry) {
					s.ReceiptsHash = append([]byte{s.ReceiptsHash[0] ^ 1}, s.ReceiptsHash[1:]...)
				},
				func(s *tlog.PollsEntry) { s.Last = s.First - 1 },
			} {
				ss := slices.Clone(w.summaries)
				mut(&ss[k])
				f, _ := tlog.ReconcilePolls(w.receipts, w.batches, ss, tlog.PollOptions{})
				if !slices.Contains(pollKinds(f), tlog.FindingSummaryMismatch) {
					t.Fatalf("seed %d: changed summary %+v: %+v", i, ss[k], f)
				}
			}
		}
	}
}

func TestReconcilePollsFindings(t *testing.T) {
	t.Run("a batch the broker never signed", func(t *testing.T) {
		w := newPollWorld()
		w.poll("src_a", true)
		w.batches = append(w.batches, tlog.BatchEntry{Seq: 7, Source: "src_a", Con: "con_a", Receipt: []byte("x")})
		f, left := w.reconcile()
		if want := []tlog.Finding{{Kind: tlog.FindingBatchWithoutReceipt, Seq: 7, Source: "src_a"}}; !slices.Equal(f, want) || len(left) != 0 {
			t.Fatalf("%+v %+v", f, left)
		}
	})
	t.Run("a batch logged under another source and connection", func(t *testing.T) {
		w := newPollWorld()
		r := w.poll("src_a", true)
		w.batches[0].Source, w.batches[0].Con = "src_b", "con_b"
		f, _ := w.reconcile()
		if got := pollKinds(f); !slices.Equal(got, []string{tlog.FindingSrcMismatch, tlog.FindingConMismatch}) || f[0].Grant != fmt.Sprintf("%x", r.Poll) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("a summary under another connection", func(t *testing.T) {
		w := newPollWorld()
		w.poll("src_a", false)
		w.flushAll()
		w.summaries[0].Con = "con_z"
		if f, _ := w.reconcile(); !slices.Equal(pollKinds(f), []string{tlog.FindingConMismatch}) {
			t.Fatalf("%+v", f)
		}
	})
	t.Run("a summary logged twice", func(t *testing.T) {
		w := newPollWorld()
		w.poll("src_a", false)
		w.flushAll()
		dup := w.summaries[0]
		dup.Seq = 50
		w.summaries = append(w.summaries, dup)
		f, _ := w.reconcile()
		if want := []tlog.Finding{{Kind: tlog.FindingSummaryMismatch, Seq: 50, Source: "src_a"}}; !slices.Equal(f, want) {
			t.Fatalf("%+v", f)
		}
	})
	// A gateway that hides a batch can't account for its poll with a summary: a summary counts only polls without
	// pages, so the forged summary doesn't match and the poll stays unlogged.
	t.Run("a hidden batch claimed as an empty poll", func(t *testing.T) {
		w := newPollWorld()
		w.poll("src_a", false)
		hidden := w.poll("src_a", true)
		w.poll("src_a", false)
		w.batches = nil
		w.open["src_a"] = []tlog.PollReceipt{w.receipts[0], hidden, w.receipts[2]}
		w.flushAll()
		f, left := w.reconcile()
		if !slices.Equal(pollKinds(f), []string{tlog.FindingSummaryMismatch}) || len(left) != 1 || left[0].Pos != hidden.Pos {
			t.Fatalf("%+v %+v", f, left)
		}
		if u := tlog.PollUnlogged(left[0]); u.Kind != tlog.FindingPollUnlogged || u.Source != "src_a" || u.Receipt != hidden.Pos {
			t.Fatalf("%+v", u)
		}
	})
	t.Run("a summary from before the export covers without a check", func(t *testing.T) {
		w := newPollWorld()
		w.poll("src_a", false)
		w.poll("src_a", false)
		w.flushAll()
		w.receipts = w.receipts[1:] // the first rotated out
		w.summaries[0].Outside = true
		if f, left := w.reconcile(); len(f) != 0 || len(left) != 0 {
			t.Fatalf("%+v %+v", f, left)
		}
	})
	t.Run("a summary of another source covers nothing", func(t *testing.T) {
		w := newPollWorld()
		w.poll("src_a", false)
		w.flushAll()
		w.summaries[0].Source = "src_b"
		f, left := w.reconcile()
		if !slices.Equal(pollKinds(f), []string{tlog.FindingSummaryMismatch}) || len(left) != 1 {
			t.Fatalf("%+v %+v", f, left)
		}
	})
}

// Summaries and batch entries come from the gateway: no combination panics, and every receipt is either covered
// or returned.
func FuzzReconcilePolls(f *testing.F) {
	f.Add(uint64(1), uint64(3), uint64(2), []byte{1, 0, 1, 1, 0}, uint64(4))
	f.Add(uint64(5), uint64(0), uint64(9), []byte{}, uint64(0))
	f.Fuzz(func(t *testing.T, first, last, polls uint64, shape []byte, seed uint64) {
		if len(shape) > 64 {
			return
		}
		w := newPollWorld()
		for _, b := range shape {
			w.poll([]string{"src_a", "src_b"}[b&1], b&2 != 0)
		}
		r := newStream(seed, 1)
		w.summaries = append(w.summaries, tlog.PollsEntry{Seq: 1, Source: "src_a", First: first, Last: last, Polls: polls,
			ReceiptsHash: []byte{byte(r.Uint64())}})
		if len(w.batches) > 0 && r.IntN(2) == 0 {
			w.batches = w.batches[1:]
		}
		_, left := w.reconcile()
		if len(left) > len(w.receipts) {
			t.Fatal("more left than given")
		}
	})
}

// A summary at the edge of the export is checked as far as it can be: a forged wide range can't cover more polls
// than it claims, nor more than one summary holds, nor polls another summary covers.
func TestReconcilePollsOutsideSummaries(t *testing.T) {
	w := newPollWorld()
	for range 5 {
		w.poll("src_a", false)
	}
	cases := []struct {
		name string
		s    tlog.PollsEntry
		bad  bool
		left int
	}{
		{"honest, spanning the start", tlog.PollsEntry{First: 1, Last: 5, Polls: 7}, false, 0},
		{"fewer polls than it covers", tlog.PollsEntry{First: 1, Last: 5, Polls: 4}, true, 1},
		{"more polls than a summary holds", tlog.PollsEntry{First: 1, Last: 1 << 40, Polls: 1 << 20}, true, 0},
		{"a narrow range", tlog.PollsEntry{First: 1, Last: 2, Polls: 9}, false, 3},
		{"a range from position 0", tlog.PollsEntry{First: 0, Last: 5, Polls: 7}, true, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.s
			s.Seq, s.Source, s.Con, s.Outside = 1, "src_a", "con_a", true
			f, left := tlog.ReconcilePolls(w.receipts, nil, []tlog.PollsEntry{s}, tlog.PollOptions{})
			if (len(f) == 1 && f[0].Kind == tlog.FindingSummaryMismatch) != tc.bad || (!tc.bad && len(f) != 0) || len(left) != tc.left {
				t.Fatalf("%+v %+v", f, left)
			}
		})
	}
	two := []tlog.PollsEntry{{Seq: 1, Source: "src_a", Con: "con_a", First: 1, Last: 5, Polls: 5, Outside: true},
		{Seq: 2, Source: "src_a", Con: "con_a", First: 1, Last: 5, Polls: 5, Outside: true}}
	if f, _ := tlog.ReconcilePolls(w.receipts, nil, two, tlog.PollOptions{}); len(f) != 1 || f[0].Seq != 2 {
		t.Fatalf("overlapping: %+v", f)
	}
}
