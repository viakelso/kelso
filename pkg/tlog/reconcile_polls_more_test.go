package tlog_test

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/tlog"
	"viakelso.com/kelso/pkg/watchwire"
)

// A poll sent a batch only when it succeeded with pages: a poll that failed after reading a page is counted in its
// summary, and a successful gap-only poll is covered by its batch entry.
func TestSentBatch(t *testing.T) {
	none, _ := watchwire.EncodePages(nil)
	one, _ := watchwire.EncodePages([][]byte{[]byte(`[{"id":1}]`)})
	noneD, oneD := sha256.Sum256(none), sha256.Sum256(one)
	cases := []struct {
		out   string
		respd []byte
		want  bool
	}{
		{"ok", oneD[:], true},
		{"ok", noneD[:], false},
		{"failed", oneD[:], false},
		{"refused", oneD[:], false},
		{"unknown", oneD[:], false},
		{"failed", noneD[:], false},
		{"ok", nil, true}, // not the no-pages digest: a batch is expected, so its absence is seen
	}
	for _, tc := range cases {
		if got := tlog.SentBatch(tc.out, tc.respd); got != tc.want {
			t.Errorf("SentBatch(%s, %x) = %v", tc.out, tc.respd, got)
		}
	}
}

// A compromised gateway logs many wide summaries over many receipts. The work stays linear: each
// summary's walk stops past its poll count.
func TestReconcilePollsBoundedByForgedSummaries(t *testing.T) {
	const n = 20000
	rs, ss := wideForgery(n)
	start := time.Now()
	f, _ := tlog.ReconcilePolls(rs, nil, ss, tlog.PollOptions{})
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("%d receipts and %d wide summaries took %s", n, n, d)
	}
	for _, x := range f {
		if x.Kind != tlog.FindingSummaryMismatch {
			t.Fatalf("%+v", x)
		}
	}
	// The first summary takes the first 100 receipts and fails on its hash; every later one overlaps it.
	if len(f) != n {
		t.Fatalf("%d of %d forged summaries reported", len(f), n)
	}
}

func BenchmarkReconcilePollsForgedSummaries(b *testing.B) {
	rs, ss := wideForgery(5000)
	b.ResetTimer()
	for range b.N {
		tlog.ReconcilePolls(rs, nil, ss, tlog.PollOptions{})
	}
}

func wideForgery(n int) ([]tlog.PollReceipt, []tlog.PollsEntry) {
	rs := make([]tlog.PollReceipt, n)
	ss := make([]tlog.PollsEntry, n)
	for i := range n {
		signed := fmt.Appendf(nil, "r%d", i)
		h := sha256.Sum256(signed)
		rs[i] = tlog.PollReceipt{Pos: uint64(i + 1), Poll: h[:16], Source: "src_a", Con: "con_a", Signed: signed, Hash: h[:]}
		ss[i] = tlog.PollsEntry{Seq: uint64(i + 1), Source: "src_a", Con: "con_a", First: 1, Last: uint64(n),
			Polls: watchwire.MaxSummaryPolls, ReceiptsHash: make([]byte, 32)}
	}
	return rs, ss
}

// A summary is logged after its polls: it can't cover a receipt the broker logged after the summary's entry (plus
// the grace).
func TestReconcilePollsLateReceipt(t *testing.T) {
	w := newPollWorld()
	w.poll("src_a", false)
	w.poll("src_a", false)
	w.flushAll()
	w.receipts[0].At, w.receipts[1].At = 1_000, 100_000
	w.summaries[0].At = 50_000
	f, _ := tlog.ReconcilePolls(w.receipts, nil, w.summaries, tlog.PollOptions{Grace: 30 * time.Second})
	if !slices.Equal(pollKinds(f), []string{tlog.FindingSummaryMismatch}) {
		t.Fatalf("%+v", f)
	}
	if f, left := tlog.ReconcilePolls(w.receipts, nil, w.summaries, tlog.PollOptions{Grace: time.Minute}); len(f) != 0 || len(left) != 0 {
		t.Fatalf("within the grace: %+v %+v", f, left)
	}
}

// A rejected batch accounts for its poll; a rejected batch of a source the gateway doesn't know names no
// connection, and isn't compared on it.
func TestReconcilePollsRejectedBatch(t *testing.T) {
	w := newPollWorld()
	r := w.poll("src_a", true)
	w.batches = []tlog.BatchEntry{{Seq: 1, Source: "src_a", Receipt: r.Hash, Rejected: true}}
	if f, left := w.reconcile(); len(f) != 0 || len(left) != 0 {
		t.Fatalf("%+v %+v", f, left)
	}
	w.batches[0].Source = "src_b"
	if f, _ := w.reconcile(); !slices.Equal(pollKinds(f), []string{tlog.FindingSrcMismatch}) {
		t.Fatalf("%+v", f)
	}
}

func TestParseWatchEntry(t *testing.T) {
	h := hex.EncodeToString(make([]byte, 32))
	cases := []struct {
		body           string
		ok, batch, rej bool
	}{
		{`{"event":"watch.batch","broker":"b","source":"s","connection":"c","receipt":"` + h + `"}`, true, true, false},
		{`{"event":"watch.batch_rejected","broker":"b","source":"s","receipt":"` + h + `","reason":"too_large"}`, true, true, true},
		{`{"event":"watch.polls","broker":"b","source":"s","first_receipt":1,"last_receipt":2,"polls":2,"receipts_hash":"` + h + `"}`, true, false, false},
		{`{"event":"watch.polls","broker":"b","source":"s","stream_dropped":3,"receipts_hash":""}`, true, false, false},
		{`{"event":"watch.batch","receipt":"zz"}`, false, false, false},
		{`{"event":"watch.batch","receipt":"00"}`, false, false, false},
		{`{"event":"watch.polls","polls":"many"}`, false, false, false},
		{`{"event":"watch.polls","polls":1,"receipts_hash":""}`, false, false, false},
		{`{"event":"other"}`, false, false, false},
	}
	for _, tc := range cases {
		b, p, ok := tlog.ParseWatchEntry([]byte(tc.body), 3, 9)
		if ok != tc.ok || (b != nil) != tc.batch || (tc.ok && !tc.batch && p == nil) || (b != nil && (b.Rejected != tc.rej || b.Seq != 3 || b.At != 9)) {
			t.Errorf("%s: %+v %+v %v", tc.body, b, p, ok)
		}
	}
	if ev, brk, ok := tlog.WatchEvent([]byte(`{"event":"watch.batch_rejected","broker":"brk_x"}`)); !ok || ev != tlog.EventWatchBatchRejected || brk != "brk_x" {
		t.Fatal(ev, brk, ok)
	}
	if _, _, ok := tlog.WatchEvent([]byte(`{"event":"call.completed","broker":"brk_x"}`)); ok {
		t.Fatal("a call entry read as a watch entry")
	}
}

// Watch entries come from the gateway: no body panics the parser.
func FuzzParseWatchEntry(f *testing.F) {
	f.Add([]byte(`{"event":"watch.polls","first_receipt":1,"last_receipt":2,"polls":2,"receipts_hash":"00"}`))
	f.Add([]byte(`{"event":"watch.batch","receipt":"` + hex.EncodeToString(make([]byte, 32)) + `"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		b, p, ok := tlog.ParseWatchEntry(body, 1, 1)
		if ok && (b == nil) == (p == nil) {
			t.Fatalf("%+v %+v", b, p)
		}
	})
}
