package audit_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/brokerlog/brokerlogtest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/tlog"
	"viakelso.com/kelso/pkg/watchwire"
)

// v2Broker is a broker receipt log with receipts of both versions and poll receipts, as a current broker
// writes it (brokerlogtest signs only v1 call receipts).
type v2Broker struct {
	t       *testing.T
	id      string
	pub     ed25519.PublicKey
	signer  cose.Ed25519Signer
	entries [][]byte
	prev    []byte
	seq     uint64
	from    uint64 // a partial export's first position (0: the whole log)
	last    []byte // the last receipt signed
	// exportAt is the time (ms) the export's head is signed with; 0 means 1, before every receipt.
	exportAt uint64
}

func newV2Broker(t *testing.T) *v2Broker {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := grant.BrokerID(pub)
	return &v2Broker{t: t, id: id, pub: pub, signer: cose.Ed25519Signer{Kid: id, Priv: priv}, prev: make([]byte, 32)}
}

// sign appends a receipt at time at and returns its signed bytes and log position.
func (b *v2Broker) sign(r grant.Receipt, at uint64) ([]byte, uint64) {
	b.t.Helper()
	r.Brk, r.T0, r.T1 = b.id, at, at
	if r.RH == nil {
		r.RH = bytes.Repeat([]byte{1}, 32)
	}
	if r.RespD == nil {
		r.RespD = bytes.Repeat([]byte{2}, 32)
	}
	signed, err := grant.SignReceipt(context.Background(), b.signer, r)
	if err != nil {
		b.t.Fatal(err)
	}
	b.seq++
	enc, err := dcbor.Marshal(brokerlog.ReceiptEntry{Seq: b.seq, At: at, Receipt: signed, Prev: b.prev})
	if err != nil {
		b.t.Fatal(err)
	}
	h := brokerlog.HashEntry(brokerlog.ReceiptLogTag, enc)
	b.prev, b.entries, b.last = h[:], append(b.entries, enc), signed
	return signed, b.seq
}

func (b *v2Broker) bytes() []byte {
	b.t.Helper()
	ex := brokerlog.Export{From: b.from, Anchors: [][]byte{}, Entries: b.entries, Pub: b.pub}
	if len(b.entries) > 0 {
		payload, err := dcbor.Marshal(brokerlog.Checkpoint{V: brokerlog.CheckpointVersion, Brk: b.id, Seq: b.seq, Head: b.prev, At: max(b.exportAt, 1)})
		if err != nil {
			b.t.Fatal(err)
		}
		if ex.Head, err = cose.Sign(context.Background(), b.signer, brokerlog.ReceiptCheckpointContentType, payload); err != nil {
			b.t.Fatal(err)
		}
	}
	out, err := dcbor.Marshal(ex)
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

// v2World is a gateway log and a v2 broker log that start out agreeing.
type v2World struct {
	t *testing.T
	l *audittest.Log
	b *v2Broker
	// open holds each source's polls without a batch since its last summary, as the broker counts them.
	open map[string][]openPoll
}

type openPoll struct {
	signed []byte
	pos    uint64
}

func newV2World(t *testing.T) *v2World {
	return &v2World{t: t, l: audittest.New(t), b: newV2Broker(t), open: map[string][]openPoll{}}
}

// now is the gateway log's time, in ms, after a filler entry.
func (w *v2World) now() uint64 {
	return uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
}

// call has the broker execute an op call and the gateway log it, describing it with op and con.
func (w *v2World) call(v uint, op, con, loggedOp, loggedCon string) []byte {
	g := brokerlogtest.Grant()
	r := grant.Receipt{V: v, Gid: g, Call: callOf(g), Out: "ok"}
	if v == grant.ReceiptV2 {
		r.Op, r.Con = op, con
	}
	signed, _ := w.b.sign(r, w.now()+1)
	w.l.Append(map[string]any{"event": "call.completed", "call": callOf(g), "broker": w.b.id,
		"grant": hex.EncodeToString(g), "receipt": hex.EncodeToString(brokerlogtest.Hash(signed)),
		"connection": loggedCon, "connector": "github", "tier": "op", "op": loggedOp, "result": map[string]any{"status": "ok"}})
	return g
}

// poll has the broker poll src at time at (ms). A poll with pages sends a batch, which the gateway logs when
// logged; a poll without is counted in the source's open summary.
func (w *v2World) poll(src string, pages bool, at uint64, logged bool) []byte {
	gid := brokerlogtest.Grant()
	respd := sha256.Sum256(mustPages(w.t, nil))
	if pages {
		respd = sha256.Sum256(mustPages(w.t, [][]byte{[]byte(`{"id":1}`)}))
	}
	signed, pos := w.b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: gid, Call: grant.ReceiptCallPoll, Out: "ok",
		Op: "github.issue.list@1", Con: "con_" + src, Src: src, RespD: respd[:]}, at)
	switch {
	case !pages:
		w.open[src] = append(w.open[src], openPoll{signed, pos})
	case logged:
		w.l.Append(map[string]any{"event": "watch.batch", "kind": "call", "source": src, "connection": "con_" + src,
			"broker": w.b.id, "epoch": 1, "seq": pos, "items": 1, "receipt": hex.EncodeToString(brokerlogtest.Hash(signed)),
			"batch_hash": hex.EncodeToString(make([]byte, 32)), "gap": false})
	}
	return gid
}

// summary sends src's open summary and, when logged, has the gateway log it as watch.polls.
func (w *v2World) summary(src string, logged bool) {
	ps := w.open[src]
	delete(w.open, src)
	if len(ps) == 0 || !logged {
		return
	}
	signed := make([][]byte, len(ps))
	for i, p := range ps {
		signed[i] = p.signed
	}
	h := watchwire.ReceiptsHash(signed)
	w.l.Append(map[string]any{"event": "watch.polls", "kind": "call", "source": src, "connection": "con_" + src,
		"broker": w.b.id, "first_receipt": ps[0].pos, "last_receipt": ps[len(ps)-1].pos, "polls": len(ps),
		"stream_dropped": 0, "receipts_hash": hex.EncodeToString(h[:])})
}

func mustPages(t *testing.T, pages [][]byte) []byte {
	b, err := watchwire.EncodePages(pages)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (w *v2World) reconcile(opts audit.ReconcileOptions) audit.ReconcileResult {
	w.t.Helper()
	w.l.Append(map[string]any{"event": "other"})
	w.l.Checkpoint()
	opts.Broker, opts.PageSize = w.b.id, 7
	if opts.Grace == 0 {
		opts.Grace = -1
	}
	res, err := audit.Reconcile(context.Background(), audittest.NewServer(w.l).Source(), pinned(w.t, w.l),
		&config.AuditState{}, w.b.bytes(), opts)
	if err != nil {
		w.t.Fatal(err)
	}
	return res
}

// A mixed log verifies and reconciles: v1 receipts from before the upgrade, v2 receipts after, an admin entry of a
// credential action described by its event.
func TestReconcileMixedVersions(t *testing.T) {
	w := newV2World(t)
	w.call(grant.ReceiptV1, "", "", "github.issue.get@1", "con_a")
	w.call(grant.ReceiptV2, "github.issue.get@1", "con_a", "github.issue.get@1", "con_a")
	g := brokerlogtest.Grant()
	signed, _ := w.b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: g, Call: "call_cred", Out: "ok", Op: "put", Con: "con_a"}, w.now())
	w.l.Append(map[string]any{"kind": "admin", "event": "connection.credential_put", "call": "call_cred", "broker": w.b.id,
		"connection": "con_a", "label": "x", "slot": "default", "grant": hex.EncodeToString(g),
		"receipt": hex.EncodeToString(brokerlogtest.Hash(signed)), "result": map[string]any{"status": "ok"}})
	res := w.reconcile(audit.ReconcileOptions{})
	if !res.OK || res.Receipts != 3 || res.ReceiptsV1 != 1 || len(res.Findings) != 0 {
		t.Fatalf("%+v", res)
	}
}

// The acceptance case: a compromised gateway runs a write and logs it under its true grant and call as a read, or
// on another connection. The receipt names what ran.
func TestReconcileFindsAMisdescribedCall(t *testing.T) {
	w := newV2World(t)
	write := w.call(grant.ReceiptV2, "github.issue.comment.create@1", "con_a", "github.issue.get@1", "con_a")
	other := w.call(grant.ReceiptV2, "github.issue.get@1", "con_a", "github.issue.get@1", "con_b")
	w.call(grant.ReceiptV2, "github.issue.get@1", "con_a", "github.issue.get@1", "con_a")
	res := w.reconcile(audit.ReconcileOptions{})
	if res.OK || res.Status != audit.ReconcileMismatch || !res.Audit.OK {
		t.Fatalf("%+v", res)
	}
	want := map[string]string{hex.EncodeToString(write): tlog.FindingOpMismatch, hex.EncodeToString(other): tlog.FindingConMismatch}
	if len(res.Findings) != 2 {
		t.Fatalf("%+v", res.Findings)
	}
	for _, f := range res.Findings {
		if want[f.Grant] != f.Kind {
			t.Fatalf("%+v", res.Findings)
		}
	}
}

// Polls: batches and summaries account for every poll; empty polls covered by a summary reconcile; a poll in
// neither is poll_unlogged.
func TestReconcilePolls(t *testing.T) {
	old := func(w *v2World, d time.Duration) uint64 { return w.now() - uint64(d.Milliseconds()) }

	t.Run("every poll accounted for", func(t *testing.T) {
		w := newV2World(t)
		at := old(w, time.Hour)
		w.poll("src_a", false, at, true)
		w.call(grant.ReceiptV2, "github.issue.get@1", "con_a", "github.issue.get@1", "con_a")
		w.poll("src_b", true, at+1, true)
		w.poll("src_a", false, at+2, true)
		w.poll("src_a", true, at+3, true) // a batch inside src_a's summary range
		w.poll("src_a", false, at+4, true)
		w.summary("src_a", true)
		w.poll("src_b", false, at+5, true)
		w.summary("src_b", true)
		res := w.reconcile(audit.ReconcileOptions{})
		if !res.OK || res.Polls != 6 || res.Batches != 2 || res.Summaries != 2 || res.Receipts != 1 || len(res.Findings) != 0 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("a poll outside every batch and summary", func(t *testing.T) {
		w := newV2World(t)
		at := old(w, time.Hour)
		w.poll("src_a", false, at, true)
		w.summary("src_a", true)
		hidden := w.poll("src_a", false, at+1, true)
		w.summary("src_a", false) // never logged
		hiddenBatch := w.poll("src_a", true, at+2, false)
		res := w.reconcile(audit.ReconcileOptions{})
		if res.Status != audit.ReconcileMismatch {
			t.Fatalf("%+v", res)
		}
		got := map[string]string{}
		for _, f := range res.Findings {
			got[f.Grant] = f.Kind
			if f.Source != "src_a" || f.Receipt == 0 {
				t.Fatalf("%+v", f)
			}
		}
		if len(got) != 2 || got[hex.EncodeToString(hidden)] != tlog.FindingPollUnlogged ||
			got[hex.EncodeToString(hiddenBatch)] != tlog.FindingPollUnlogged {
			t.Fatalf("%+v", res.Findings)
		}
	})
	t.Run("a summary that doesn't match the broker's receipts", func(t *testing.T) {
		w := newV2World(t)
		at := old(w, time.Hour)
		w.poll("src_a", false, at, true)
		w.poll("src_a", false, at+1, true)
		w.open["src_a"] = w.open["src_a"][1:] // the gateway logs one poll for two, under the first one's hash
		w.open["src_a"][0].signed = []byte("forged")
		w.summary("src_a", true)
		res := w.reconcile(audit.ReconcileOptions{})
		if !slices.Equal(kinds(res.Findings), []string{tlog.FindingSummaryMismatch, tlog.FindingPollUnlogged}) {
			t.Fatalf("%+v", res.Findings)
		}
	})
	t.Run("recent polls", func(t *testing.T) {
		w := newV2World(t)
		now := w.now()
		w.poll("src_a", false, now, true) // its summary is still open at the broker
		w.poll("src_a", true, now, false) // its batch not logged yet
		res := w.reconcile(audit.ReconcileOptions{Grace: audit.DefaultGrace})
		if res.Status != audit.ReconcileIncomplete || res.OpenPolls != 1 || res.Pending != 1 || len(res.Findings) != 0 {
			t.Fatalf("%+v", res)
		}
		// Only the open summary: ok, with a note.
		w = newV2World(t)
		w.poll("src_a", false, w.now(), true)
		res = w.reconcile(audit.ReconcileOptions{Grace: audit.DefaultGrace})
		if !res.OK || res.OpenPolls != 1 || len(res.Notes) != 1 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("before --since", func(t *testing.T) {
		w := newV2World(t)
		at := old(w, 2*time.Hour)
		w.poll("src_a", false, at, true)
		w.poll("src_a", false, at+uint64(time.Hour.Milliseconds()), true)
		w.summary("src_a", true) // spans the window's start
		w.poll("src_a", true, at, true)
		since := time.UnixMilli(int64(at) + 1000)
		res := w.reconcile(audit.ReconcileOptions{Since: since})
		if !res.OK || res.Polls != 1 || res.NotInExport != 1 || res.SummariesOutside != 1 || len(res.Findings) != 0 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("an unreadable watch entry", func(t *testing.T) {
		w := newV2World(t)
		w.l.Append(map[string]any{"event": "watch.polls", "broker": w.b.id, "source": "src_a", "polls": "many"})
		w.l.Append(map[string]any{"event": "watch.batch", "broker": w.b.id, "source": "src_a", "receipt": "zz"})
		w.l.Append(map[string]any{"event": "watch.batch", "broker": "brk_other", "receipt": "zz"})
		res := w.reconcile(audit.ReconcileOptions{})
		if !slices.Equal(kinds(res.Findings), []string{tlog.FindingEntryUnreadable, tlog.FindingEntryUnreadable}) {
			t.Fatalf("%+v", res.Findings)
		}
	})
	t.Run("a batch logged after the export", func(t *testing.T) {
		w := newV2World(t)
		w.poll("src_a", false, old(w, time.Hour), true)
		w.summary("src_a", true)
		export := w.b.bytes()
		w.poll("src_a", true, w.now(), true)
		w.l.Append(map[string]any{"event": "other"})
		w.l.Checkpoint()
		res, err := audit.Reconcile(context.Background(), audittest.NewServer(w.l).Source(), pinned(t, w.l),
			&config.AuditState{}, export, audit.ReconcileOptions{Broker: w.b.id, Grace: -1})
		if err != nil || !res.OK || res.AfterExport != 1 {
			t.Fatalf("%+v %v", res, err)
		}
	})
}

// A watch.batch entry's receipt is judged by the export's end, as a call's: one the export should hold is a finding even
// when the broker logged nothing after it, and one within the grace of the end is undecided.
func TestReconcileBatchesAtTheExportsEnd(t *testing.T) {
	const grace = 30 * time.Second
	graceMs := uint64(grace.Milliseconds())
	for _, c := range []struct {
		name   string
		end    int64 // after the batch's entry, ms
		status string
	}{
		{"well before the end", int64(graceMs) + 1, audit.ReconcileMismatch},
		{"near the end", int64(graceMs), audit.ReconcileIncomplete},
		{"after the end", -1, audit.ReconcileOK},
	} {
		w := newV2World(t)
		w.call(grant.ReceiptV2, "x.get@1", "con_a", "x.get@1", "con_a")
		w.call(grant.ReceiptV2, "x.get@1", "con_a", "x.get@1", "con_a")
		for range 60 {
			w.now() // 1.5 s apart: both receipts are older than the grace
		}
		e := w.l.Append(map[string]any{"event": "watch.batch", "source": "src_a", "connection": "con_src_a", "broker": w.b.id,
			"receipt": hex.EncodeToString(make([]byte, 32))})
		w.b.exportAt = uint64(e.Time.UnixMilli() + c.end)
		res := w.reconcile(audit.ReconcileOptions{Grace: grace})
		if res.Status != c.status || (c.status == audit.ReconcileOK) != (res.AfterExport == 1) {
			t.Fatalf("%s: %+v", c.name, res)
		}
		switch c.status {
		case audit.ReconcileMismatch:
			if !slices.Equal(kinds(res.Findings), []string{tlog.FindingBatchWithoutReceipt}) {
				t.Fatalf("%s: %+v", c.name, res.Findings)
			}
		case audit.ReconcileIncomplete:
			if !slices.Equal(res.UndecidedEntries, []uint64{e.Seq}) || res.Batches != 0 {
				t.Fatalf("%s: %+v", c.name, res)
			}
			// Only an export from the first receipt on compares the batch.
			first, err := brokerlog.DecodeReceiptEntry(w.b.entries[0])
			if err != nil {
				t.Fatal(err)
			}
			if got, err := time.Parse(time.RFC3339, res.NextSince); err != nil || uint64(got.UnixMilli()) != first.At {
				t.Fatalf("%s: next_since %q, want %d ms", c.name, res.NextSince, first.At)
			}
		}
	}
}

// A batch without its receipt is outside the comparison when it is from before --since, and with a partial export
// however late it was logged: a batch sent again after an outage can be long after its poll.
func TestReconcileBatchesOutsideTheWindow(t *testing.T) {
	world := func() (*v2World, time.Time) {
		w := newV2World(t)
		w.call(grant.ReceiptV2, "x.get@1", "con_a", "x.get@1", "con_a")
		w.call(grant.ReceiptV2, "x.get@1", "con_a", "x.get@1", "con_a")
		w.now()
		e := w.l.Append(map[string]any{"event": "watch.batch", "source": "src_a", "connection": "con_src_a", "broker": w.b.id,
			"receipt": hex.EncodeToString(make([]byte, 32))})
		w.b.exportAt = uint64(e.Time.UnixMilli()) + 1000
		return w, e.Time
	}
	w, at := world()
	if res := w.reconcile(audit.ReconcileOptions{Since: at.Add(time.Millisecond)}); !res.OK || res.NotInExport < 1 || res.Batches != 0 {
		t.Fatalf("before --since: %+v", res)
	}
	if res := w.reconcile(audit.ReconcileOptions{Since: at}); !slices.Equal(kinds(res.Findings), []string{tlog.FindingBatchWithoutReceipt}) {
		t.Fatalf("at --since: %+v", res)
	}
	w, _ = world()
	w.b.entries, w.b.from = w.b.entries[1:], 2
	if res := w.reconcile(audit.ReconcileOptions{}); !res.OK || res.Batches != 0 || res.NotInExport != 2 {
		t.Fatalf("a partial export: %+v", res)
	}
}

// Poll pages at the edges of the log and the rejected-batch entry, at the CLI.
func TestReconcilePollEdges(t *testing.T) {
	old := func(w *v2World, d time.Duration) uint64 { return w.now() - uint64(d.Milliseconds()) }
	pagesD := sha256.Sum256(mustPages(t, [][]byte{[]byte(`{"id":1}`)}))

	t.Run("a poll that failed after a page is in its summary", func(t *testing.T) {
		w := newV2World(t)
		at := old(w, time.Hour)
		signed, pos := w.b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: brokerlogtest.Grant(), Call: grant.ReceiptCallPoll,
			Out: "failed", Ref: grant.RefusalUpstreamError, Op: "github.issue.list@1", Con: "con_src_a", Src: "src_a",
			RespD: pagesD[:]}, at)
		w.open["src_a"] = append(w.open["src_a"], openPoll{signed, pos})
		w.poll("src_a", false, at+1, true)
		w.summary("src_a", true)
		if res := w.reconcile(audit.ReconcileOptions{}); !res.OK || res.Polls != 2 || len(res.Findings) != 0 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("a rejected batch", func(t *testing.T) {
		w := newV2World(t)
		w.poll("src_a", true, old(w, time.Hour), false)
		// The gateway logs the rejection with the receipt's hash.
		w.l.Append(map[string]any{"event": "watch.batch_rejected", "source": "src_a", "broker": w.b.id,
			"reason": "too_large", "receipt": hex.EncodeToString(brokerlogtest.Hash(w.b.last))})
		if res := w.reconcile(audit.ReconcileOptions{}); !res.OK || res.Batches != 1 || len(res.Findings) != 0 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("the gateway stopped logging while quiet sources ran", func(t *testing.T) {
		w := newV2World(t)
		head := w.now()
		quiet := w.poll("src_a", false, head, true)
		// The broker went on for another 20 minutes; the gateway logged nothing more.
		w.b.sign(grant.Receipt{V: grant.ReceiptV2, Gid: brokerlogtest.Grant(), Call: "call_x", Out: "ok", Op: "x@1", Con: "c"},
			head+uint64((20*time.Minute).Milliseconds()))
		res := w.reconcile(audit.ReconcileOptions{Grace: audit.DefaultGrace})
		if res.Status != audit.ReconcileIncomplete || !slices.Contains(res.PendingGrants, hex.EncodeToString(quiet)) || res.OpenPolls != 0 {
			t.Fatalf("%+v", res)
		}
	})
	t.Run("a batch whose receipt is before a partial export", func(t *testing.T) {
		w := newV2World(t)
		w.poll("src_a", true, old(w, time.Hour), true)
		w.call(grant.ReceiptV2, "x.get@1", "con_a", "x.get@1", "con_a")
		w.b.entries, w.b.from = w.b.entries[1:], 2 // the poll's receipt rotated out
		res := w.reconcile(audit.ReconcileOptions{})
		if !res.OK || res.NotInExport != 1 || res.Receipts != 1 || len(res.Findings) != 0 {
			t.Fatalf("%+v", res)
		}
	})
}

// Polls of a connection whose watch entries are redacted for the reader are withheld; another connection's unlogged
// batch is still a finding.
func TestReconcileRedactedPolls(t *testing.T) {
	w := newV2World(t)
	w.poll("theirs", true, w.now()+1, true)
	w.poll("mine", true, w.now()+1, true)
	srv := audittest.NewServer(w.l)
	srv.Edit = redactFor(func(_ uint64, e map[string]any) bool { return e["connection"] == "con_theirs" })
	reconcile := func() audit.ReconcileResult {
		t.Helper()
		w.l.Append(map[string]any{"event": "other"})
		w.l.Checkpoint()
		res, err := audit.Reconcile(context.Background(), srv.Source(), pinned(t, w.l), &config.AuditState{}, w.b.bytes(),
			audit.ReconcileOptions{Broker: w.b.id, PageSize: 7, Grace: -1})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := reconcile(); res.Status != audit.ReconcileIncomplete || res.Withheld != 1 || len(res.Findings) != 0 {
		t.Fatalf("%+v", res)
	}
	w.poll("mine", true, w.now()+1, false)
	if res := reconcile(); res.Status != audit.ReconcileMismatch || res.Withheld != 1 || len(res.Findings) != 1 {
		t.Fatalf("%+v", res)
	}
}
