package receipts_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"path/filepath"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/grant/dcbor"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

func setup(t *testing.T, o receipts.Options) (*receipts.Log, ed25519.PublicKey, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	kp := filepath.Join(dir, "keyring")
	if err := localfile.Create(kp); err != nil {
		t.Fatal(err)
	}
	kr, err := localfile.New(kp)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: kr,
		Workspace: "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa", BrokerGroup: "grp_aaaaaaaaaaaaaaaaaaaaaaaaaa"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clock := testkit.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	if o.Now == nil {
		o.Now = clock.Now
	}
	l, err := receipts.New(st, cose.Ed25519Signer{Kid: grant.BrokerID(pub), Priv: priv}, o)
	if err != nil {
		t.Fatal(err)
	}
	return l, pub, st
}

func receipt(i int) grant.Receipt {
	rh := sha256.Sum256([]byte{byte(i)})
	return grant.Receipt{Gid: bytes.Repeat([]byte{byte(i)}, 16), Call: "call_x", RH: rh[:], St: 200, Out: "ok",
		RespD: rh[:], T0: 1, T1: 2}
}

func TestAppendVerifyAndCheckpoint(t *testing.T) {
	ctx := context.Background()
	l, pub, _ := setup(t, receipts.Options{})
	for i := range 10 {
		signed, seq, err := l.Append(ctx, receipt(i))
		if err != nil || seq != uint64(i+1) {
			t.Fatalf("append %d: %d %v", i, seq, err)
		}
		r, err := grant.VerifyReceipt(signed, pub)
		if err != nil || r.Brk != l.BrokerID() {
			t.Fatalf("receipt: %v", err)
		}
	}
	seq, head, err := l.Verify(pub)
	if err != nil || seq != 10 {
		t.Fatalf("verify: %d %v", seq, err)
	}
	cpb, err := l.Checkpoint(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := receipts.VerifyCheckpoint(cpb, pub)
	if err != nil || cp.Seq != 10 || !bytes.Equal(cp.Head, head[:]) {
		t.Fatalf("checkpoint %+v %v", cp, err)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	if _, err := receipts.VerifyCheckpoint(cpb, other); err == nil {
		t.Fatal("checkpoint verified under another key")
	}
	if _, _, err := l.Verify(other); err == nil {
		t.Fatal("log verified under another key")
	}
}

func reencode(t *testing.T, b []byte, fn func(*receipts.Entry)) []byte {
	t.Helper()
	e, err := receipts.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	fn(&e)
	out, err := dcbor.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTamperedExportFails(t *testing.T) {
	ctx := context.Background()
	l, pub, _ := setup(t, receipts.Options{})
	for i := range 5 {
		if _, _, err := l.Append(ctx, receipt(i)); err != nil {
			t.Fatal(err)
		}
	}
	ex, err := l.Export(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receipts.Verify(ex, pub); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*receipts.Export){
		"drop middle": func(e *receipts.Export) { e.Entries = append(e.Entries[:2:2], e.Entries[3:]...) },
		"swap":        func(e *receipts.Export) { e.Entries[1], e.Entries[2] = e.Entries[2], e.Entries[1] },
		"edit time": func(e *receipts.Export) {
			e.Entries[3] = reencode(t, e.Entries[3], func(x *receipts.Entry) { x.At++ })
		},
		"edit receipt": func(e *receipts.Export) {
			e.Entries[0] = reencode(t, e.Entries[0], func(x *receipts.Entry) { x.Receipt[len(x.Receipt)-1] ^= 1 })
		},
		"drop first": func(e *receipts.Export) { e.Entries = e.Entries[1:] },
		"cut tail":   func(e *receipts.Export) { e.Entries = e.Entries[:3] },
		"no head":    func(e *receipts.Export) { e.Head = nil },
		"tally and receipt": func(e *receipts.Export) {
			e.Entries[4] = reencode(t, e.Entries[4], func(x *receipts.Entry) {
				x.Tally = &receipts.Tally{Counts: map[string]uint64{"grant_replayed": 1}, GD: make([]byte, 32)}
			})
		},
	}
	for name, mut := range mutations {
		t.Run(name, func(t *testing.T) {
			cp := receipts.Export{Anchors: ex.Anchors, Head: ex.Head, Entries: append([][]byte(nil), ex.Entries...)}
			mut(&cp)
			if _, _, err := receipts.Verify(cp, pub); err == nil {
				t.Fatal("a tampered log verified")
			}
		})
	}
	// A partial export (seq ≥ from) verifies on its own: its head checkpoint is signed at export time.
	part, err := l.Export(ctx, 3)
	if err != nil {
		t.Fatal(err)
	}
	if seq, _, err := receipts.Verify(part, pub); err != nil || seq != 5 || len(part.Entries) != 3 {
		t.Fatalf("partial export: %d %v", seq, err)
	}
}

func TestReplayFloodIsTallied(t *testing.T) {
	ctx := context.Background()
	clock := testkit.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	l, pub, st := setup(t, receipts.Options{Now: clock.Now, TallyWindow: time.Minute})
	if _, _, err := l.Append(ctx, receipt(1)); err != nil {
		t.Fatal(err)
	}
	gid := receipt(1).Gid
	for range 10000 {
		if err := l.Refused(ctx, grant.RefusalGrantReplayed, gid); err != nil {
			t.Fatal(err)
		}
	}
	count := func() int {
		var n int
		_ = st.View(func(tx *store.Tx) error { n, _ = tx.LogSize(store.ReceiptLog); return nil })
		return n
	}
	if n := count(); n != 1 {
		t.Fatalf("a replay flood within one window grew the log to %d entries", n)
	}
	clock.Advance(time.Minute)
	if err := l.Refused(ctx, grant.RefusalGrantExpired, gid); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 2 {
		t.Fatalf("the tally was not appended after its window: %d entries", n)
	}
	for range 100 {
		_ = l.Refused(ctx, grant.RefusalGrantReplayed, gid)
	}
	if _, _, err := l.Append(ctx, receipt(2)); err != nil { // the pending tally goes first
		t.Fatal(err)
	}
	ex, err := l.Export(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receipts.Verify(ex, pub); err != nil {
		t.Fatal(err)
	}
	var tallies []receipts.Tally
	for _, b := range ex.Entries {
		e, err := receipts.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		if e.Tally != nil {
			tallies = append(tallies, *e.Tally)
		}
	}
	if len(ex.Entries) != 4 || len(tallies) != 2 {
		t.Fatalf("entries %d, tallies %d", len(ex.Entries), len(tallies))
	}
	if tallies[0].Counts[grant.RefusalGrantReplayed] != 10000 || tallies[0].Counts[grant.RefusalGrantExpired] != 1 ||
		tallies[1].Counts[grant.RefusalGrantReplayed] != 100 {
		t.Fatalf("counts %v %v", tallies[0].Counts, tallies[1].Counts)
	}
}

func TestRotationKeepsChainVerifiable(t *testing.T) {
	ctx := context.Background()
	l, pub, st := setup(t, receipts.Options{SegmentBytes: 2000, KeepSegments: 2})
	for i := range 120 {
		if _, _, err := l.Append(ctx, receipt(i)); err != nil {
			t.Fatal(err)
		}
	}
	ex, err := l.Export(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	last, err := receipts.Decode(ex.Entries[len(ex.Entries)-1])
	if err != nil {
		t.Fatal(err)
	}
	if len(ex.Anchors) < 2 || len(ex.Entries) >= 120 || last.Seq != 120 {
		t.Fatalf("no rotation: %d anchors, %d entries", len(ex.Anchors), len(ex.Entries))
	}
	// One anchor per rotated segment, in order, each signed.
	var prevSeq uint64
	for _, a := range ex.Anchors {
		cp, err := receipts.VerifyCheckpoint(a, pub)
		if err != nil || cp.Seq <= prevSeq {
			t.Fatalf("anchor: %+v %v", cp, err)
		}
		prevSeq = cp.Seq
	}
	var size int64
	_ = st.View(func(tx *store.Tx) error { _, size = tx.LogSize(store.ReceiptLog); return nil })
	if size > 2000*2 {
		t.Fatalf("log size %d over the bound", size)
	}
	seq, _, err := l.Verify(pub)
	if err != nil || seq != 120 {
		t.Fatalf("verify after rotation: %d %v", seq, err)
	}
	if seq, _, err := receipts.Verify(ex, pub); err != nil || seq != 120 {
		t.Fatalf("verify export after rotation: %d %v", seq, err)
	}
	// Without the anchors the retained chain doesn't verify from zero.
	if _, _, err := receipts.Verify(receipts.Export{Entries: ex.Entries, Head: ex.Head}, pub); err == nil {
		t.Fatal("rotated log verified without its anchors")
	}
	// Dropping an anchor that the retained chain hangs off breaks it too.
	if _, _, err := receipts.Verify(receipts.Export{Anchors: ex.Anchors[:len(ex.Anchors)-1], Entries: ex.Entries, Head: ex.Head}, pub); err == nil {
		t.Fatal("rotated log verified without its newest anchor")
	}
}

// A caller-set receipt version survives Append (a poll's v2 receipt with src); without one the
// receipt is v1, and a v1 receipt with v2 fields is refused.
func TestAppendKeepsCallerVersion(t *testing.T) {
	l, pub, _ := setup(t, receipts.Options{})
	r := receipt(1)
	signed, _, err := l.Append(context.Background(), r)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := grant.VerifyReceipt(signed, pub); err != nil || got.V != grant.ReceiptV1 {
		t.Fatalf("default version: %v %v", got.V, err)
	}
	poll := receipt(2)
	poll.V, poll.Call, poll.Op, poll.Con, poll.Src = grant.ReceiptV2, grant.ReceiptCallPoll, "github.issue.list@1",
		"con_aaaaaaaaaaaaaaaaaaaaaaaaaa", "src_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	signed, _, err = l.Append(context.Background(), poll)
	if err != nil {
		t.Fatal(err)
	}
	got, err := grant.VerifyReceipt(signed, pub)
	if err != nil || got.V != grant.ReceiptV2 || got.Src != poll.Src || got.Op != poll.Op || got.Con != poll.Con {
		t.Fatalf("v2 poll receipt: %+v %v", got, err)
	}
	bad := receipt(3)
	bad.Src = "src_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	if _, _, err := l.Append(context.Background(), bad); err == nil {
		t.Fatal("v1 receipt with a source appended")
	}
}

// A receipt appended while an export runs is in the export or not older than its signed end. Reconciliation takes that
// time as the end of the period: a missing receipt from before it would read as a call without a receipt.
func TestExportEndsBeforeReceiptsItLacks(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	var l *receipts.Log
	exporting := false
	l, pub, _ := setup(t, receipts.Options{Now: func() time.Time {
		if exporting { // the export asks for the time: a call finishes just before it is told
			exporting = false
			if _, _, err := l.Append(ctx, receipt(2)); err != nil {
				t.Error(err)
			}
		}
		now = now.Add(time.Second)
		return now
	}})
	if _, _, err := l.Append(ctx, receipt(1)); err != nil {
		t.Fatal(err)
	}
	exporting = true
	ex, err := l.Export(ctx, 0)
	if err != nil {
		t.Fatal(err)
	}
	if exporting {
		t.Fatal("the export did not ask for the time")
	}
	seq, _, err := receipts.Verify(ex, pub)
	if err != nil {
		t.Fatal(err)
	}
	head, err := receipts.VerifyCheckpoint(ex.Head, pub)
	if err != nil {
		t.Fatal(err)
	}
	all, err := l.Export(ctx, 0)
	if err != nil || len(all.Entries) != 2 {
		t.Fatalf("%d entries %v", len(all.Entries), err)
	}
	for _, b := range all.Entries[seq:] {
		if e, err := receipts.Decode(b); err != nil || e.At < head.At {
			t.Fatalf("receipt %d of %d ms is not in the export, whose end is %d ms (%v)", e.Seq, e.At, head.At, err)
		}
	}
}
