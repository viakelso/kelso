package events

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/tlog"
)

// entryBody is an audit entry as the log commits it: the fields with the event beside them (gateway/internal/audit).
func entryBody(t *testing.T, e core.AuditEntry) []byte {
	t.Helper()
	m := map[string]any{"event": e.Event, "kind": string(e.Kind)}
	for k, v := range e.Fields {
		m[k] = v
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A rejected batch of a source this broker holds is audited as watch.batch_rejected with its receipt's hash (the
// broker commits past it, so this entry is what accounts for its poll at reconcile), and reconcile reads the entry
// back. A rejection for a source the broker doesn't hold (another broker's, unknown, malformed) gets no entry, only
// a count: a broker can't grow the audit log with made-up sources.
func TestIntakeRejectAudited(t *testing.T) {
	if EventWatchBatchRejected != tlog.EventWatchBatchRejected {
		t.Fatalf("event %q, reconcile reads %q", EventWatchBatchRejected, tlog.EventWatchBatchRejected)
	}
	f := newFed(t)
	good := page(issue(1, "2026-12-01T10:00:00Z", "", nil))
	cases := []struct {
		name, reason string
		b            func() *brokerv1.WatchBatch
		brk          core.BrokerID
		audited      bool
	}{
		{"foreign broker", RejectForeignSource, func() *brokerv1.WatchBatch { return batch(f.wt.Source, 1, 1, false, good) }, "brk_other", false},
		{"unknown source", RejectForeignSource, func() *brokerv1.WatchBatch { return batch("src_unknown", 1, 1, false, good) }, "brk_test", false},
		{"malformed source id", RejectForeignSource, func() *brokerv1.WatchBatch { return batch("src_\x00bad", 1, 1, false, good) }, "brk_test", false},
		{"bad hash, unknown source", RejectMalformed, func() *brokerv1.WatchBatch {
			b := batch("src_unknown", 1, 1, false, good)
			b.BatchHash[0] ^= 1
			return b
		}, "brk_test", false},
		{"bad hash", RejectMalformed, func() *brokerv1.WatchBatch {
			b := batch(f.wt.Source, 1, 1, false, good)
			b.BatchHash[0] ^= 1
			return b
		}, "brk_test", true},
		{"bad page", RejectMalformed, func() *brokerv1.WatchBatch {
			return batch(f.wt.Source, 1, 2, false, []byte("{not json"))
		}, "brk_test", true},
	}
	audited, counted := 0, uint64(0)
	for i, c := range cases {
		b := c.b()
		b.Receipt = []byte{byte(i), 1, 2, 3}
		ack, err := f.intake.Batch(f.ctx, f.wsp, c.brk, b)
		if err != nil || !ack.GetRejected() || ack.GetReason() != c.reason {
			t.Fatalf("%s: %+v, %v", c.name, ack, err)
		}
		es := f.audited(EventWatchBatchRejected)
		if !c.audited {
			counted++
			if len(es) != audited || f.intake.UnauditedRejections() != counted {
				t.Fatalf("%s: %d audited, %d counted", c.name, len(es), f.intake.UnauditedRejections())
			}
			continue
		}
		audited++
		if len(es) != audited {
			t.Fatalf("%s: %d rejections audited, want %d", c.name, len(es), audited)
		}
		e := es[audited-1]
		want := sha256.Sum256(b.Receipt)
		if e.Kind != core.AuditCall || e.Fields["receipt"] != hex.EncodeToString(want[:]) ||
			e.Fields["reason"] != c.reason || e.Fields["broker"] != string(c.brk) ||
			e.Fields["source"] != string(f.wt.Source) || e.Fields["connection"] != string(f.con) {
			t.Fatalf("%s: entry %+v", c.name, e)
		}
		body := entryBody(t, e)
		ev, brk, ok := tlog.WatchEvent(body)
		be, _, ok2 := tlog.ParseWatchEntry(body, 7, 1)
		if !ok || !ok2 || ev != tlog.EventWatchBatchRejected || brk != string(c.brk) || be == nil || !be.Rejected ||
			!bytes.Equal(be.Receipt, want[:]) || be.Con != string(f.con) || be.Source != string(f.wt.Source) {
			t.Fatalf("%s: reconcile reads %q %q %v %+v", c.name, ev, brk, ok && ok2, be)
		}
	}
	if len(f.audited(core.EventWatchBatch)) != 0 {
		t.Fatal("a rejected batch was logged as accepted")
	}
}

// The hub's own rejections (Rejected) are audited the same way, and only for a source the broker holds.
func TestIntakeRejectedByHub(t *testing.T) {
	f := newFed(t)
	b := batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil)))
	ack, err := f.intake.Rejected(f.ctx, f.wsp, "brk_test", b, RejectTooLarge)
	if err != nil || !ack.GetRejected() || ack.GetReason() != RejectTooLarge || ack.GetSeq() != 1 {
		t.Fatalf("Rejected = %+v, %v", ack, err)
	}
	if es := f.audited(EventWatchBatchRejected); len(es) != 1 || es[0].Fields["reason"] != RejectTooLarge {
		t.Fatalf("audited %+v", es)
	}
	for range 50 { // a broker looping on made-up sources: counted, never audited
		b := batch("src_madeup", 1, 1, false, page())
		if ack, err := f.intake.Rejected(f.ctx, f.wsp, "brk_test", b, "chunking"); err != nil || !ack.GetRejected() {
			t.Fatalf("made-up source: %+v, %v", ack, err)
		}
	}
	if n := len(f.audited(EventWatchBatchRejected)); n != 1 || f.intake.UnauditedRejections() != 50 {
		t.Fatalf("%d audited, %d counted", n, f.intake.UnauditedRejections())
	}
}

// A removed source's last summary (its polls before the removal) is logged from the broker that held it, within
// RemovedSourceWindow; its batches are refused, and their rejection audited in that window.
func TestIntakeRemovedSourceSummary(t *testing.T) {
	f := newFed(t)
	if err := f.watches.Delete(f.ctx, f.p, f.wt.ID); err != nil {
		t.Fatal(err)
	}
	f.sync() // the removal reaches the broker
	if s := f.source(f.wt.Source); s.Status != "removed" || s.Sync != "none" || s.BrokerID == nil || *s.BrokerID != "brk_test" {
		t.Fatalf("source after the removal synced = %+v", s)
	}
	s := &brokerv1.PollSummary{SourceId: string(f.wt.Source), FirstReceipt: 3, LastReceipt: 4, Polls: 2,
		ReceiptsHash: bytes.Repeat([]byte{7}, 32)}
	if err := f.intake.Summary(f.ctx, f.wsp, "brk_test", s); err != nil {
		t.Fatalf("removed source's summary: %v", err)
	}
	if e := f.audited(core.EventWatchPolls); len(e) != 1 || e[0].Fields["source"] != string(f.wt.Source) {
		t.Fatalf("watch.polls = %+v", e)
	}
	if err := f.intake.Summary(f.ctx, f.wsp, "brk_other", s); err == nil {
		t.Fatal("another broker's summary of a removed source was taken")
	}
	ack := f.send(batch(f.wt.Source, 1, 1, false, page(issue(1, "2026-12-01T10:00:00Z", "", nil))))
	if ack.GetReason() != RejectForeignSource {
		t.Fatalf("removed source's batch: %+v", ack)
	}
	if len(f.audited(EventWatchBatchRejected)) != 1 {
		t.Fatal("the rejected batch of a just-removed source was not audited")
	}
	f.clock.Advance(RemovedSourceWindow + time.Minute)
	if err := f.intake.Summary(f.ctx, f.wsp, "brk_test", s); err == nil {
		t.Fatal("a summary long after the removal was taken")
	}
	f.send(batch(f.wt.Source, 1, 2, false, page()))
	if len(f.audited(EventWatchBatchRejected)) != 1 || f.intake.UnauditedRejections() != 1 {
		t.Fatal("a batch long after the removal was audited")
	}
}

// A source removed before any broker accepted it has no polls to account for: no broker's summary of it is taken
// (holder doesn't fall back to the connection's broker for a removed source).
func TestIntakeRemovedUnheldSource(t *testing.T) {
	w := newWorld(t)
	p := w.user(w.owner, "")
	sub := w.subscription(p, "full")
	// No broker tunnel until the watch is gone: the create's background sync (Kick) would otherwise race the
	// delete and could hand the source to the broker first.
	w.sources.SetTunnel(nil)
	wt := w.mustCreate(p, sub, project42, "issue.updated")
	if err := w.watches.Delete(w.ctx, p, wt.ID); err != nil {
		t.Fatal(err)
	}
	w.sources.SetTunnel(w.tunnel)
	w.sync()
	if s := w.source(wt.Source); s.Status != "removed" || s.BrokerID != nil {
		t.Fatalf("source = %+v", s)
	}
	s := &brokerv1.PollSummary{SourceId: string(wt.Source), FirstReceipt: 1, LastReceipt: 1, Polls: 1,
		ReceiptsHash: bytes.Repeat([]byte{7}, 32)}
	if err := w.intake.Summary(w.ctx, w.wsp, "brk_test", s); err == nil {
		t.Fatal("a summary of a source no broker held was taken")
	}
}
