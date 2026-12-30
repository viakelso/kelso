package audit_test

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/brokerlog/brokerlogtest"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// world is a gateway log and a broker receipt log that start out agreeing.
type recWorld struct {
	l   *audittest.Log
	b   *brokerlogtest.Broker
	srv *audittest.Server
}

func newRecWorld(t *testing.T) *recWorld {
	return &recWorld{l: audittest.New(t), b: brokerlogtest.New(t)}
}

// call has the broker execute a grant on a call of its own and, when logged, the gateway log it as the pipeline
// does.
func (w *recWorld) call(out string, logged bool) []byte {
	g := brokerlogtest.Grant()
	call := callOf(g)
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	ref := ""
	if out == "refused" {
		ref = grant.RefusalCeilingDenied
	}
	r := w.b.ReceiptFor(g, call, out, ref, at+1)
	if logged {
		f := map[string]any{"event": "call.completed", "call": call, "broker": w.b.ID, "grant": hex.EncodeToString(g),
			"receipt": hex.EncodeToString(brokerlogtest.Hash(r)), "result": map[string]any{"status": out}}
		if out == "refused" {
			f["result"] = map[string]any{"status": "failed"}
			f["refusal"] = map[string]any{"code": "broker_refused", "broker": "ceiling"}
		}
		w.l.Append(f)
	}
	return g
}

func callOf(g []byte) string { return "call_" + hex.EncodeToString(g[:6]) }

// forgedCallback is the broker refusing an anonymous OAuth callback with a state it doesn't hold; the gateway logs
// no entry for it.
func (w *recWorld) forgedCallback() {
	g := brokerlogtest.Grant()
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	w.b.ReceiptFor(g, callOf(g), "refused", grant.RefusalOAuthStateUnknown, at+1)
}

func (w *recWorld) reconcile(t *testing.T, opts audit.ReconcileOptions) (audit.ReconcileResult, error) {
	t.Helper()
	w.l.Append(map[string]any{"event": "other"})
	w.l.Checkpoint()
	if w.srv == nil {
		w.srv = audittest.NewServer(w.l)
	}
	if opts.Broker == "" {
		opts.Broker = w.b.ID
	}
	if opts.Grace == 0 {
		opts.Grace = -1
	}
	opts.PageSize = 5
	return audit.Reconcile(context.Background(), w.srv.Source(), pinned(t, w.l), &config.AuditState{}, w.b.Bytes(), opts)
}

func kinds(fs []tlog.Finding) []string {
	out := []string{}
	for _, f := range fs {
		out = append(out, f.Kind)
	}
	return out
}

func TestReconcileAgrees(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	w.call("refused", true)
	w.call("ok", true)
	w.b.Tally("grant_expired", 2, 1)
	w.forgedCallback()
	// Another broker's calls in the same log are not this broker's business.
	w.l.Append(map[string]any{"broker": "brk_other", "grant": "00112233", "result": map[string]any{"status": "ok"}})
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || !res.OK || res.Receipts != 3 || res.Entries != 3 || res.Tallied != 2 || res.RefusedUnlogged != 1 || len(res.Findings) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
}

// A compromised gateway runs a call through the broker and never logs it: the log verifies, the receipt shows.
func TestReconcileFindsAHiddenCall(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	hidden := w.call("ok", false)
	w.call("ok", true)
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.OK || res.Status != audit.ReconcileMismatch || !res.Audit.OK {
		t.Fatalf("%+v %v", res, err)
	}
	if len(res.Findings) != 1 || res.Findings[0].Kind != tlog.FindingReceiptWithoutEntry || res.Findings[0].Grant != hex.EncodeToString(hidden) {
		t.Fatalf("findings %+v", res.Findings)
	}
}

// The gateway claims an execution the broker has no receipt for, or a receipt hash the broker never signed.
func TestReconcileFindsAClaimedCall(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	w.l.Append(map[string]any{"broker": w.b.ID, "grant": hex.EncodeToString(brokerlogtest.Grant()), "receipt": "aa",
		"result": map[string]any{"status": "ok"}})
	g := brokerlogtest.Grant()
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	w.b.ReceiptFor(g, callOf(g), "ok", "", at)
	w.l.Append(map[string]any{"call": callOf(g), "broker": w.b.ID, "grant": hex.EncodeToString(g), "receipt": "bb",
		"result": map[string]any{"status": "ok"}})
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.Status != audit.ReconcileMismatch {
		t.Fatalf("%+v %v", res, err)
	}
	got := kinds(res.Findings)
	if len(got) != 2 || !contains(got, tlog.FindingEntryWithoutReceipt) || !contains(got, tlog.FindingReceiptMismatch) {
		t.Fatalf("findings %v", got)
	}
}

// A receipt newer than the log's last entry is pending, not a finding, but the result is not ok: which receipts
// are pending is judged against the gateway's own log, so a gateway that stops logging would otherwise pass. The
// pending grants are listed, and called out once they are old. With no grace it is a finding.
func TestReconcilePending(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	g := brokerlogtest.Grant()
	at := w.l.Records()[len(w.l.Records())-1].Time.Add(500 * time.Millisecond)
	w.b.ReceiptFor(g, callOf(g), "ok", "", uint64(at.UnixMilli()))
	res, err := w.reconcile(t, audit.ReconcileOptions{Grace: audit.DefaultGrace, Now: func() time.Time { return at }})
	if err != nil || res.OK || res.Status != audit.ReconcileIncomplete || res.Pending != 1 || res.Receipts != 1 ||
		len(res.PendingGrants) != 1 || res.PendingGrants[0] != hex.EncodeToString(g) || len(res.Notes) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	later := func() time.Time { return at.Add(time.Hour) }
	res, err = w.reconcile(t, audit.ReconcileOptions{Grace: audit.DefaultGrace, Now: later})
	if err != nil || res.Status != audit.ReconcileIncomplete || len(res.Notes) != 2 {
		t.Fatalf("an old pending receipt: %+v %v", res, err)
	}
	res, err = w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.Status != audit.ReconcileMismatch || len(res.Findings) != 1 || res.Findings[0].Kind != tlog.FindingReceiptWithoutEntry {
		t.Fatalf("no grace: %+v %v", res, err)
	}
}

// Only the broker's refusals of anonymous OAuth callbacks may go unlogged: any other refusal without an entry is a
// gateway hiding its probing of the broker.
func TestReconcileUnloggedRefusal(t *testing.T) {
	w := newRecWorld(t)
	w.forgedCallback()
	hidden := w.call("refused", false)
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.Status != audit.ReconcileMismatch || res.RefusedUnlogged != 1 || len(res.Findings) != 1 ||
		res.Findings[0].Kind != tlog.FindingReceiptWithoutEntry || res.Findings[0].Grant != hex.EncodeToString(hidden) {
		t.Fatalf("%+v %v", res, err)
	}
}

// A compromised gateway runs a write and, rather than drop it, lists its grant as an earlier
// attempt of a logged harmless read. The log verifies; the receipt names the write's call.
func TestReconcileFindsAWriteListedAsARetry(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	gw, gb := brokerlogtest.Grant(), brokerlogtest.Grant()
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	w.b.ReceiptFor(gw, "call_write", "ok", "", at+1)
	rb := w.b.ReceiptFor(gb, "call_read", "ok", "", at+2)
	w.l.Append(map[string]any{"event": "call.completed", "call": "call_read", "broker": w.b.ID,
		"grants": []string{hex.EncodeToString(gw), hex.EncodeToString(gb)}, "grant": hex.EncodeToString(gb),
		"receipt": hex.EncodeToString(brokerlogtest.Hash(rb)), "result": map[string]any{"status": "ok"}})
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.Status != audit.ReconcileMismatch || len(res.Findings) != 1 ||
		res.Findings[0].Kind != tlog.FindingCallMismatch || res.Findings[0].Grant != hex.EncodeToString(gw) {
		t.Fatalf("%+v %v", res, err)
	}
}

// A write logged as its own call with outcome unknown is not a finding, but it is listed with the broker's outcome.
func TestReconcileListsLearnedOutcomes(t *testing.T) {
	w := newRecWorld(t)
	g := brokerlogtest.Grant()
	at := uint64(w.l.Append(map[string]any{"event": "other"}).Time.UnixMilli())
	w.b.ReceiptFor(g, callOf(g), "ok", "", at+1)
	w.l.Append(map[string]any{"event": "call.completed", "call": callOf(g), "broker": w.b.ID,
		"grant": hex.EncodeToString(g), "result": map[string]any{"status": "unknown"}})
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || !res.OK || len(res.Learned) != 1 || res.Learned[0].Grant != hex.EncodeToString(g) ||
		res.Learned[0].Outcome != "ok" || len(res.Notes) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
}

// The comparison rests on both logs verifying: a log that doesn't is reported, not compared; an export that
// isn't the named broker's is refused.
func TestReconcileNeedsBothLogsVerified(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	w.call("ok", true)
	w.srv = audittest.NewServer(w.l)
	w.srv.Edit = func(seq uint64, m map[string]any) {
		if seq == 2 {
			m["entry"] = json.RawMessage(`{"v":1}`)
		}
	}
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.OK || res.Status != audit.ReconcileInvalid || res.Audit.OK {
		t.Fatalf("%+v %v", res, err)
	}
	other := brokerlogtest.New(t)
	if _, err := w.reconcile(t, audit.ReconcileOptions{Broker: other.ID}); !errors.Is(err, audit.ErrReceipts) {
		t.Fatalf("another broker: %v", err)
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

// A call the gateway logged after the export was taken, whose receipt the broker appended later, is after
// the export, not a missing receipt; the export's end is when it was taken (its signed head), so an entry before
// then without a receipt is still a finding.
func TestReconcileCallsAfterTheExport(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	last := w.l.Records()[len(w.l.Records())-1].Time
	w.b.ExportAt = uint64(last.Add(10 * time.Second).UnixMilli())
	entry := func() {
		g := brokerlogtest.Grant()
		w.l.Append(map[string]any{"event": "call.completed", "call": callOf(g), "broker": w.b.ID,
			"grant": hex.EncodeToString(g), "receipt": "aa", "result": map[string]any{"status": "ok"}})
	}
	entry() // within the export's time: its receipt should be in it
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.Status != audit.ReconcileMismatch || len(res.Findings) != 1 ||
		res.Findings[0].Kind != tlog.FindingEntryWithoutReceipt || res.AfterExport != 0 {
		t.Fatalf("before the export's end: %+v %v", res, err)
	}
	w = newRecWorld(t)
	w.call("ok", true)
	w.b.ExportAt = uint64(w.l.Records()[len(w.l.Records())-1].Time.UnixMilli())
	for range 3 {
		w.l.Append(map[string]any{"event": "other"}) // 1.5 s apart: past the export
	}
	entry()
	entry()
	res, err = w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || !res.OK || res.AfterExport != 2 || res.Entries != 1 || len(res.Findings) != 0 {
		t.Fatalf("after the export: %+v %v", res, err)
	}
	// However long the grace, an entry newer than the export's end can't have its receipt in it.
	for _, g := range []time.Duration{0, 30 * time.Second, time.Hour, -1} {
		res, err = w.reconcile(t, audit.ReconcileOptions{Grace: g})
		if err != nil || !res.OK || res.AfterExport != 2 || len(res.Findings) != 0 {
			t.Fatalf("grace %v: %+v %v", g, res, err)
		}
	}
	// An entry dated past the present can't be after the export: it is compared, so a gateway can't hide an entry
	// without a receipt behind a future time.
	at := time.UnixMilli(int64(w.b.ExportAt))
	res, err = w.reconcile(t, audit.ReconcileOptions{Now: func() time.Time { return at }})
	if err != nil || res.OK || res.AfterExport != 0 || len(res.Findings) != 2 {
		t.Fatalf("entries dated after now: %+v %v", res, err)
	}
}

// unmatched has the gateway log a call the broker's log has no receipt for, and returns its entry's sequence number and
// time (ms).
func (w *recWorld) unmatched(status string) (uint64, uint64) {
	g := brokerlogtest.Grant()
	f := map[string]any{"event": "call.completed", "call": callOf(g), "broker": w.b.ID, "grant": hex.EncodeToString(g),
		"result": map[string]any{"status": status}}
	if status == "ok" {
		f["receipt"] = "aa"
	}
	r := w.l.Append(f)
	return r.Seq, uint64(r.Time.UnixMilli())
}

// Within the grace before the export's end, the two clocks can't tell a missing receipt from one appended after the
// export: the entry is undecided and the result incomplete, never a mismatch and never ok. An export taken later than the
// grace decides it.
func TestReconcileUndecidedAtTheExportsEnd(t *testing.T) {
	const grace = 30 * time.Second
	graceMs := uint64(grace.Milliseconds())
	for _, c := range []struct {
		name      string
		end       uint64 // after the entry, ms
		undecided bool
	}{
		{"at the end", 0, true},
		{"the grace before it", graceMs, true},
		{"longer before it", graceMs + 1, false},
	} {
		w := newRecWorld(t)
		w.call("ok", true)
		seq, at := w.unmatched("ok")
		w.b.ExportAt = at + c.end
		res, err := w.reconcile(t, audit.ReconcileOptions{Grace: grace})
		if err != nil || res.OK || res.AfterExport != 0 {
			t.Fatalf("%s: %+v %v", c.name, res, err)
		}
		if c.undecided {
			if res.Status != audit.ReconcileIncomplete || res.Undecided != 1 || !slices.Equal(res.UndecidedEntries, []uint64{seq}) ||
				len(res.Findings) != 0 || res.Entries != 1 || len(res.Notes) != 1 {
				t.Fatalf("%s: %+v", c.name, res)
			}
			continue
		}
		if res.Status != audit.ReconcileMismatch || res.Undecided != 0 || len(res.Findings) != 1 ||
			res.Findings[0].Kind != tlog.FindingEntryWithoutReceipt || res.Findings[0].Seq != seq {
			t.Fatalf("%s: %+v", c.name, res)
		}
	}
	// An entry that claims no execution needs no receipt, near the end as anywhere.
	w := newRecWorld(t)
	w.call("ok", true)
	_, at := w.unmatched("unknown")
	w.b.ExportAt = at + 1
	if res, err := w.reconcile(t, audit.ReconcileOptions{Grace: grace}); err != nil || !res.OK || res.Undecided != 0 {
		t.Fatalf("an unknown outcome: %+v %v", res, err)
	}
}

// An export without entries has no signed end, so nothing says when it was taken: a gateway entry that needs a receipt is
// undecided. A broker whose log was lost must not pass as ok.
func TestReconcileAnEmptyExport(t *testing.T) {
	w := newRecWorld(t)
	w.unmatched("ok")
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.Status != audit.ReconcileIncomplete || res.Undecided != 1 || res.AfterExport != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	w = newRecWorld(t) // a broker that has done nothing yet
	if res, err := w.reconcile(t, audit.ReconcileOptions{}); err != nil || !res.OK {
		t.Fatalf("no entries: %+v %v", res, err)
	}
}

// With --since inside the export, the export still says which receipts are older than the window: an entry logged long
// after its receipt is not a mismatch, and one without a receipt right after --since is.
func TestReconcileSinceEdge(t *testing.T) {
	const grace = 30 * time.Second
	w := newRecWorld(t)
	g := brokerlogtest.Grant()
	start := w.l.Append(map[string]any{"event": "other"}).Time
	r := w.b.ReceiptFor(g, callOf(g), "ok", "", uint64(start.UnixMilli()))
	for range 60 {
		w.l.Append(map[string]any{"event": "other"}) // 1.5 s apart
	}
	w.l.Append(map[string]any{"event": "call.completed", "call": callOf(g), "broker": w.b.ID, "grant": hex.EncodeToString(g),
		"receipt": hex.EncodeToString(brokerlogtest.Hash(r)), "result": map[string]any{"status": "ok"}})
	w.b.ExportAt = uint64(start.Add(time.Hour).UnixMilli())
	now := func() time.Time { return start.Add(time.Hour) }
	res, err := w.reconcile(t, audit.ReconcileOptions{Grace: grace, Since: start.Add(time.Second), Now: now})
	if err != nil || !res.OK || res.NotInExport != 1 {
		t.Fatalf("logged late: %+v %v", res, err)
	}
	seq, at := w.unmatched("ok")
	res, err = w.reconcile(t, audit.ReconcileOptions{Grace: grace, Since: time.UnixMilli(int64(at)), Now: now})
	if err != nil || res.Status != audit.ReconcileMismatch || len(res.Findings) != 1 || res.Findings[0].Seq != seq {
		t.Fatalf("missing right after --since: %+v %v", res, err)
	}
	res, err = w.reconcile(t, audit.ReconcileOptions{Grace: grace, Since: time.UnixMilli(int64(at) + 1), Now: now})
	if err != nil || !res.OK || res.NotInExport != 2 {
		t.Fatalf("missing before --since: %+v %v", res, err)
	}
}

// Calls the gateway redacts for the reader are not findings, but they aren't ok either: only the gateway says they
// are redacted. A call it doesn't log at all is still a finding.
func TestReconcileRedactedCalls(t *testing.T) {
	w := newRecWorld(t)
	w.call("ok", true)
	theirs := callOf(w.call("ok", true))
	w.srv = audittest.NewServer(w.l)
	w.srv.Edit = redactFor(func(_ uint64, e map[string]any) bool { return e["call"] == theirs })
	res, err := w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.OK || res.Status != audit.ReconcileIncomplete || !res.Audit.OK || res.Withheld != 1 || res.Pending != 0 ||
		len(res.Findings) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	hidden := w.call("ok", false)
	res, err = w.reconcile(t, audit.ReconcileOptions{})
	if err != nil || res.Status != audit.ReconcileMismatch || res.Withheld != 1 || len(res.Findings) != 1 ||
		res.Findings[0].Grant != hex.EncodeToString(hidden) {
		t.Fatalf("%+v %v", res, err)
	}
}
