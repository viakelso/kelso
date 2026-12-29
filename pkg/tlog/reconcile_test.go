package tlog_test

import (
	"encoding/hex"
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/tlog"
)

func TestReconcile(t *testing.T) {
	g := func(b byte) []byte { return []byte{b, b} }
	h := func(b byte) []byte { return []byte{b, b, b} }
	calls := []tlog.GatewayCall{
		{Seq: 1, Grant: g(1), Receipt: h(1), Outcome: "ok"},     // matches
		{Seq: 2, Grant: g(2), Receipt: h(2), Outcome: "ok"},     // broker has another receipt
		{Seq: 3, Grant: g(3), Receipt: h(3), Outcome: "ok"},     // broker never executed it
		{Seq: 4, Grant: g(4), Receipt: h(4), Outcome: "failed"}, // outcomes differ
		{Seq: 5, Grant: g(5), Outcome: "unknown"},               // the gateway never learned the outcome
		{Seq: 6, Grant: g(6), Outcome: "refused"},               // refused before a receipt
		{Seq: 7, Grant: g(7), Outcome: "ok"},                    // claims success without any receipt
		{Seq: 8, Grant: g(8), Outcome: "unknown"},               // unknown, the broker has it: matched
		{Seq: 9, Grant: g(10), Outcome: "ok"},                   // the broker has a receipt the entry doesn't name
		{Seq: 10, Grant: g(1), Receipt: h(1), Outcome: "ok"},    // a single-use grant logged twice
		{Seq: 11, Unreadable: true},                             // erased or pruned body
	}
	receipts := []tlog.BrokerReceipt{
		{Grant: g(1), Hash: h(1), Outcome: "ok"},
		{Grant: g(2), Hash: h(9), Outcome: "ok"},
		{Grant: g(4), Hash: h(4), Outcome: "ok"},
		{Grant: g(8), Hash: h(8), Outcome: "ok"},
		{Grant: g(9), Hash: h(9), Outcome: "ok"}, // executed, never logged
		{Grant: g(10), Hash: h(10), Outcome: "ok"},
		{Grant: g(4), Hash: h(4), Outcome: "ok"}, // the broker's log shows the grant twice
	}
	got, learned := tlog.Reconcile(calls, receipts)
	want := []tlog.Finding{
		{Kind: tlog.FindingEntryUnreadable, Seq: 11},
		{Kind: tlog.FindingDuplicateGrant, Grant: hex.EncodeToString(g(1)), Seq: 10, Side: tlog.SideGateway},
		{Kind: tlog.FindingReceiptMismatch, Grant: hex.EncodeToString(g(2)), Seq: 2},
		{Kind: tlog.FindingEntryWithoutReceipt, Grant: hex.EncodeToString(g(3)), Seq: 3},
		{Kind: tlog.FindingDuplicateGrant, Grant: hex.EncodeToString(g(4)), Side: tlog.SideBroker},
		{Kind: tlog.FindingOutcomeMismatch, Grant: hex.EncodeToString(g(4)), Seq: 4},
		{Kind: tlog.FindingEntryWithoutReceipt, Grant: hex.EncodeToString(g(7)), Seq: 7},
		{Kind: tlog.FindingReceiptWithoutEntry, Grant: hex.EncodeToString(g(9))},
		{Kind: tlog.FindingReceiptMismatch, Grant: hex.EncodeToString(g(10)), Seq: 9},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got  %+v\nwant %+v", got, want)
	}
	if want := []tlog.Learned{{Grant: hex.EncodeToString(g(8)), Seq: 8, Outcome: "ok"}}; !slices.Equal(learned, want) {
		t.Fatalf("learned %+v", learned)
	}
	if f, l := tlog.Reconcile(nil, nil); len(f) != 0 || len(l) != 0 {
		t.Fatal(f, l)
	}
}

// A compromised gateway that ran a write can't account for its grant by listing it on another call's entry (as an
// earlier attempt of a harmless read): the receipt names the write's call. Logged as its own call with outcome
// unknown, the write is not a finding but is listed as learned.
func TestReconcileBindsGrantsToTheirCall(t *testing.T) {
	gw, gb := []byte{1}, []byte{2}
	receipts := []tlog.BrokerReceipt{
		{Grant: gw, Call: "call_write", Hash: []byte{1}, Outcome: "ok"},
		{Grant: gb, Call: "call_read", Hash: []byte{2}, Outcome: "ok"},
	}
	e, ok := tlog.ParseCallEntry([]byte(`{"call":"call_read","broker":"brk_x","grants":["01","02"],"grant":"02","receipt":"02","result":{"status":"ok"}}`))
	if !ok {
		t.Fatal("parse")
	}
	f, _ := tlog.Reconcile(e.Calls(7), receipts)
	if want := []tlog.Finding{{Kind: tlog.FindingCallMismatch, Grant: "01", Seq: 7}}; !slices.Equal(f, want) {
		t.Fatalf("re-attributed write: %+v", f)
	}

	e, _ = tlog.ParseCallEntry([]byte(`{"call":"call_write","broker":"brk_x","grant":"01","result":{"status":"unknown"}}`))
	f, learned := tlog.Reconcile(e.Calls(8), receipts[:1])
	if len(f) != 0 || !slices.Equal(learned, []tlog.Learned{{Grant: "01", Seq: 8, Call: "call_write", Outcome: "ok"}}) {
		t.Fatalf("write logged as unknown: %+v %+v", f, learned)
	}
	// Under another call's id, the same unknown entry is a finding.
	e, _ = tlog.ParseCallEntry([]byte(`{"call":"call_read","broker":"brk_x","grant":"01","result":{"status":"unknown"}}`))
	if f, _ := tlog.Reconcile(e.Calls(9), receipts[:1]); len(f) != 1 || f[0].Kind != tlog.FindingCallMismatch {
		t.Fatalf("write logged as unknown under another call: %+v", f)
	}
}

// An entry's receipt is the last receipt the gateway received, which is an earlier request's when the call's last
// request got none (a dropped tunnel, a stopped broker): gateways before the fix logged it so. It is then not a claim
// about the last grant, which reconciles as a grant the entry recorded no receipt for: learned when the broker
// executed it and the entry's outcome is unknown, nothing when the broker never did.
func TestReconcileEarlierRequestsReceipt(t *testing.T) {
	receipts := []tlog.BrokerReceipt{
		{Grant: []byte{1}, Call: "call_a", Hash: []byte{0xa1}, Outcome: "ok"},
		{Grant: []byte{2}, Call: "call_a", Hash: []byte{0xa2}, Outcome: "ok"},
		{Grant: []byte{3}, Call: "call_a", Hash: []byte{0xa3}, Outcome: "ok"}, // its answer never reached the gateway
		{Grant: []byte{4}, Call: "call_b", Hash: []byte{0xb4}, Outcome: "ok"},
	}
	parse := func(s string) tlog.CallEntry {
		t.Helper()
		e, ok := tlog.ParseCallEntry([]byte(s))
		if !ok {
			t.Fatal("parse", s)
		}
		return e
	}
	// The broker executed the last request; the gateway never heard back.
	a := parse(`{"call":"call_a","broker":"brk_x","grants":["01","02","03"],"grant":"03","receipts":["a1","a2"],"receipt":"a2","result":{"status":"unknown","http":200},"refusal":{"code":"unknown_outcome","broker":"tunnel_dropped"}}`)
	// The last request never ran (the broker was stopped).
	b := parse(`{"call":"call_b","broker":"brk_x","grants":["04","05"],"grant":"05","receipts":["b4"],"receipt":"b4","result":{"status":"unknown","http":0},"refusal":{"code":"unknown_outcome","broker":"tunnel_dropped"}}`)
	calls := append(a.Calls(1), b.Calls(2)...)
	f, learned := tlog.Reconcile(calls, receipts)
	if len(f) != 0 {
		t.Fatalf("findings %+v", f)
	}
	// Grants 01, 02 and 04 have their receipts in the entries' receipts: logged. Only 03's answer never came back.
	want := []tlog.Learned{{Grant: "03", Seq: 1, Call: "call_a", Outcome: "ok"}}
	if !slices.Equal(learned, want) {
		t.Fatalf("learned %+v", learned)
	}

	// Reading the receipt so doesn't let an entry claim an outcome it holds no receipt for: with a final outcome,
	// the last grant is the same finding as with no receipt at all.
	a = parse(`{"call":"call_a","broker":"brk_x","grants":["01","02","03"],"grant":"03","receipts":["a1","a2"],"receipt":"a2","result":{"status":"ok","http":200}}`)
	b = parse(`{"call":"call_b","broker":"brk_x","grants":["04","05"],"grant":"05","receipts":["b4"],"receipt":"b4","result":{"status":"ok","http":200}}`)
	f, _ = tlog.Reconcile(append(a.Calls(1), b.Calls(2)...), receipts)
	if want := []tlog.Finding{
		{Kind: tlog.FindingReceiptMismatch, Grant: "03", Seq: 1},
		{Kind: tlog.FindingEntryWithoutReceipt, Grant: "05", Seq: 2},
	}; !slices.Equal(f, want) {
		t.Fatalf("final outcome without the last receipt: %+v", f)
	}
	// Nor can an entry account for its last grant with another entry's receipt, or one the broker doesn't have.
	b = parse(`{"call":"call_b","broker":"brk_x","grants":["04","05"],"grant":"05","receipts":["a1"],"receipt":"a1","result":{"status":"unknown"}}`)
	c := parse(`{"call":"call_a","broker":"brk_x","grants":["01","02","03"],"grant":"03","receipts":["a1","ff"],"receipt":"ff","result":{"status":"unknown"}}`)
	f, _ = tlog.Reconcile(append(c.Calls(1), b.Calls(2)...), receipts)
	if want := []tlog.Finding{
		{Kind: tlog.FindingReceiptMismatch, Grant: "03", Seq: 1},
		{Kind: tlog.FindingEntryWithoutReceipt, Grant: "05", Seq: 2},
	}; !slices.Equal(f, want) {
		t.Fatalf("a receipt that isn't the entry's own: %+v", f)
	}
	// Nor by listing another call's grant on the entry to borrow its receipt: that grant is the other call's, so the
	// borrowing entry is call_mismatch for it.
	b = parse(`{"call":"call_b","broker":"brk_x","grants":["04","01","05"],"grant":"05","receipts":["b4","a1"],"receipt":"a1","result":{"status":"unknown"}}`)
	f, _ = tlog.Reconcile(b.Calls(2), receipts)
	if !slices.Contains(f, tlog.Finding{Kind: tlog.FindingCallMismatch, Grant: "01", Seq: 2}) {
		t.Fatalf("a borrowed grant's receipt: %+v", f)
	}
}

// A retried call's entry lists in receipts the receipts its earlier requests got: those grants are logged,
// as the broker's receipts say, not learned. An earlier grant whose receipt the list doesn't name is learned as
// before; a listed receipt doesn't excuse a grant run for another call, op or connection.
func TestReconcileListedReceipts(t *testing.T) {
	receipts := []tlog.BrokerReceipt{
		{Grant: []byte{1}, Call: "call_a", Hash: []byte{0xa1}, Outcome: "ok", V: 2, Op: "m.search", Con: "con_1"},
		{Grant: []byte{2}, Call: "call_a", Hash: []byte{0xa2}, Outcome: "ok", V: 2, Op: "m.search", Con: "con_1"},
		{Grant: []byte{3}, Call: "call_a", Hash: []byte{0xa3}, Outcome: "ok", V: 2, Op: "m.search", Con: "con_1"},
		{Grant: []byte{4}, Call: "call_a", Hash: []byte{0xa4}, Outcome: "ok", V: 2, Op: "m.search", Con: "con_1"},
	}
	calls := func(s string) []tlog.GatewayCall {
		t.Helper()
		e, ok := tlog.ParseCallEntry([]byte(s))
		if !ok {
			t.Fatal("parse", s)
		}
		cs := e.Calls(9)
		for i := range cs {
			cs[i].Op, cs[i].Con = "m.search", "con_1"
		}
		return cs
	}
	// Every page answered: nothing learned, nothing found.
	f, learned := tlog.Reconcile(calls(`{"call":"call_a","grants":["01","02","03","04"],"grant":"04","receipts":["a1","a2","a3","a4"],"receipt":"a4","result":{"status":"ok"}}`), receipts)
	if len(f) != 0 || len(learned) != 0 {
		t.Fatalf("listed receipts: %+v %+v", f, learned)
	}
	// The second page's answer never came back (no receipt listed for it), a junk hash among the list: only that
	// grant is learned.
	f, learned = tlog.Reconcile(calls(`{"call":"call_a","grants":["01","02","03","04"],"grant":"04","receipts":["a1","zz","a3","a4"],"receipt":"a4","result":{"status":"ok"}}`), receipts)
	if len(f) != 0 || !slices.Equal(learned, []tlog.Learned{{Grant: "02", Seq: 9, Call: "call_a", Outcome: "ok"}}) {
		t.Fatalf("unlisted earlier grant: %+v %+v", f, learned)
	}
	// Another call's receipt listed doesn't settle a grant: the receipt names its own call.
	other := append([]tlog.BrokerReceipt{}, receipts...)
	other[1].Call = "call_write"
	f, _ = tlog.Reconcile(calls(`{"call":"call_a","grants":["01","02","03","04"],"grant":"04","receipts":["a1","a2","a3","a4"],"receipt":"a4","result":{"status":"ok"}}`), other)
	if want := []tlog.Finding{{Kind: tlog.FindingCallMismatch, Grant: "02", Seq: 9}}; !slices.Equal(f, want) {
		t.Fatalf("listed receipt of another call: %+v", f)
	}
	// Nor one for another op: a listed receipt is compared like the entry's own.
	other = append([]tlog.BrokerReceipt{}, receipts...)
	other[0].Op = "m.send"
	f, learned = tlog.Reconcile(calls(`{"call":"call_a","grants":["01","02","03","04"],"grant":"04","receipts":["a1","a2","a3","a4"],"receipt":"a4","result":{"status":"ok"}}`), other)
	if want := []tlog.Finding{{Kind: tlog.FindingOpMismatch, Grant: "01", Seq: 9}}; !slices.Equal(f, want) || len(learned) != 0 {
		t.Fatalf("listed receipt of another op: %+v %+v", f, learned)
	}
	// The list speaks only for earlier grants: the last grant's claim is its receipt member. An older entry whose
	// receipt is an earlier request's names none for its last grant, and claiming an outcome is still a finding,
	// whatever receipts lists.
	f, _ = tlog.Reconcile(calls(`{"call":"call_a","grants":["01","02"],"grant":"02","receipts":["a1","a2"],"receipt":"a1","result":{"status":"ok"}}`), receipts[:2])
	if want := []tlog.Finding{{Kind: tlog.FindingReceiptMismatch, Grant: "02", Seq: 9}}; !slices.Equal(f, want) {
		t.Fatalf("last grant settled by the list: %+v", f)
	}
	// A grant the broker never executed is a finding only when the entry claims its outcome, as before: listing a
	// hash the broker doesn't have changes nothing.
	f, learned = tlog.Reconcile(calls(`{"call":"call_a","grants":["01","05","04"],"grant":"04","receipts":["a1","ff","a4"],"receipt":"a4","result":{"status":"ok"}}`), receipts)
	if want := []tlog.Finding{
		{Kind: tlog.FindingReceiptWithoutEntry, Grant: "02"},
		{Kind: tlog.FindingReceiptWithoutEntry, Grant: "03"},
	}; !slices.Equal(f, want) || len(learned) != 0 {
		t.Fatalf("unknown grant: %+v %+v", f, learned)
	}
}
