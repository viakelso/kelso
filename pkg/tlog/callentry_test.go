package tlog_test

import (
	"bytes"
	"strconv"
	"testing"

	"viakelso.com/kelso/pkg/tlog"
)

func TestCallEntryCalls(t *testing.T) {
	e, ok := tlog.ParseCallEntry([]byte(`{"broker":"brk_x","grant":"0b","grants":["0a","0b"],"receipt":"ff",
		"result":{"status":"failed"},"refusal":{"code":"broker_refused","broker":"ceiling"}}`))
	if !ok || e.Broker != "brk_x" {
		t.Fatalf("parse: %+v", e)
	}
	cs := e.Calls(7)
	if len(cs) != 2 || cs[0].Outcome != "unknown" || cs[0].Receipt != nil || !bytes.Equal(cs[0].Grant, []byte{0x0a}) {
		t.Fatalf("first attempt: %+v", cs)
	}
	if cs[1].Outcome != "refused" || !bytes.Equal(cs[1].Receipt, []byte{0xff}) || cs[1].Seq != 7 {
		t.Fatalf("last attempt: %+v", cs[1])
	}
	e, _ = tlog.ParseCallEntry([]byte(`{"broker":"brk_x","grant":"zz","result":{"status":"ok"}}`))
	if cs := e.Calls(3); len(cs) != 1 || !cs[0].Unreadable {
		t.Fatalf("bad grant id: %+v", cs)
	}
	e, _ = tlog.ParseCallEntry([]byte(`{"broker":"brk_x","grant":"01","result":{"status":"ok"}}`))
	if cs := e.Calls(4); len(cs) != 1 || cs[0].Outcome != "ok" || cs[0].Receipt != nil {
		t.Fatalf("one grant: %+v", cs)
	}
	// The broker failed (transient) or the outcome is unknown: the broker's code doesn't make it a refusal.
	for body, want := range map[string]string{
		`{"grant":"01","result":{"status":"failed"},"refusal":{"code":"transient","broker":"upstream_error"}}`:        "failed",
		`{"grant":"01","result":{"status":"unknown"},"refusal":{"code":"unknown_outcome","broker":"upstream_error"}}`: "unknown",
		// A vendor tool that ran and answered isError: the broker's receipt says ok.
		`{"grant":"01","result":{"status":"tool_error"}}`: "ok",
		// The service answered and refused (a 400, a 413 for a file too large): executed, as the receipt says.
		`{"grant":"01","result":{"status":"failed","http":413},"refusal":{"code":"file_too_large"}}`: "ok",
		`{"grant":"01","result":{"status":"failed","http":400},"refusal":{"code":"invalid_input"}}`:  "ok",
		// A mail verb the server answered (an IMAP answer has no status code), then op code failed: executed.
		`{"grant":"01","result":{"status":"failed","http":0,"answered":true},"refusal":{"code":"conflict"}}`: "ok",
		// No answer came back: failed, as before.
		`{"grant":"01","result":{"status":"failed","http":0},"refusal":{"code":"internal"}}`: "failed",
		// The broker refused after an earlier step's answer: refused, whatever the earlier status.
		`{"grant":"01","result":{"status":"failed","http":200},"refusal":{"code":"broker_refused","broker":"ceiling"}}`: "refused",
	} {
		e, _ = tlog.ParseCallEntry([]byte(body))
		if cs := e.Calls(1); len(cs) != 1 || cs[0].Outcome != want {
			t.Fatalf("%s: %+v", body, cs)
		}
	}
	if _, ok := tlog.ParseCallEntry([]byte(`[`)); ok {
		t.Fatal("malformed body parsed")
	}
}

// An entry that counts as "ok" because the service answered (status "failed" with its http status) must name the
// status the broker's receipt records: an entry can't call an answer the service accepted a refusal of its own.
func TestReconcileAnsweredFailure(t *testing.T) {
	g := []byte{1}
	entry := func(status int) tlog.GatewayCall {
		e, _ := tlog.ParseCallEntry([]byte(`{"call":"c","grant":"01","receipt":"ff","result":{"status":"failed","http":` +
			strconv.Itoa(status) + `},"refusal":{"code":"invalid_input"}}`))
		return e.Calls(1)[0]
	}
	for _, c := range []struct {
		name   string
		http   int
		st     uint
		out    string
		report bool
	}{
		{"the service refused, as the receipt says", 413, 413, "ok", false},
		{"the gateway refused the answer", 200, 200, "ok", false},
		{"the service accepted what the entry calls refused", 400, 200, "ok", true},
		{"no answer at the broker", 400, 0, "failed", true},
	} {
		fs, _ := tlog.Reconcile([]tlog.GatewayCall{entry(c.http)},
			[]tlog.BrokerReceipt{{Grant: g, Call: "c", Hash: []byte{0xff}, Outcome: c.out, St: c.st}})
		if got := len(fs) == 1 && fs[0].Kind == tlog.FindingOutcomeMismatch; got != c.report || !c.report && len(fs) != 0 {
			t.Errorf("%s: %+v", c.name, fs)
		}
	}
	// An entry whose outcome doesn't rest on the answer isn't compared by status.
	e, _ := tlog.ParseCallEntry([]byte(`{"call":"c","grant":"01","receipt":"ff","result":{"status":"ok","http":200}}`))
	if fs, _ := tlog.Reconcile(e.Calls(1), []tlog.BrokerReceipt{{Grant: g, Call: "c", Hash: []byte{0xff}, Outcome: "ok", St: 201}}); len(fs) != 0 {
		t.Errorf("ok entry: %+v", fs)
	}
}

// A mail call that fails after the server answered its last verb (a trash whose move the server answered NO,
// after the imap.list that found the trash folder) is logged as answered with the verb's SMTP code,
// 0 for IMAP: it reconciles with the verb's receipt (ok, st 0), and an entry that calls a verb answered the broker
// never executed is still a finding.
func TestReconcileAnsweredMail(t *testing.T) {
	g := []byte{1}
	e, _ := tlog.ParseCallEntry([]byte(`{"call":"c","grant":"01","receipt":"ff","result":{"status":"failed","http":0,"answered":true},"refusal":{"code":"conflict"}}`))
	if fs, _ := tlog.Reconcile(e.Calls(1), []tlog.BrokerReceipt{{Grant: g, Call: "c", Hash: []byte{0xff}, Outcome: "ok"}}); len(fs) != 0 {
		t.Errorf("answered imap verb: %+v", fs)
	}
	if fs, _ := tlog.Reconcile(e.Calls(1), []tlog.BrokerReceipt{{Grant: g, Call: "c", Hash: []byte{0xff}, Outcome: "failed"}}); len(fs) != 1 || fs[0].Kind != tlog.FindingOutcomeMismatch {
		t.Errorf("answered entry, failed receipt: %+v", fs)
	}
	// Without answered (a gateway before it), the same entry is an outcome_mismatch.
	e, _ = tlog.ParseCallEntry([]byte(`{"call":"c","grant":"01","receipt":"ff","result":{"status":"failed","http":0},"refusal":{"code":"conflict"}}`))
	if fs, _ := tlog.Reconcile(e.Calls(1), []tlog.BrokerReceipt{{Grant: g, Call: "c", Hash: []byte{0xff}, Outcome: "ok"}}); len(fs) != 1 || fs[0].Kind != tlog.FindingOutcomeMismatch {
		t.Errorf("unanswered entry: %+v", fs)
	}
}

// A mail call can succeed past a last verb the broker didn't execute (a send whose sent copy the broker refused):
// the entry's last names that grant's outcome, so the ok entry reconciles with the append's refused receipt. last
// never claims an execution: a failed or unknown last verb isn't read as ok.
func TestReconcileLastVerb(t *testing.T) {
	g := []byte{1}
	for _, c := range []struct {
		body, receipt string
		findings      int
	}{
		{`{"call":"c","grant":"01","receipt":"ff","result":{"status":"ok","http":0,"last":"refused"}}`, "refused", 0},
		{`{"call":"c","grant":"01","receipt":"ff","result":{"status":"ok","http":0,"last":"failed"}}`, "failed", 0},
		{`{"call":"c","grant":"01","result":{"status":"ok","http":0,"last":"unknown"}}`, "ok", 0},
		// Without last (a gateway before it), the ok entry and the refused receipt disagree.
		{`{"call":"c","grant":"01","receipt":"ff","result":{"status":"ok","http":0}}`, "refused", 1},
		// last refused can't be read as an execution the receipt says was refused, or the other way round.
		{`{"call":"c","grant":"01","receipt":"ff","result":{"status":"ok","http":0,"last":"refused"}}`, "ok", 1},
		{`{"call":"c","grant":"01","receipt":"ff","result":{"status":"failed","http":0,"answered":true,"last":"failed"},"refusal":{"code":"conflict"}}`, "ok", 1},
		// An unknown value is ignored.
		{`{"call":"c","grant":"01","receipt":"ff","result":{"status":"ok","http":0,"last":"ok"}}`, "refused", 1},
	} {
		e, _ := tlog.ParseCallEntry([]byte(c.body))
		if fs, _ := tlog.Reconcile(e.Calls(1), []tlog.BrokerReceipt{{Grant: g, Call: "c", Hash: []byte{0xff}, Outcome: c.receipt}}); len(fs) != c.findings {
			t.Errorf("%s with a %s receipt: %+v", c.body, c.receipt, fs)
		}
	}
}
