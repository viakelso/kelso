package tlog_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/pkg/tlog"
)

// Receipt v2 binds the op and the connection: an entry that lists the right grant and call but describes another op
// or connection is caught. A v1 receipt names neither and is compared as before.
func TestReconcileComparesOpAndConnection(t *testing.T) {
	const op, con = "github.issue.comment.create@1", "con_a"
	g := []byte{1}
	cases := []struct {
		name    string
		call    tlog.GatewayCall
		receipt tlog.BrokerReceipt
		want    []string
	}{
		{"agrees", tlog.GatewayCall{Op: op, Con: con}, tlog.BrokerReceipt{V: 2, Op: op, Con: con}, nil},
		{"a write logged as a read", tlog.GatewayCall{Op: "github.issue.get@1", Con: con},
			tlog.BrokerReceipt{V: 2, Op: op, Con: con}, []string{tlog.FindingOpMismatch}},
		{"another connection", tlog.GatewayCall{Op: op, Con: "con_b"}, tlog.BrokerReceipt{V: 2, Op: op, Con: con},
			[]string{tlog.FindingConMismatch}},
		{"both", tlog.GatewayCall{Op: "x@1", Con: "con_b"}, tlog.BrokerReceipt{V: 2, Op: op, Con: con},
			[]string{tlog.FindingOpMismatch, tlog.FindingConMismatch}},
		{"the entry names nothing", tlog.GatewayCall{}, tlog.BrokerReceipt{V: 2, Op: op, Con: con},
			[]string{tlog.FindingOpMismatch, tlog.FindingConMismatch}},
		{"another version of the op", tlog.GatewayCall{Op: "github.issue.comment.create@2", Con: con},
			tlog.BrokerReceipt{V: 2, Op: op, Con: con}, []string{tlog.FindingOpMismatch}},
		{"another consumer", tlog.GatewayCall{Op: op, Con: con, Consumer: "kelso"},
			tlog.BrokerReceipt{V: 4, Op: op, Con: con, Consumer: "app_1"}, []string{tlog.FindingConsumerMismatch}},
		{"the same consumer", tlog.GatewayCall{Op: op, Con: con, Consumer: "kelso"}, tlog.BrokerReceipt{V: 4, Op: op, Con: con, Consumer: "kelso"}, nil},
		{"a receipt without a consumer", tlog.GatewayCall{Op: op, Con: con, Consumer: "kelso"}, tlog.BrokerReceipt{V: 2, Op: op, Con: con}, nil},
		{"an entry without a consumer", tlog.GatewayCall{Op: op, Con: con}, tlog.BrokerReceipt{V: 4, Op: op, Con: con, Consumer: "kelso"},
			[]string{tlog.FindingConsumerMismatch}},
		{"v1 receipts carry neither", tlog.GatewayCall{Op: "github.issue.get@1", Con: "con_b"}, tlog.BrokerReceipt{V: 1}, nil},
		{"v1 receipt, entry names nothing", tlog.GatewayCall{}, tlog.BrokerReceipt{V: 1}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, r := tc.call, tc.receipt
			c.Seq, c.Call, c.Grant, c.Receipt, c.Outcome = 4, "call_1", g, []byte{9}, "ok"
			r.Grant, r.Call, r.Hash, r.Outcome = g, "call_1", []byte{9}, "ok"
			f, _ := tlog.Reconcile([]tlog.GatewayCall{c}, []tlog.BrokerReceipt{r})
			got := []string{}
			for _, x := range f {
				if x.Seq != 4 || x.Grant != "01" {
					t.Fatalf("finding %+v", x)
				}
				got = append(got, x.Kind)
			}
			if !slices.Equal(got, append([]string{}, tc.want...)) {
				t.Fatalf("got %v want %v", got, tc.want)
			}
		})
	}

	// An entry that names no receipt needs no consumer (a recovered call), but one that it names is compared. An earlier
	// request's receipt in the entry's receipts counts as named.
	for name, tc := range map[string]struct {
		consumer string
		listed   [][]byte
		want     int
	}{
		"neither named":      {"", nil, 0},
		"another named":      {"app_1", nil, 1},
		"the receipt listed": {"", [][]byte{{1}}, 1},
	} {
		f, l := tlog.Reconcile([]tlog.GatewayCall{{Seq: 5, Call: "call_2", Grant: []byte{2}, Outcome: "unknown", Op: op, Con: con, Consumer: tc.consumer, Listed: tc.listed}},
			[]tlog.BrokerReceipt{{V: 4, Grant: []byte{2}, Call: "call_2", Hash: []byte{1}, Outcome: "ok", Op: op, Con: con, Consumer: "kelso"}})
		if len(f) != tc.want || len(l) != 1-tc.want || tc.want == 1 && f[0].Kind != tlog.FindingConsumerMismatch {
			t.Errorf("%s: %+v %+v", name, f, l)
		}
	}

	// A retried call: the earlier attempt's receipt (outcome unknown in the entry) is compared too, and an
	// unknown entry the broker settled is still learned when the description agrees.
	calls := []tlog.GatewayCall{{Seq: 5, Call: "call_2", Grant: []byte{2}, Outcome: "unknown", Op: "x.get@1", Con: con}}
	rcpt := []tlog.BrokerReceipt{{V: 2, Grant: []byte{2}, Call: "call_2", Hash: []byte{1}, Outcome: "ok", Op: op, Con: con}}
	if f, l := tlog.Reconcile(calls, rcpt); len(f) != 1 || f[0].Kind != tlog.FindingOpMismatch || len(l) != 0 {
		t.Fatalf("retry: %+v %+v", f, l)
	}
	rcpt[0].Op = "x.get@1"
	if f, l := tlog.Reconcile(calls, rcpt); len(f) != 0 || len(l) != 1 {
		t.Fatalf("learned: %+v %+v", f, l)
	}
}

// A compromised gateway runs a write and logs it, under its true grant and call,
// as a harmless read. The v2 receipt names the write.
func TestReconcileCatchesAWriteDescribedAsARead(t *testing.T) {
	body := `{"event":"call.completed","call":"call_w","broker":"brk_x","grant":"0a","receipt":"0b","connection":"con_gh",` +
		`"connector":"github","tier":"op","op":"github.issue.get@1","result":{"status":"ok"}}`
	_, calls, ok := tlog.Executions([]byte(body), 12)
	if !ok || len(calls) != 1 || calls[0].Op != "github.issue.get@1" || calls[0].Con != "con_gh" {
		t.Fatalf("%v %+v", ok, calls)
	}
	r := tlog.BrokerReceipt{V: 2, Grant: []byte{0x0a}, Call: "call_w", Hash: []byte{0x0b}, Outcome: "ok",
		Op: "github.issue.comment.create@1", Con: "con_gh"}
	f, _ := tlog.Reconcile(calls, []tlog.BrokerReceipt{r})
	if want := []tlog.Finding{{Kind: tlog.FindingOpMismatch, Grant: "0a", Seq: 12}}; !slices.Equal(f, want) {
		t.Fatalf("%+v", f)
	}
}

func TestEntryOp(t *testing.T) {
	cases := []struct{ event, op, tier, want string }{
		{"call.completed", "github.issue.get@1", "op", "github.issue.get@1"},
		{"call.completed", "http.raw", "", "http"},
		{"call.completed", "", "http", "http"},
		{"call.failed", "graphql.raw", "", "graphql"},
		{"call.completed", "", "graphql", "graphql"},
		{"call.completed", "mcp.tool", "", "mcp"},
		{"call.completed", "mcp.raw", "", "mcp"},
		{"call.completed", "", "mcp", "mcp"},
		{"connection.credential_put", "", "", "put"},
		{"connection.credential_rotate", "", "", "rotate"},
		{"connection.credential_destroy", "", "", "destroy"},
		{"connection.checked", "", "", "check"},
		{"connection.oauth_begun", "", "", "oauth.begin"},
		{"connection.oauth_completed", "", "", "oauth.complete"},
		// An entry's own op wins over its event: an admin entry can't relabel a call it names the op of.
		{"connection.credential_put", "github.issue.get@1", "", "github.issue.get@1"},
		{"call.completed", "", "op", ""},
		{"connection.created", "", "", ""},
		{"", "", "", ""},
	}
	for _, tc := range cases {
		if got := tlog.EntryOp(tc.event, tc.op, tc.tier); got != tc.want {
			t.Errorf("EntryOp(%q, %q, %q) = %q, want %q", tc.event, tc.op, tc.tier, got, tc.want)
		}
	}
}

func TestExecutionsDescribeEveryAttempt(t *testing.T) {
	body := `{"event":"connection.credential_rotate","call":"call_c","broker":"brk_x","grants":["01","02"],"grant":"02",` +
		`"connection":"con_a","result":{"status":"ok"}}`
	e, calls, ok := tlog.Executions([]byte(body), 3)
	if !ok || e.Broker != "brk_x" || len(calls) != 2 {
		t.Fatalf("%v %+v", ok, calls)
	}
	for _, c := range calls {
		if c.Op != "rotate" || c.Con != "con_a" || c.Seq != 3 {
			t.Fatalf("%+v", c)
		}
	}
	// Members of another type describe nothing; the entry still parses, so its grants are compared.
	_, calls, ok = tlog.Executions([]byte(`{"call":"c","broker":"b","grant":"01","op":7,"connection":{"x":1}}`), 4)
	if !ok || len(calls) != 1 || calls[0].Op != "" || calls[0].Con != "" {
		t.Fatalf("%v %+v", ok, calls)
	}
	if _, _, ok := tlog.Executions([]byte(`[`), 5); ok {
		t.Fatal("parsed a broken body")
	}
}

// Entry bodies come from the gateway, the party reconcile checks: no input panics, and a parsed entry's executions
// all carry the same description.
func FuzzExecutions(f *testing.F) {
	f.Add([]byte(`{"event":"call.completed","call":"c","broker":"b","grant":"01","op":"x@1","connection":"con"}`), uint64(1))
	f.Add([]byte(`{"grants":["01","zz"],"tier":"http"}`), uint64(2))
	f.Add([]byte(`{"op":null,"event":1}`), uint64(0))
	f.Add([]byte(`null`), uint64(3))
	f.Fuzz(func(t *testing.T, body []byte, seq uint64) {
		_, calls, ok := tlog.Executions(body, seq)
		if !ok {
			return
		}
		for _, c := range calls {
			if c.Seq != seq || c.Op != calls[0].Op || c.Con != calls[0].Con {
				t.Fatalf("%+v", calls)
			}
		}
	})
}
