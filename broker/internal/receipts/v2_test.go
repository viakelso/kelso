package receipts_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/broker/internal/receipts"
	"viakelso.com/kelso/pkg/grant"
)

func TestOpAndForGrant(t *testing.T) {
	cases := []struct {
		act  grant.Action
		con  string
		v    uint
		want string
	}{
		{grant.Action{K: grant.ActionHTTP, Op: "github.issue.get@1"}, "con_a", 2, "github.issue.get@1"},
		{grant.Action{K: grant.ActionHTTP, Op: "http.raw"}, "con_a", 2, receipts.OpTierHTTP},
		{grant.Action{K: grant.ActionHTTP, Op: "graphql.raw"}, "con_a", 2, receipts.OpTierGraphQL},
		{grant.Action{K: grant.ActionMCP, Srv: "s", Tool: "t"}, "con_a", 2, receipts.OpTierMCP},
		{grant.Action{K: grant.ActionMCP, Op: "github.issue.get@1", Srv: "s", Tool: "t"}, "con_a", 2, "github.issue.get@1"},
		{grant.Action{K: grant.ActionCredential, Op: "put"}, "con_a", 2, "put"},
		{grant.Action{K: grant.ActionStream, Op: "stop"}, "con_a", 2, "stop"},
		// No valid v2 receipt: kept at v1 rather than lose the receipt.
		{grant.Action{K: grant.ActionHTTP, Op: "github.issue.get@1"}, "", 1, ""},
		{grant.Action{K: grant.ActionHTTP}, "con_a", 1, ""},
		{grant.Action{K: "other", Op: "x"}, "con_a", 1, ""},
	}
	for _, tc := range cases {
		r := receipt(1)
		r.Src = "src_stale" // never carried over from the input
		got := receipts.ForGrant(r, grant.Grant{Con: tc.con, Act: tc.act})
		if got.V != tc.v || got.Op != tc.want || got.Src != "" || (tc.v == 2 && got.Con != tc.con) || (tc.v == 1 && got.Con != "") {
			t.Errorf("%+v %q: %+v", tc.act, tc.con, got)
		}
		got.Brk = "brk_x"
		if err := grant.ValidateReceipt(got); err != nil {
			t.Errorf("%+v: %v", tc.act, err)
		}
	}
}

// Append signs v2 when the receipt names its op and connection, v1 otherwise.
func TestAppendVersion(t *testing.T) {
	l, pub, _ := setup(t, receipts.Options{})
	for _, tc := range []struct {
		op, con string
		v       uint
	}{{"", "", 1}, {"x.get@1", "con_a", 2}} {
		r := receipt(2)
		r.Op, r.Con = tc.op, tc.con
		signed, _, err := l.Append(context.Background(), r)
		if err != nil {
			t.Fatal(err)
		}
		got, err := grant.VerifyReceipt(signed, pub)
		if err != nil || got.V != tc.v || got.Op != tc.op || got.Con != tc.con {
			t.Fatalf("%+v %v", got, err)
		}
	}
	r := receipt(3)
	r.Op = "x.get@1" // no connection: not a valid receipt of either version
	if _, _, err := l.Append(context.Background(), r); err == nil {
		t.Fatal("appended a v1 receipt with an op")
	}
}
