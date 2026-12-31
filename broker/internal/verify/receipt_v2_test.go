package verify_test

import (
	"bytes"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/grant"
)

// Step 13 signs receipt v2: the receipt names the grant's op and connection, executed or refused, so
// reconcile can compare them with the gateway's entry. A grant that says for whom it is has the same receipt: a
// reader refuses a field that its version doesn't have.
func TestReceiptNamesOpAndConnection(t *testing.T) {
	h := newHarness(t)
	r := issueGet()
	g := h.baseGrant(h.con, "github.issue.get@1", r)
	g.Act.Consumer = "app_01"
	res := h.execHTTP(h.sign(h.gk, g), r)
	expectStatus(t, res, brokerv1.ExecResult_OK, "")
	rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
	if err != nil || rc.V != grant.ReceiptV2 || rc.Op != "github.issue.get@1" || rc.Con != h.con || rc.Src != "" {
		t.Fatalf("receipt %+v %v", rc, err)
	}

	// A refusal after step 2 names them too: the grant was the gateway's.
	r = issueGet()
	g = h.baseGrant(h.con, "github.issue.comment.create@1", r)
	g.Act.Consumer = grant.ConsumerPrograms
	res = h.execHTTP(h.sign(h.gk, g), r)
	if len(res.Frame.GetReceipt()) == 0 {
		t.Fatal("no receipt for a refusal after step 2")
	}
	rc, err = grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
	if err != nil || rc.V != grant.ReceiptV2 || rc.Op != "github.issue.comment.create@1" || rc.Con != h.con || rc.Out != "refused" {
		t.Fatalf("refusal receipt %+v %v", rc, err)
	}
}

// To a gateway that reads version 4 the frame has the opening beside the receipt, executed or refused, and the receipt names
// the grant's consumer.
func TestReceiptWithItsOpening(t *testing.T) {
	h := newHarness(t)
	h.receipts.SetGatewayReads(grant.ReceiptV4)
	for op, want := range map[string]string{"github.issue.get@1": "ok", "github.issue.comment.create@1": "refused"} {
		r := issueGet()
		g := h.baseGrant(h.con, op, r)
		g.Act.Consumer = grant.ConsumerPrograms
		res := h.execHTTP(h.sign(h.gk, g), r)
		rc, err := grant.VerifyReceipt(res.Frame.GetReceipt(), h.idPub)
		if err != nil || rc.V != grant.ReceiptV4 || rc.Op != op || rc.Out != want || rc.Consumer != grant.ConsumerPrograms {
			t.Fatalf("%s: %+v %v", op, rc, err)
		}
		f := res.Frame.GetReceiptOpening()
		o := grant.ReceiptOpening{Salt: f.GetSalt(), RH: f.GetRh(), RespD: f.GetRespd(), Acct: f.GetAcct(), Hosts: f.GetHosts()}
		if err := o.Opens(rc); err != nil || !bytes.Equal(o.RH, g.Act.RH) {
			t.Fatalf("%s: opening %+v: %v", op, o, err)
		}
	}
}
