package approvals_test

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// TestViewCarriesTaint (08 Record, context): the view and the listing carry the session's taint and conf_max that the
// hold recorded.
func TestViewCarriesTaint(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	c := w.comment("tainted")
	c.taint = core.TaintBase
	req := w.holdRequest(c)
	req.Descriptor.Session.ConfMax = "org"
	a, err := w.svc.Hold(w.ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if a.Taint != core.TaintBase || a.ConfMax != "org" {
		t.Fatalf("hold: taint %q conf_max %q", a.Taint, a.ConfMax)
	}
	v, err := w.svc.View(w.ctx, w.owner, a.ID)
	if err != nil || v.Approval.Taint != core.TaintBase || v.Approval.ConfMax != "org" {
		t.Fatalf("view: %+v %v", v.Approval, err)
	}
	list, _, err := w.svc.List(w.ctx, w.owner, core.ApprovalFilter{})
	if err != nil || len(list) != 1 || list[0].Approval.Taint != core.TaintBase || list[0].Approval.ConfMax != "org" {
		t.Fatalf("list: %+v %v", list, err)
	}
}
