package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// TestApprovalContextTaint (08 Record): an approval's context carries the requester session's taint and conf_max as the
// hold recorded them, not only escapes.
func TestApprovalContextTaint(t *testing.T) {
	w := newWorld(t)
	p := w.principal()
	a, err := w.approvals.Hold(context.Background(), core.HoldRequest{Origin: core.OfNoService(), Descriptor: core.Descriptor{Workspace: w.wsp,
		Principal: p, Op: &core.OpRef{ID: "github.issue.close", Version: 1, Kind: "write"},
		Session: core.SessionRef{ID: "ses_x", Taint: core.TaintHigh, ConfMax: "private"}}})
	if err != nil {
		t.Fatal(err)
	}
	r := w.send(p, http.MethodGet, "/v1/approvals/"+string(a.ID), nil)
	if r.code != http.StatusOK {
		t.Fatalf("%d %s", r.code, r.body)
	}
	var got struct {
		Context *struct {
			Taint   string   `json:"taint"`
			ConfMax string   `json:"conf_max"`
			Escapes []string `json:"escapes"`
		} `json:"context"`
	}
	r.json(&got)
	if got.Context == nil || got.Context.Taint != "high" || got.Context.ConfMax != "private" || got.Context.Escapes != nil {
		t.Fatalf("context %s", r.body)
	}
}
