package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	teamfix "viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/twoperson"
)

// wideningRollback is a ChangeSetPolicy under which activating any version loosens the active one.
type wideningRollback struct{ settingsPolicy }

func (wideningRollback) ActivationWidening(context.Context, core.WorkspaceID, int) ([]string, error) {
	return []string{"rules: a rule allows more"}, nil
}

// An undo whose policy rollback the two-person rule would hold undoes nothing. Renaming the connections back first and
// then answering conflict for the held rollback would leave a set partly undone.
func TestChangeSetUndoWithHeldRollbackUndoesNothing(t *testing.T) {
	adm := &renameAdmin{id: "con_" + strings.Repeat("a", 26), label: "work"}
	c := newCSWorld(t, func(c *csWorld, cfg *httpapi.Config) {
		adm.c, cfg.Admin = c, adm
		tp, err := twoperson.New(twoperson.Config{Store: c.st, Audit: c.audit})
		if err != nil {
			t.Fatal(err)
		}
		cfg.TwoPerson, cfg.ChangeSetPolicy = tp, wideningRollback{settingsPolicy{c}}
	})
	c.activate("connection: work")
	v := c.proposed(c.agentP(c.agent), item("POST", "/v1/admin/policies", map[string]any{"source": "connection: work\nmore: true"}),
		item("POST", "/v1/admin/connections/"+adm.id+"/rename", map[string]any{"label": "home"}))
	if r := c.confirm(c.web(), v.Id, v.Digest, true); r.code != http.StatusOK {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	fx := teamfix.New(t, c.db)
	fx.Member(string(c.wsp), fx.Account("Ben"), "ben", "admin")
	fx.Exec(`UPDATE workspaces SET settings = '{"team": {"two_person": "on"}}' WHERE workspace_id = $1`, string(c.wsp)) // the rule holds from now
	active := c.activeVersion()
	c.vias.held = heldApprovalFor(c)
	r := c.send(c.web(), http.MethodPost, "/v1/admin/change-sets/"+v.Id+"/undo", map[string]any{}, "Kelso-Step-Up", stepUpHeader())
	wantProblem(t, r, http.StatusConflict, problem.Conflict)
	if adm.label != "home" || c.activeVersion() != active {
		t.Fatalf("after the refused undo: label %q, active %d (was %d)", adm.label, c.activeVersion(), active)
	}
	var got gen.ChangeSet
	c.send(c.web(), http.MethodGet, "/v1/admin/change-sets/"+v.Id, nil).json(&got)
	for _, it := range got.Items {
		if it.Status != "applied" {
			t.Fatalf("item %d is %s after the refused undo", it.Index, it.Status)
		}
	}
}
