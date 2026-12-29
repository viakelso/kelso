package httpapi_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
)

// Any change to an owner's role needs a fresh step-up: a web session or token alone never demotes an owner. Taking a
// role asks one as giving one does.
func TestOwnerDemotionNeedsStepUp(t *testing.T) {
	tw := newTeamWorld(t)
	olga := core.UserID(tw.fix.Member(string(tw.dbWsp), tw.fix.Account("Olga"), "olga", "owner"))
	owner := tw.user(tw.owner, core.ScopeAdminUsers)
	if r := tw.send(owner, http.MethodDelete, "/v1/admin/users/"+string(olga)+"/roles/owner", nil); r.problem()["code"] != "step_up_required" {
		t.Fatalf("demote an owner without a step-up: %d %s", r.code, r.body)
	}
	if r := tw.send(owner, http.MethodGet, "/v1/admin/users/"+string(olga), nil); !strings.Contains(string(r.body), `"owner"`) {
		t.Fatalf("olga after the refused demotion: %s", r.body)
	}
	if r := tw.send(owner, http.MethodDelete, "/v1/admin/users/"+string(olga)+"/roles/owner", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusNoContent {
		t.Fatalf("demote with a step-up: %d %s", r.code, r.body)
	}
}

// An admin may give themselves approver or auditor, and sees members' account ids. The self-grant is its own event,
// actor and target the same user, in the audit list owners read, and in that member's history there (the list filtered
// by the member).
func TestSelfGrantAudited(t *testing.T) {
	tw := newTeamWorld(t)
	adaID := core.UserID(tw.fix.Member(string(tw.dbWsp), tw.fix.Account("Ada"), "ada", "admin"))
	bobAcc := tw.fix.Account("Bob")
	bobID := core.UserID(tw.fix.Member(string(tw.dbWsp), bobAcc, "bob", "member"))
	ada := tw.user(adaID, core.ScopeAdminUsers)
	if r := tw.send(ada, http.MethodPut, "/v1/admin/users/"+string(adaID)+"/roles/approver", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusNoContent {
		t.Fatalf("self-grant: %d %s", r.code, r.body)
	}
	if r := tw.send(ada, http.MethodPut, "/v1/admin/users/"+string(bobID)+"/roles/auditor", nil, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusNoContent {
		t.Fatalf("grant: %d %s", r.code, r.body)
	}
	if r := tw.send(ada, http.MethodGet, "/v1/admin/users/"+string(bobID), nil); !strings.Contains(string(r.body), bobAcc) {
		t.Fatalf("the admin doesn't see the member's account: %s", r.body)
	}
	owner := tw.user(tw.owner, core.ScopeAdminUsers, core.ScopeAuditRead, core.ScopeAdminAudit)
	r := tw.send(owner, http.MethodGet, "/v1/audit/entries?kind=admin", nil)
	if r.code != http.StatusOK {
		t.Fatalf("audit list: %d %s", r.code, r.body)
	}
	var page struct {
		Items []struct {
			Entry json.RawMessage `json:"entry"`
		} `json:"items"`
	}
	r.json(&page)
	var self, granted int
	for _, it := range page.Items {
		var e struct {
			Event  string         `json:"event"`
			Fields map[string]any `json:"fields"`
		}
		if err := json.Unmarshal(it.Entry, &e); err != nil {
			t.Fatal(err)
		}
		switch {
		case e.Event == audit.EventUserRoleSelfGranted:
			self++
			chain, _ := e.Fields["chain"].(map[string]any)
			if e.Fields["user"] != string(adaID) || e.Fields["role"] != "approver" || chain["root"] != string(adaID) {
				t.Fatalf("self-grant entry: %v", e.Fields)
			}
		case e.Event == audit.EventUserRoleChanged && e.Fields["user"] == string(adaID):
			t.Fatalf("the self-grant is also a plain role change: %v", e.Fields)
		case e.Event == audit.EventUserRoleChanged && e.Fields["user"] == string(bobID):
			granted++
		}
	}
	if self != 1 || granted != 1 {
		t.Fatalf("%d self-grants, %d grants in %s", self, granted, r.body)
	}
}
