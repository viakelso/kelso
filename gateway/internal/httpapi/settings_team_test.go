package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/twoperson"
)

// holder is a twoperson.Holder that records the held change and returns a pending approval of it.
type holder struct{ held []core.HoldRequest }

func (h *holder) Hold(_ context.Context, r core.HoldRequest) (core.Approval, error) {
	h.held = append(h.held, r)
	return core.Approval{ID: "apr_held", Op: r.Descriptor.Op.ID + "@1", Status: core.ApprovalPending, Quorum: 1,
		PendingReason: core.PendingSecondPersonRequired}, nil
}

// The team settings: GET shows the rule in effect (off for a sole owner, on once there are two admins); turning it off
// needs step-up and, while it holds, answers 202 with the held approval; turning it on goes ahead.
func TestTeamSettingsRoutes(t *testing.T) {
	// The team world builds its server first; the service is filled in once the schema exists.
	var tp twoperson.Service
	tw := newTeamWorld(t, func(c *httpapi.Config) { c.TwoPerson = &tp })
	st, err := store.Open(context.Background(), tw.db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	h := &holder{}
	svc, err := twoperson.New(twoperson.Config{Store: st, Audit: &fakes.AuditLog{}, Approvals: h})
	if err != nil {
		t.Fatal(err)
	}
	tp = *svc
	owner := tw.user(tw.owner, core.ScopeAdminUsers)
	undecided := false
	get := func() string {
		t.Helper()
		r := tw.send(owner, http.MethodGet, "/v1/admin/settings/team", nil)
		var b struct {
			TwoPerson string `json:"two_person"`
			Undecided bool   `json:"two_person_undecided"`
		}
		r.json(&b)
		undecided = b.Undecided
		if r.code != http.StatusOK {
			t.Fatalf("get: %d %s", r.code, r.body)
		}
		return b.TwoPerson
	}
	if got := get(); got != twoperson.Off || undecided {
		t.Fatalf("sole owner: %q, undecided %v", got, undecided)
	}
	tw.fix.Member(string(tw.dbWsp), tw.fix.Account("Ben"), "ben", "admin")
	if got := get(); got != twoperson.Off || !undecided {
		t.Fatalf("two admins, nobody chose: %q, undecided %v", got, undecided)
	}
	if r := tw.send(owner, http.MethodPut, "/v1/admin/settings/team", map[string]any{"two_person": "on"}); r.code != http.StatusOK {
		t.Fatalf("on: %d %s", r.code, r.body)
	}
	if got := get(); got != twoperson.On || undecided {
		t.Fatalf("turned on: %q, undecided %v", got, undecided)
	}
	off := map[string]any{"two_person": "off"}
	if r := tw.send(owner, http.MethodPut, "/v1/admin/settings/team", off); r.problem()["code"] != "step_up_required" {
		t.Fatalf("off without step-up: %d %s", r.code, r.body)
	}
	r := tw.send(owner, http.MethodPut, "/v1/admin/settings/team", off, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusAccepted || len(h.held) != 1 || h.held[0].Bind["two_person"] != "off" {
		t.Fatalf("off: %d %s (%d held)", r.code, r.body, len(h.held))
	}
	if got := get(); got != twoperson.On {
		t.Fatalf("held change applied: %q", got)
	}
	if r := tw.send(owner, http.MethodPut, "/v1/admin/settings/team", map[string]any{"two_person": "on"}); r.code != http.StatusOK {
		t.Fatalf("on: %d %s", r.code, r.body)
	}
	if r := tw.send(owner, http.MethodPut, "/v1/admin/settings/team", map[string]any{"two_person": "maybe"}); r.code != http.StatusBadRequest {
		t.Fatalf("bad value: %d %s", r.code, r.body)
	}
}

// heldPolicies is a policy store whose activation is held for a second admin.
type heldPolicies struct{ *fakes.PolicyStore }

func (heldPolicies) Activate(context.Context, core.WorkspaceID, int, core.PrincipalID, string, bool) (core.PolicyVersion, error) {
	return core.PolicyVersion{}, &core.HeldError{Approval: core.Approval{ID: "apr_held", Op: core.OpPolicyActivate,
		Status: core.ApprovalPending, PendingReason: core.PendingSecondPersonRequired}}
}

// A held activation answers 202 with the approval of kelso.policy.activate@1 and its pending reason.
func TestActivationHeldAnswers202(t *testing.T) {
	w := newWorld(t, func(c *httpapi.Config) { c.PolicyStore = heldPolicies{&fakes.PolicyStore{}} })
	r := w.send(w.principal(), http.MethodPost, "/v1/admin/policies/2/activate", nil, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusAccepted {
		t.Fatalf("held activation: %d %s", r.code, r.body)
	}
	var a struct {
		ID            string `json:"id"`
		Op            string `json:"op"`
		PendingReason string `json:"pending_reason"`
	}
	r.json(&a)
	if a.ID != "apr_held" || a.Op != core.OpPolicyActivate || a.PendingReason != string(core.PendingSecondPersonRequired) {
		t.Fatalf("body %s", r.body)
	}
}
