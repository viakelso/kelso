package httpapi_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// fakePermissions records what the routes pass on; a PUT without a step-up is refused as a loosening.
type fakePermissions struct {
	settings json.RawMessage
	cons     []core.PermissionConnection
	ifMatch  string
	stepUp   bool
	// steppedCtx: the request's context carried its own verified step-up (core.WithStepUp), which lets a personal
	// connection's owner widen it (policy.Store's activation checks).
	steppedCtx bool
	locale     string
	base       json.RawMessage                 // the active settings the view shows; nil: the four and high_risk_touch below
	services   []core.PermissionServicePreview // the connections a preview lists, with their actions
	// baseNow, when set, gives the active settings in place of base: what an earlier item of a set left.
	baseNow func() json.RawMessage
	// held, when set, holds a stepped-up change for it (the two-person rule).
	held *core.Approval
	// personal, when set, refuses a change without the request's own step-up in its context (core.WithStepUp) with
	// personal_connection, as policy.Store refuses a widening of the owner's personal connection without it.
	personal bool
}

func (f *fakePermissions) view() core.PermissionsView {
	base := f.base
	if f.baseNow != nil {
		base = f.baseNow()
	}
	if base == nil {
		base = json.RawMessage(`{"read":"allow","write":"allow","outward":"ask","high_risk":"ask","high_risk_touch":"each"}`)
	}
	return core.PermissionsView{Version: 3, ETag: `"v3"`, Settings: base,
		Shortcut: "trusted-writes", Steering: "off", Services: []core.PermissionService{}, Rules: []core.PermissionRule{}}
}

func (f *fakePermissions) Permissions(_ context.Context, _ core.WorkspaceID, cons []core.PermissionConnection, locale string) (core.PermissionsView, error) {
	f.cons, f.locale = cons, locale
	return f.view(), nil
}

func (f *fakePermissions) PutPermissions(ctx context.Context, _ core.WorkspaceID, _ core.PrincipalID, settings json.RawMessage,
	cons []core.PermissionConnection, ifMatch string, stepUp bool, locale string) (core.PermissionsView, error) {
	f.settings, f.cons, f.ifMatch, f.stepUp, f.locale = settings, cons, ifMatch, stepUp, locale
	f.steppedCtx = core.SteppedUp(ctx)
	if f.personal && !f.steppedCtx {
		return core.PermissionsView{}, kelso.New(problem.PersonalConnection, "the owner's widening needs their own step-up")
	}
	if !stepUp {
		return core.PermissionsView{}, kelso.New(problem.StepUpRequired, "loosening")
	}
	if f.held != nil {
		return core.PermissionsView{}, &core.HeldError{Approval: *f.held}
	}
	return f.view(), nil
}

func (f *fakePermissions) PreviewPermissions(_ context.Context, _ core.WorkspaceID, settings json.RawMessage,
	cons []core.PermissionConnection, locale string) (core.PermissionsPreview, error) {
	f.settings, f.cons, f.locale = settings, cons, locale
	return core.PermissionsPreview{Summary: "s", Shortcut: "full-access", Widening: true, WideningReasons: []string{"r"},
		Settings: settings, Categories: []core.PermissionCategory{}, Services: append([]core.PermissionServicePreview{}, f.services...)}, nil
}

func TestPermissionRoutes(t *testing.T) {
	fp := &fakePermissions{}
	w := newWorld(t, func(c *httpapi.Config) { c.Permissions = fp })
	var bound [32]byte
	w.authn.StepUp = func(_ core.Principal, h [32]byte, a core.StepUpAssertion) error {
		bound = h
		if a.ChallengeID == "" {
			return kelso.New(problem.StepUpRequired, "")
		}
		return nil
	}
	admin := w.principal(core.ScopeAdminPolicy)

	// admin:policy is needed.
	if r := w.send(w.principal(core.ScopeOpsRead), http.MethodGet, "/v1/admin/permissions", nil); r.code != http.StatusForbidden {
		t.Fatalf("without admin:policy: %d %s", r.code, r.body)
	}
	r := w.send(admin, http.MethodGet, "/v1/admin/permissions?locale=de", nil)
	var v gen.PermissionsView
	r.json(&v)
	if r.code != http.StatusOK || r.h.Get("ETag") != `"v3"` || v.Shortcut != "trusted-writes" || fp.locale != "de" {
		t.Fatalf("get: %d %v %s", r.code, r.h, r.body)
	}
	// The connections come with their ops, one entry per op.
	if len(fp.cons) != 1 || fp.cons[0].Connection.Label != "work-github" || len(fp.cons[0].Ops) == 0 {
		t.Fatalf("connections: %+v", fp.cons)
	}
	seen := map[string]bool{}
	for _, d := range fp.cons[0].Ops {
		if seen[d.Op.ID] {
			t.Fatalf("op %s twice", d.Op.ID)
		}
		seen[d.Op.ID] = true
	}

	// The body reaches the store as sent; a loosening without a step-up is refused.
	body := `{"shortcut": "full-access"}`
	r = w.send(admin, http.MethodPut, "/v1/admin/permissions", body, "If-Match", `"v3"`, "Accept-Language", "de-DE,en;q=0.5")
	if r.code != http.StatusUnauthorized || r.problem()["code"] != string(problem.StepUpRequired) || fp.stepUp || fp.steppedCtx ||
		string(fp.settings) != body || fp.ifMatch != `"v3"` || fp.locale != "de-DE" {
		t.Fatalf("put without step-up: %d %s (%+v)", r.code, r.body, fp)
	}
	// With a step-up, verified for this exact request: its body and If-Match.
	r = w.send(admin, http.MethodPut, "/v1/admin/permissions", body, "If-Match", `"v3"`, "Kelso-Step-Up", stepUpHeader())
	if r.code != http.StatusOK || !fp.stepUp || !fp.steppedCtx || r.h.Get("ETag") != `"v3"` {
		t.Fatalf("put with step-up: %d %s", r.code, r.body)
	}
	// Held for a second owner or admin (the two-person rule): 202 with the approval.
	fp.held = &core.Approval{ID: "apr_held", Op: core.OpPolicyActivate, Status: core.ApprovalPending}
	r = w.send(admin, http.MethodPut, "/v1/admin/permissions", body, "If-Match", `"v3"`, "Kelso-Step-Up", stepUpHeader())
	var held gen.Approval
	r.json(&held)
	if r.code != http.StatusAccepted || held.Id != "apr_held" {
		t.Fatalf("held put: %d %s", r.code, r.body)
	}
	fp.held = nil
	im := `"v3"`
	want, err := authn.StepUpRequestHash(core.StepUpRequest{Workspace: string(w.wsp), Method: http.MethodPut, Route: "/v1/admin/permissions",
		Params: map[string]string{}, Body: json.RawMessage(body), ExpectedVersion: &im})
	if err != nil || bound != want {
		t.Fatal("the step-up was verified for another request")
	}

	// Preview.
	r = w.send(admin, http.MethodPost, "/v1/admin/permissions/preview", body)
	var pv gen.PermissionsPreview
	r.json(&pv)
	if r.code != http.StatusOK || !pv.Widening || pv.Shortcut != "full-access" || string(fp.settings) != body {
		t.Fatalf("preview: %d %s", r.code, r.body)
	}
	// A body that isn't a settings object is refused before the store sees it.
	if r := w.send(admin, http.MethodPost, "/v1/admin/permissions/preview", `{"read": 1}`); r.code != http.StatusBadRequest {
		t.Fatalf("bad body: %d %s", r.code, r.body)
	}
}

// Without the port the routes answer internal, as every optional port does.
func TestPermissionRoutesUnavailable(t *testing.T) {
	w := newWorld(t)
	if r := w.send(w.principal(core.ScopeAdminPolicy), http.MethodGet, "/v1/admin/permissions", nil); r.code != http.StatusInternalServerError {
		t.Fatalf("%d %s", r.code, r.body)
	}
}
