package httpapi_test

import (
	"context"
	"net/http"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// limitRule is the two-person rule, on or off.
type limitRule struct{ holding bool }

func (r *limitRule) Holds(context.Context, *store.Queries, core.WorkspaceID) (bool, error) {
	return r.holding, nil
}

func (*limitRule) HoldFor(_ context.Context, p core.Principal, op string, bind map[string]string, _ string, _ []string) (core.Approval, error) {
	return core.Approval{ID: "apr_limits", Workspace: p.Workspace, Op: op, Bind: bind, Requester: p.Chain, Status: core.ApprovalPending}, nil
}

// A workspace's limits on accesses: a shorter time goes ahead, a longer one needs step-up, and a change decided against other
// limits, or one that leaves a limit out, changes nothing.
func TestAccessLimitsRoutes(t *testing.T) {
	rule := &limitRule{}
	var limiter tokens.AccessLimiter
	tw := newTeamWorld(t, func(c *httpapi.Config) { c.AccessLimits = &limiter })
	st, err := store.Open(context.Background(), tw.db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	limiter = *tokens.NewAccessLimiter(st, &fakes.AuditLog{}, time.Now).Under(rule)
	const route = "/v1/admin/settings/access-limits"
	admin := tw.user(tw.owner, core.ScopeAdminPolicy)
	get := func() (v gen.AccessLimitsView, etag string) {
		t.Helper()
		r := tw.send(admin, http.MethodGet, route, nil)
		if r.code != http.StatusOK {
			t.Fatalf("get: %d %s", r.code, r.body)
		}
		r.json(&v)
		return v, r.h.Get("ETag")
	}
	other := tw.user(tw.owner, core.ScopeAdminUsers)
	for method, path := range map[string]string{http.MethodGet: route, http.MethodPut: route, http.MethodPost: route + "/preview"} {
		if r := tw.send(other, method, path, `{"idle_max_s":0,"age_max_s":0}`, "If-Match", `"0-0"`); r.code != http.StatusForbidden {
			t.Errorf("%s %s without admin:policy: %d", method, path, r.code)
		}
	}
	v, none := get()
	if *v.Workspace.IdleMaxS != 0 || *v.Workspace.AgeMaxS != 0 || v.Operator.IdleDefaultS != 30*86400 {
		t.Fatalf("at first: %+v", v)
	}
	short := `{"idle_max_s":864000,"age_max_s":7776000}`
	r := tw.send(admin, http.MethodPost, route+"/preview", short)
	var pv gen.AccessLimitsPreview
	r.json(&pv)
	if r.code != http.StatusOK || pv.Loosens || pv.Own == nil || pv.Others == nil {
		t.Fatalf("preview: %d %s", r.code, r.body)
	}
	if v, etag := get(); etag != none {
		t.Fatalf("a preview stored something: %+v", v)
	}
	if r := tw.send(admin, http.MethodPut, route, short, "If-Match", none); r.code != http.StatusOK {
		t.Fatalf("shorter: %d %s", r.code, r.body)
	}
	_, now := get()
	for name, c := range map[string]struct {
		body, etag, code string
		stepped          bool
	}{
		"longer without a step-up": {`{"idle_max_s":864000,"age_max_s":0}`, now, "step_up_required", false},
		"decided on other limits":  {`{"idle_max_s":864000,"age_max_s":0}`, none, "conflict", true},
		"without If-Match":         {`{"idle_max_s":864000,"age_max_s":0}`, "", "invalid_input", true},
		"one left out":             {`{"idle_max_s":864000}`, now, "invalid_input", true},
		"less than a day":          {`{"idle_max_s":3600,"age_max_s":7776000}`, now, "invalid_input", true},
	} {
		var h []string
		if c.etag != "" {
			h = append(h, "If-Match", c.etag)
		}
		if c.stepped {
			h = append(h, "Kelso-Step-Up", stepUpHeader())
		}
		if r := tw.send(admin, http.MethodPut, route, c.body, h...); r.problem()["code"] != c.code {
			t.Errorf("%s: %d %s, want %s", name, r.code, r.body, c.code)
		}
		if _, etag := get(); etag != now {
			t.Fatalf("%s changed the limits", name)
		}
	}
	rule.holding = true
	r = tw.send(admin, http.MethodPut, route, `{"idle_max_s":0,"age_max_s":0}`, "If-Match", now, "Kelso-Step-Up", stepUpHeader())
	var held gen.Approval
	r.json(&held)
	if _, etag := get(); r.code != http.StatusAccepted || held.Op != core.OpSettingsAccess || etag != now {
		t.Fatalf("under the two-person rule: %d %s, limits %s", r.code, r.body, etag)
	}
	rule.holding = false
	if r := tw.send(admin, http.MethodPut, route, `{"idle_max_s":0,"age_max_s":0}`, "If-Match", now, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK {
		t.Fatalf("none again: %d %s", r.code, r.body)
	}
	if _, etag := get(); etag != none {
		t.Errorf("still limited: %s", etag)
	}
}
