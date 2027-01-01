package httpapi_test

import (
	"context"
	"net/http"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// limitsAdmin is a DeviceAdmin that only knows limits: giving up read_only is what loosens them.
type limitsAdmin struct {
	core.DeviceAdmin
	now  core.LimitsOfAgent
	sets int
}

func (a *limitsAdmin) AgentLimits(context.Context, core.Principal, core.AgentID) (core.AgentLimits, error) {
	return core.AgentLimits{LimitsOfAgent: a.now, Version: "v1"}, nil
}

func (a *limitsAdmin) SetAgentLimits(_ context.Context, _ core.Principal, _ core.AgentID, version string, want core.LimitsOfAgent, stepped bool) (core.AgentLimits, error) {
	if version == "" {
		return core.AgentLimits{}, kelso.New(problem.InvalidInput, "")
	}
	if version != "v1" {
		return core.AgentLimits{}, kelso.New(problem.Conflict, "")
	}
	if a.now.ReadOnly && !want.ReadOnly && !stepped {
		return core.AgentLimits{}, kelso.New(problem.StepUpRequired, "")
	}
	a.now, a.sets = want, a.sets+1
	return core.AgentLimits{LimitsOfAgent: want, Version: "v2"}, nil
}

// A change names the state it was made from, takes no passkey when it only takes away, and says when it needs one. An empty list
// isn't read as every connection.
func TestAgentLimitsRoutes(t *testing.T) {
	a := &limitsAdmin{}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.Devices = a })
	user, path := w.principal(core.ScopeOpsRead), "/v1/agents/agt_aaaaaaaaaaaaaaaaaaaaaaaaaa/limits"
	r := w.send(user, http.MethodGet, path, nil)
	etag := r.h.Get("ETag")
	if r.code != http.StatusOK || etag != `"v1"` {
		t.Fatalf("%d %q %s", r.code, etag, r.body)
	}
	less := map[string]any{"connections": []string{"con_a"}, "may": map[string]any{"con_a": []string{"read"}}, "read_only": true}
	if r := w.send(user, http.MethodPut, path, less); r.code != http.StatusBadRequest || a.sets != 0 {
		t.Errorf("without the state it was made from: %d %s", r.code, r.body)
	}
	if r := w.send(user, http.MethodPut, path, less, "If-Match", `"v0"`); r.code != http.StatusConflict || a.sets != 0 {
		t.Errorf("from an older state: %d %s", r.code, r.body)
	}
	if r := w.send(user, http.MethodPut, path, less, "If-Match", etag); r.code != http.StatusOK || r.h.Get("ETag") != `"v2"` || a.sets != 1 ||
		!a.now.ReadOnly || len(a.now.May["con_a"]) != 1 {
		t.Errorf("less, without a passkey: %d %s, %+v", r.code, r.body, a.now)
	}
	more := map[string]any{"connections": []string{}, "read_only": false}
	if r := w.send(user, http.MethodPut, path, more, "If-Match", etag); r.code != http.StatusUnauthorized ||
		r.problem()["code"] != string(problem.StepUpRequired) || a.sets != 1 {
		t.Errorf("more, without a passkey: %d %s", r.code, r.body)
	}
	if r := w.send(user, http.MethodPut, path, more, "If-Match", etag, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusOK || a.sets != 2 {
		t.Errorf("more, with a passkey: %d %s", r.code, r.body)
	}
	if a.now.Connections == nil {
		t.Error("an empty list became every connection")
	}
}
