package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi"
)

// workspaceAgents notes what it was asked to do.
type workspaceAgents struct {
	core.WorkspaceAgentAdmin
	did     []string
	request core.WorkspaceAgentRequest
}

func (a *workspaceAgents) CreateWorkspaceAgent(_ context.Context, _ core.Principal, r core.WorkspaceAgentRequest) (core.AgentLogin, error) {
	a.did, a.request = append(a.did, "make"), r
	return core.AgentLogin{RefreshTokens: map[string]string{"/v1": "first"}}, nil
}

func (a *workspaceAgents) SetWorkspaceAgentChoice(_ context.Context, _ core.Principal, _ core.AgentID, c core.ConnectionChoice) (core.WorkspaceAgent, error) {
	a.did, a.request = append(a.did, "choose"), core.WorkspaceAgentRequest{Choice: c}
	return core.WorkspaceAgent{}, nil
}

func (a *workspaceAgents) ResetWorkspaceAgentKey(context.Context, core.Principal, core.AgentID) (core.AgentKeyCode, error) {
	a.did = append(a.did, "reset")
	return core.AgentKeyCode{Code: "BCDF-GHJK", ExpiresAt: time.Now()}, nil
}

func (a *workspaceAgents) EndWorkspaceAgent(context.Context, core.Principal, core.AgentID) error {
	a.did = append(a.did, "end")
	return nil
}

// Each change of an agent of the workspace needs the right and a fresh confirmation, and does nothing without either. What is shown
// once stays in no cache.
func TestWorkspaceAgentRoutes(t *testing.T) {
	a := &workspaceAgents{}
	w, _ := appsWorld(t, func(c *httpapi.Config) { c.WorkspaceAgents = a })
	admin, member := w.principal(core.ScopeAdminUsers, core.ScopeAdminConnections), w.principal(core.ScopeOpsRead)
	const all = "/v1/admin/agents"
	one := all + "/agt_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	for _, c := range []struct {
		did, method, path string
		body              any
		want              int
		once              bool
	}{
		{"make", http.MethodPost, all, map[string]any{"name": "n", "jkt": "k", "connections": []string{"a"}, "may": map[string]any{"a": []string{"read"}}, "ttl": "48h", "ops": []string{"github.*"}}, http.StatusCreated, true},
		{"choose", http.MethodPut, one + "/connections", map[string]any{"every_shared": true}, http.StatusOK, false},
		{"reset", http.MethodPost, one + "/reset", nil, http.StatusCreated, true},
		{"end", http.MethodDelete, one, nil, http.StatusNoContent, false},
	} {
		a.did = nil
		if r := w.send(member, c.method, c.path, c.body, "Kelso-Step-Up", stepUpHeader()); r.code != http.StatusForbidden || len(a.did) != 0 {
			t.Errorf("%s as a member: %d %s, did %v", c.did, r.code, r.body, a.did)
		}
		if r := w.send(admin, c.method, c.path, c.body); r.code != http.StatusUnauthorized || r.problem()["code"] != string(problem.StepUpRequired) || len(a.did) != 0 {
			t.Errorf("%s without a step-up: %d %s, did %v", c.did, r.code, r.body, a.did)
		}
		r := w.send(admin, c.method, c.path, c.body, "Kelso-Step-Up", stepUpHeader())
		if r.code != c.want || strings.Join(a.did, " ") != c.did || c.once && r.h.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: %d %v %s, did %v", c.did, r.code, r.h, r.body, a.did)
		}
		switch q := a.request; c.did {
		case "make":
			if q.Name != "n" || q.JKT != "k" || len(q.Choice.Connections) != 1 || q.Choice.EveryShared || q.Login.TTL != 48*time.Hour ||
				len(q.Login.Ops) != 1 || len(q.Choice.May["a"]) != 1 || q.Login.May != nil || q.Login.Connections != nil {
				t.Errorf("asked for %+v", q)
			}
		case "choose":
			if !q.Choice.EveryShared || q.Choice.Connections != nil {
				t.Errorf("asked for %+v", q)
			}
		}
	}
}
