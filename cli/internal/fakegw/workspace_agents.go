package fakegw

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// The agents of the workspace. A change takes a step-up over exactly the request, unless it only takes away.

const workspaceAgentRoute = "/v1/admin/agents/{agent}"

// agentChange checks the step-up of a change and notes it; what it says is false when the change is refused.
func (g *Gateway) agentChange(h *gen.StepUpHeader, method, route, agent string, body any) bool {
	req := kelso.StepUpRequest{Method: method, Route: route}
	raw := []byte("")
	if agent != "" {
		req.Params = map[string]string{"agent": agent}
	}
	if body != nil {
		raw, _ = json.Marshal(body)
		_ = json.Unmarshal(raw, &req.Body)
	}
	if !g.stepped(h, true, req) {
		return false
	}
	g.noteAgent(method, route, agent, raw)
	return true
}

func (g *Gateway) noteAgent(method, route, agent string, raw []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Team.AgentsDid = append(g.Team.AgentsDid, fmt.Sprintf("%s %s %s %s", method, route, agent, raw))
}

// ListWorkspaceAgents answers TeamState.Agents.
func (g *Gateway) ListWorkspaceAgents(context.Context, gen.ListWorkspaceAgentsRequestObject) (gen.ListWorkspaceAgentsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListWorkspaceAgents200JSONResponse{Items: append([]gen.WorkspaceAgent{}, g.Team.Agents...)}, nil
}

// PreviewAgentRules answers TeamState.AgentRules.
func (g *Gateway) PreviewAgentRules(context.Context, gen.PreviewAgentRulesRequestObject) (gen.PreviewAgentRulesResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.PreviewAgentRules200JSONResponse{Rules: append([]gen.AgentRule{}, g.Team.AgentRules...)}, nil
}

// CreateWorkspaceAgent makes one with its login.
func (g *Gateway) CreateWorkspaceAgent(_ context.Context, req gen.CreateWorkspaceAgentRequestObject) (gen.CreateWorkspaceAgentResponseObject, error) {
	if slices.ContainsFunc(g.Team.Agents, func(a gen.WorkspaceAgent) bool { return a.Name == req.Body.Name }) {
		return gen.CreateWorkspaceAgentdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("conflict", 409, ""), StatusCode: 409}, nil
	}
	if !g.agentChange(req.Params.KelsoStepUp, "POST", "/v1/admin/agents", "", req.Body) {
		return gen.CreateWorkspaceAgentdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	_, refresh := g.issue(req.Body.Jkt, kelso.ResourceAPI, fmt.Sprintf("fam_%d", g.n))
	made := gen.WorkspaceAgent{Id: "agt_wwwwwwwwwwwwwwwwwwwwwwwwww", Name: req.Body.Name, Connections: []gen.GivenConnection{}, Scopes: []string{}}
	for _, c := range g.Connections {
		if req.Body.Connections != nil && slices.Contains(*req.Body.Connections, c.Id) {
			made.Connections = append(made.Connections, gen.GivenConnection{Id: c.Id, Label: c.Label, Usable: !slices.Contains(g.Team.LeavesOut, c.Id)})
		}
	}
	if req.Body.EveryShared != nil {
		made.EveryShared, made.LeftOut = true, g.leftOut()
	}
	g.Team.Agents = append(g.Team.Agents, made)
	return gen.CreateWorkspaceAgent201JSONResponse{Agent: gen.Agent{Id: "agt_wwwwwwwwwwwwwwwwwwwwwwwwww", Name: req.Body.Name, Jkt: req.Body.Jkt},
		Scopes: []string{"ops:read"}, RefreshTokens: map[string]string{kelso.ResourceAPI: refresh}}, nil
}

// SetWorkspaceAgentConnections answers with what it was asked to give.
func (g *Gateway) SetWorkspaceAgentConnections(_ context.Context, req gen.SetWorkspaceAgentConnectionsRequestObject) (gen.SetWorkspaceAgentConnectionsResponseObject, error) {
	g.mu.Lock()
	had := slices.Clone(g.Team.Agents)
	g.mu.Unlock()
	i := slices.IndexFunc(had, func(a gen.WorkspaceAgent) bool { return a.Id == req.Agent })
	if i >= 0 && had[i].EveryShared && req.Body.EveryShared == nil { // only takes away
		raw, _ := json.Marshal(req.Body)
		g.noteAgent("PUT", workspaceAgentRoute+"/connections", req.Agent, raw)
	} else if !g.agentChange(req.Params.KelsoStepUp, "PUT", workspaceAgentRoute+"/connections", req.Agent, req.Body) {
		return gen.SetWorkspaceAgentConnectionsdefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	out := gen.SetWorkspaceAgentConnections200JSONResponse{Id: req.Agent, EveryShared: req.Body.EveryShared != nil, Connections: []gen.GivenConnection{}, Scopes: []string{}}
	if req.Body.Connections != nil {
		for _, c := range *req.Body.Connections {
			out.Connections = append(out.Connections, gen.GivenConnection{Id: "con_" + c, Label: c, Connector: "x", Usable: true})
		}
	}
	if out.EveryShared {
		out.LeftOut = g.leftOut()
	}
	return out, nil
}

// leftOut are the connections of TeamState.LeavesOut, as an agent with every shared one has them.
func (g *Gateway) leftOut() *[]gen.GivenConnection {
	var out []gen.GivenConnection
	for _, c := range g.Connections {
		if slices.Contains(g.Team.LeavesOut, c.Id) {
			out = append(out, gen.GivenConnection{Id: c.Id, Label: c.Label})
		}
	}
	if out == nil {
		return nil
	}
	return &out
}

// ResetWorkspaceAgentKey answers with a code.
func (g *Gateway) ResetWorkspaceAgentKey(_ context.Context, req gen.ResetWorkspaceAgentKeyRequestObject) (gen.ResetWorkspaceAgentKeyResponseObject, error) {
	if !g.agentChange(req.Params.KelsoStepUp, "POST", workspaceAgentRoute+"/reset", req.Agent, nil) {
		return gen.ResetWorkspaceAgentKeydefaultApplicationProblemPlusJSONResponse{Body: teamProblem("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	return gen.ResetWorkspaceAgentKey201JSONResponse{Code: "BCDF-GHJK", ExpiresAt: g.now()}, nil
}

// EndWorkspaceAgent ends one.
func (g *Gateway) EndWorkspaceAgent(_ context.Context, req gen.EndWorkspaceAgentRequestObject) (gen.EndWorkspaceAgentResponseObject, error) {
	g.noteAgent("DELETE", workspaceAgentRoute, req.Agent, nil)
	return gen.EndWorkspaceAgent204Response{}, nil
}
