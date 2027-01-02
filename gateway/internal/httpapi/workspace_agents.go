package httpapi

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// The agents of the workspace (05 Agents of the workspace), over Config.WorkspaceAgents. What gives one more is confirmed.

func (s *Server) workspaceAgents(ctx context.Context) (core.WorkspaceAgentAdmin, core.Principal, error) {
	if s.cfg.WorkspaceAgents == nil {
		return nil, core.Principal{}, unavailable("agents of the workspace")
	}
	p, err := principal(ctx)
	return s.cfg.WorkspaceAgents, p, err
}

func genWorkspaceAgent(a core.WorkspaceAgent) gen.WorkspaceAgent {
	g := gen.WorkspaceAgent{Id: string(a.ID), Name: displayLine(a.Name), CreatedAt: a.CreatedAt, Responsible: nonEmpty(string(a.Responsible)),
		EveryShared: a.EveryShared, Connections: make([]gen.GivenConnection, 0, len(a.Given)), Scopes: a.Scopes,
		LastUsedAt: a.LastUsedAt, LastAddress: nonEmpty(displayLine(a.LastAddress))}
	if g.Scopes == nil {
		g.Scopes = []string{}
	}
	for _, c := range a.Given {
		g.Connections = append(g.Connections, gen.GivenConnection{Id: string(c.ID), Label: displayLine(c.Label), Connector: c.Connector, May: genCategories(c.May), Usable: c.Usable})
	}
	if a.EveryShared && len(a.LeftOut) > 0 { // of the chosen ones each says itself whether it is usable
		out := make([]gen.GivenConnection, 0, len(a.LeftOut))
		for _, c := range a.LeftOut {
			out = append(out, gen.GivenConnection{Id: string(c.ID), Label: displayLine(c.Label), Connector: c.Connector})
		}
		g.LeftOut = &out
	}
	g.ResponsibleName, g.ResponsibleInactive = nonEmpty(displayLine(a.ResponsibleName)), trueOrNil(a.ResponsibleInactive)
	if a.AwaitsKey {
		g.AwaitsKey = &a.AwaitsKey
	}
	if a.Stopped {
		g.Stopped = &a.Stopped
	}
	if a.Drafts > 0 {
		g.Drafts = &a.Drafts
	}
	if a.Access != nil {
		e := accessEnd(*a.Access)
		g.Access = &e
	}
	return g
}

func genCategories(may []string) *[]gen.ActionCategory {
	if may == nil {
		return nil
	}
	out := make([]gen.ActionCategory, 0, len(may))
	for _, m := range may {
		out = append(out, gen.ActionCategory(m))
	}
	return &out
}

// ListWorkspaceAgents lists them for an owner or admin.
func (s *Server) ListWorkspaceAgents(ctx context.Context, _ gen.ListWorkspaceAgentsRequestObject) (gen.ListWorkspaceAgentsResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	list, err := wa.ListWorkspaceAgents(ctx, p)
	if err != nil {
		return nil, err
	}
	out := gen.ListWorkspaceAgents200JSONResponse{Items: make([]gen.WorkspaceAgent, 0, len(list))}
	for _, a := range list {
		out.Items = append(out.Items, genWorkspaceAgent(a))
	}
	return out, nil
}

// CreateWorkspaceAgent makes one and answers with its login, once.
func (s *Server) CreateWorkspaceAgent(ctx context.Context, req gen.CreateWorkspaceAgentRequestObject) (gen.CreateWorkspaceAgentResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	r, err := workspaceAgentRequest(*b)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	l, err := wa.CreateWorkspaceAgent(ctx, p, r)
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.CreateWorkspaceAgent201JSONResponse(genAgentLogin(l)), nil
}

// SetWorkspaceAgentConnections replaces what one was given (step-up for anything more than it has).
func (s *Server) SetWorkspaceAgentConnections(ctx context.Context, req gen.SetWorkspaceAgentConnectionsRequestObject) (gen.SetWorkspaceAgentConnectionsResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	ctx, stepped, err := s.stepUpGiven(ctx, p, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	a, err := wa.SetWorkspaceAgentChoice(ctx, p, core.AgentID(req.Agent), choiceOf(b.Connections, b.EveryShared, b.May), stepped)
	if err != nil {
		return nil, err
	}
	return gen.SetWorkspaceAgentConnections200JSONResponse(genWorkspaceAgent(a)), nil
}

// ResetWorkspaceAgentKey takes its key away and answers with the code for a new one.
func (s *Server) ResetWorkspaceAgentKey(ctx context.Context, req gen.ResetWorkspaceAgentKeyRequestObject) (gen.ResetWorkspaceAgentKeyResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	c, err := wa.ResetWorkspaceAgentKey(ctx, p, core.AgentID(req.Agent))
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.ResetWorkspaceAgentKey201JSONResponse{Code: c.Code, ExpiresAt: c.ExpiresAt}, nil
}

// EndWorkspaceAgent ends one for good.
func (s *Server) EndWorkspaceAgent(ctx context.Context, req gen.EndWorkspaceAgentRequestObject) (gen.EndWorkspaceAgentResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	if err := wa.EndWorkspaceAgent(ctx, p, core.AgentID(req.Agent)); err != nil {
		return nil, err
	}
	return gen.EndWorkspaceAgent204Response{}, nil
}

func choiceOf(connections *[]string, every *bool, may *gen.ConnectionRights) core.ConnectionChoice {
	c := core.ConnectionChoice{EveryShared: every != nil && *every, May: mayOf(may)}
	if connections != nil {
		c.Connections = *connections
	}
	return c
}

func workspaceAgentRequest(b gen.WorkspaceAgentCreate) (core.WorkspaceAgentRequest, error) {
	login := gen.CreateAgentLoginJSONRequestBody{Ttl: b.Ttl, UntilEnded: b.UntilEnded, Ops: b.Ops, Scopes: b.Scopes}
	if b.Resources != nil {
		rs := make([]gen.CreateAgentLoginJSONBodyResources, 0, len(*b.Resources))
		for _, r := range *b.Resources {
			rs = append(rs, gen.CreateAgentLoginJSONBodyResources(r))
		}
		login.Resources = &rs
	}
	lr, err := agentLoginRequest(login)
	return core.WorkspaceAgentRequest{Name: b.Name, JKT: b.Jkt, Choice: choiceOf(b.Connections, b.EveryShared, b.May), Login: lr}, err
}

// WorkspaceAgentActOf decodes what a step-up over one of these routes confirms.
func WorkspaceAgentActOf(route string, body json.RawMessage) (act core.WorkspaceAgentAct, r core.WorkspaceAgentRequest, err error) {
	errBody := kelso.New(problem.InvalidInput, "body")
	switch route {
	case "POST /v1/admin/agents":
		var b gen.WorkspaceAgentCreate
		if json.Unmarshal(body, &b) != nil {
			return 0, r, errBody
		}
		r, err = workspaceAgentRequest(b)
		return core.MakeWorkspaceAgent, r, err
	case "PUT /v1/admin/agents/{agent}/connections":
		var b gen.WorkspaceAgentChoice
		if json.Unmarshal(body, &b) != nil {
			return 0, r, errBody
		}
		r.Choice = choiceOf(b.Connections, b.EveryShared, b.May)
		return core.ChooseForWorkspaceAgent, r, nil
	case "POST /v1/admin/agents/{agent}/reset":
		return core.ResetWorkspaceAgent, r, nil
	}
	return 0, r, kelso.New(problem.InvalidInput, "route")
}
