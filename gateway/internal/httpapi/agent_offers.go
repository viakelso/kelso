package httpapi

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Handing an agent over (05 Handing an agent over): its person's side over Config.Devices, the workspace's over Config.WorkspaceAgents.

func genAgentOffer(o core.AgentOffer) gen.AgentOffer {
	g := gen.AgentOffer{Id: o.ID, Agent: string(o.Agent), Name: displayLine(o.Name), By: string(o.By), EveryShared: o.EveryShared,
		Connections: make([]gen.OfferedConnection, 0, len(o.Given)), Scopes: o.Scopes, CreatedAt: o.CreatedAt, ExpiresAt: o.ExpiresAt}
	if o.RequiresNamedConnections {
		g.RequiresNamedConnections = &o.RequiresNamedConnections
	}
	if len(o.PolicyWarnings) > 0 {
		g.PolicyWarnings = &o.PolicyWarnings
	}
	if g.Scopes == nil {
		g.Scopes = []string{}
	}
	for _, c := range o.Given {
		g.Connections = append(g.Connections, gen.OfferedConnection{Id: string(c.ID), Label: displayLine(c.Label), Connector: c.Connector, May: genCategories(c.May)})
	}
	return g
}

func (s *Server) ownAgents(ctx context.Context) (core.DeviceAdmin, core.Principal, error) {
	if s.cfg.Devices == nil {
		return nil, core.Principal{}, unavailable("agent logins")
	}
	p, err := principal(ctx)
	return s.cfg.Devices, p, err
}

// OfferAgent offers one of the user's agents to the workspace (step-up: it is their consent).
func (s *Server) OfferAgent(ctx context.Context, req gen.OfferAgentRequestObject) (gen.OfferAgentResponseObject, error) {
	d, p, err := s.ownAgents(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	o, err := d.OfferAgent(ctx, p, core.AgentID(req.Agent), agentOfferRequest(*b))
	if err != nil {
		return nil, err
	}
	var out gen.OfferAgent201JSONResponse
	if o.Offer != nil {
		v := genAgentOffer(*o.Offer)
		out.Offer = &v
	}
	if o.Code != nil {
		info(ctx).header.Set("Cache-Control", "no-store")
		out.Key = &gen.AgentKeyCode{Code: o.Code.Code, ExpiresAt: o.Code.ExpiresAt}
	}
	return out, nil
}

// WithdrawAgentOffer takes an open offer back.
func (s *Server) WithdrawAgentOffer(ctx context.Context, req gen.WithdrawAgentOfferRequestObject) (gen.WithdrawAgentOfferResponseObject, error) {
	d, p, err := s.ownAgents(ctx)
	if err != nil {
		return nil, err
	}
	if err := d.WithdrawAgentOffer(ctx, p, core.AgentID(req.Agent)); err != nil {
		return nil, err
	}
	return gen.WithdrawAgentOffer204Response{}, nil
}

// ListAgentOffers lists the open ones for an owner or admin.
func (s *Server) ListAgentOffers(ctx context.Context, _ gen.ListAgentOffersRequestObject) (gen.ListAgentOffersResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	list, err := wa.ListAgentOffers(ctx, p)
	if err != nil {
		return nil, err
	}
	out := gen.ListAgentOffers200JSONResponse{Items: make([]gen.AgentOffer, 0, len(list))}
	for _, o := range list {
		out.Items = append(out.Items, genAgentOffer(o))
	}
	return out, nil
}

// AcceptAgentOffer makes an offered agent the workspace's and answers with the code for its new key.
func (s *Server) AcceptAgentOffer(ctx context.Context, req gen.AcceptAgentOfferRequestObject) (gen.AcceptAgentOfferResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if ctx, err = s.steppedUp(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	c, err := wa.AcceptAgentOffer(ctx, p, core.AgentID(req.Agent), core.AgentOfferAnswer{Offer: b.Offer, Name: str(b.Name)})
	if err != nil {
		return nil, err
	}
	info(ctx).header.Set("Cache-Control", "no-store")
	return gen.AcceptAgentOffer201JSONResponse{Code: c.Code, ExpiresAt: c.ExpiresAt}, nil
}

// DeclineAgentOffer leaves the agent with its person.
func (s *Server) DeclineAgentOffer(ctx context.Context, req gen.DeclineAgentOfferRequestObject) (gen.DeclineAgentOfferResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if err := wa.DeclineAgentOffer(ctx, p, core.AgentID(req.Agent), b.Offer); err != nil {
		return nil, err
	}
	return gen.DeclineAgentOffer204Response{}, nil
}

// SetWorkspaceAgentResponsible names another person to ask about one.
func (s *Server) SetWorkspaceAgentResponsible(ctx context.Context, req gen.SetWorkspaceAgentResponsibleRequestObject) (gen.SetWorkspaceAgentResponsibleResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	a, err := wa.SetAgentResponsible(ctx, p, core.AgentID(req.Agent), core.UserID(b.User))
	if err != nil {
		return nil, err
	}
	return gen.SetWorkspaceAgentResponsible200JSONResponse(genWorkspaceAgent(a)), nil
}

func agentOfferRequest(b gen.AgentOfferCreate) core.AgentOfferRequest {
	return core.AgentOfferRequest{Choice: choiceOf(b.Connections, b.EveryShared, b.May), Accept: b.Accept != nil && *b.Accept, Name: str(b.Name)}
}

// AgentOfferRequestOf decodes the body that a step-up over offering an agent confirms.
func AgentOfferRequestOf(body json.RawMessage) (core.AgentOfferRequest, error) {
	var b gen.AgentOfferCreate
	if json.Unmarshal(body, &b) != nil {
		return core.AgentOfferRequest{}, kelso.New(problem.InvalidInput, "body")
	}
	return agentOfferRequest(b), nil
}

// AgentOfferAnswerOf decodes the body that a step-up over accepting one confirms.
func AgentOfferAnswerOf(body json.RawMessage) (core.AgentOfferAnswer, error) {
	var b gen.AgentOfferAnswer
	if json.Unmarshal(body, &b) != nil {
		return core.AgentOfferAnswer{}, kelso.New(problem.InvalidInput, "body")
	}
	return core.AgentOfferAnswer{Offer: b.Offer, Name: str(b.Name)}, nil
}
