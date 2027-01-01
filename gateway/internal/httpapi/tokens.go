package httpapi

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// pageOf reads the common limit and cursor parameters.
func pageOf(limit *int, cursor *string) core.TokenPage {
	p := core.TokenPage{Cursor: str(cursor)}
	if limit != nil {
		p.Limit = *limit
	}
	return p
}

// nextOf renders a next cursor: complete when there is none.
func nextOf(next string) (*string, bool) {
	if next == "" {
		return nil, true
	}
	return &next, false
}

// ListTokenFamilies lists the token families the caller may see (its own, or all for an admin).
func (s *Server) ListTokenFamilies(ctx context.Context, req gen.ListTokenFamiliesRequestObject) (gen.ListTokenFamiliesResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	list, next, err := s.cfg.TokenAdmin.ListFamilies(ctx, p, pageOf(req.Params.Limit, req.Params.Cursor))
	if err != nil {
		return nil, err
	}
	out := gen.TokenFamilyPage{Items: make([]gen.TokenFamily, 0, len(list))}
	out.Next, out.Complete = nextOf(next)
	for _, f := range list {
		g := gen.TokenFamily{Id: string(f.ID), Principal: string(f.Principal), Parent: nonEmpty(string(f.Parent)),
			Level: gen.Level(f.Level), Scopes: f.Scopes, Session: nonEmpty(string(f.Session)),
			ClientId: nonEmpty(f.ClientID), CreatedAt: f.CreatedAt, ExpiresAt: timeOrNil(f.ExpiresAt), RevokedAt: f.RevokedAt}
		if g.Scopes == nil {
			g.Scopes = []string{}
		}
		dpop := f.DPoP
		g.Dpop = &dpop
		c, err := into[gen.JSONObject](f.Constraints)
		if err != nil {
			return nil, err
		}
		if f.Reach != core.ReachAll || f.LimitsUnreadable { // an empty list for "none", as a missing one says "no limit"
			c["connections"] = append([]string{}, slices.DeleteFunc(slices.Clone(f.Constraints.Connections), func(id string) bool { return id == core.NoConnection })...)
		}
		g.Constraints, g.Reach = &c, gen.LoginReach(f.Reach)
		if f.LimitsUnreadable {
			g.LimitsUnreadable = &f.LimitsUnreadable
		}
		if len(f.Follows) > 0 {
			n := namedRefs(f.Follows)
			g.Follows = &n
		}
		out.Items = append(out.Items, g)
	}
	return gen.ListTokenFamilies200JSONResponse(out), nil
}

// RevokeTokenFamily revokes a family and its descendants.
func (s *Server) RevokeTokenFamily(ctx context.Context, req gen.RevokeTokenFamilyRequestObject) (gen.RevokeTokenFamilyResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.TokenAdmin.RevokeFamilyAs(ctx, p, core.FamilyID(req.Family)); err != nil {
		return nil, err
	}
	return gen.RevokeTokenFamily204Response{}, nil
}

func genAgent(a core.AgentRecord) gen.Agent {
	return gen.Agent{Id: string(a.ID), Name: a.Name, Parent: string(a.Parent), Jkt: a.JKT, CreatedAt: a.CreatedAt}
}

// ListAgents lists the caller's registered agents.
func (s *Server) ListAgents(ctx context.Context, req gen.ListAgentsRequestObject) (gen.ListAgentsResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	list, next, err := s.cfg.TokenAdmin.ListAgents(ctx, p, pageOf(req.Params.Limit, req.Params.Cursor))
	if err != nil {
		return nil, err
	}
	out := gen.AgentPage{Items: make([]gen.Agent, 0, len(list))}
	out.Next, out.Complete = nextOf(next)
	for _, a := range list {
		out.Items = append(out.Items, genAgent(a))
	}
	return gen.ListAgents200JSONResponse(out), nil
}

// CreateAgent registers an agent key under the caller.
func (s *Server) CreateAgent(ctx context.Context, req gen.CreateAgentRequestObject) (gen.CreateAgentResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	var bundles []string
	if b.Bundles != nil {
		bundles = *b.Bundles
	}
	a, err := s.cfg.TokenAdmin.CreateAgent(ctx, p, b.Name, b.Jkt, bundles...)
	if err != nil {
		return nil, err
	}
	return gen.CreateAgent201JSONResponse(genAgent(a)), nil
}

// DeleteAgent removes an agent and revokes its tokens.
func (s *Server) DeleteAgent(ctx context.Context, req gen.DeleteAgentRequestObject) (gen.DeleteAgentResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.TokenAdmin.DeleteAgent(ctx, p, core.AgentID(req.Agent)); err != nil {
		return nil, err
	}
	return gen.DeleteAgent204Response{}, nil
}

func genSession(w core.WorkSession) gen.WorkSession {
	return gen.WorkSession{Id: string(w.ID), Taint: gen.Taint(w.Taint), ConfMax: gen.ConfLabel(w.ConfMax),
		CreatedAt: optTime(w.CreatedAt), ExpiresAt: w.ExpiresAt, ClosedAt: w.ClosedAt}
}

// CreateSession opens a work session.
func (s *Server) CreateSession(ctx context.Context, req gen.CreateSessionRequestObject) (gen.CreateSessionResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	var sr core.SessionRequest
	if b := req.Body; b != nil {
		if b.Taint != nil {
			sr.Taint = core.Taint(*b.Taint)
		}
		if b.Ttl != nil {
			d, err := time.ParseDuration(*b.Ttl)
			if err != nil || d <= 0 {
				return nil, kelso.New(problem.InvalidInput, "ttl")
			}
			sr.TTL = d
		}
	}
	w, err := s.cfg.TokenAdmin.CreateSession(ctx, p, sr)
	if err != nil {
		return nil, err
	}
	return gen.CreateSession201JSONResponse(genSession(w)), nil
}

// GetSession reads a work session.
func (s *Server) GetSession(ctx context.Context, req gen.GetSessionRequestObject) (gen.GetSessionResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	w, err := s.cfg.TokenAdmin.GetSession(ctx, p, core.SessionID(req.Session))
	if err != nil {
		return nil, err
	}
	return gen.GetSession200JSONResponse(genSession(w)), nil
}

// CloseSession closes a work session.
func (s *Server) CloseSession(ctx context.Context, req gen.CloseSessionRequestObject) (gen.CloseSessionResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	if err := s.cfg.TokenAdmin.CloseSession(ctx, p, core.SessionID(req.Session)); err != nil {
		return nil, err
	}
	return gen.CloseSession204Response{}, nil
}
