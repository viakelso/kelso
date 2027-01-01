package httpapi

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// PreviewAgentRules names the rules about roles that also hold for agents of the workspace, and those that open nothing for them: on the
// connections one is to get, or for each that the workspace has, where a member list lets it in.
func (s *Server) PreviewAgentRules(ctx context.Context, req gen.PreviewAgentRulesRequestObject) (gen.PreviewAgentRulesResponseObject, error) {
	wa, p, err := s.workspaceAgents(ctx)
	if err != nil {
		return nil, err
	}
	b, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	if s.cfg.Connections == nil {
		return nil, kelso.New(problem.Internal, "connections are not available in this build")
	}
	every := b.EveryShared != nil && *b.EveryShared
	if b.Connections != nil && every {
		return nil, kelso.New(problem.InvalidInput, "connections: name some or choose every shared one, not both")
	}
	agents, err := wa.ListWorkspaceAgents(ctx, p) // it also checks that the caller may have such agents
	if err != nil {
		return nil, err
	}
	all, err := s.cfg.Connections(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	var shared []core.ConnectionRef
	for _, c := range all {
		if c.Ref.Scope == "shared" {
			shared = append(shared, c.Ref)
		}
	}
	type reach struct {
		agent string // empty: one that is to be made
		cons  []core.ConnectionRef
	}
	var reaches []reach
	switch {
	case every:
		reaches = []reach{{cons: shared}}
	case b.Connections != nil:
		r := reach{}
		for _, name := range *b.Connections {
			i := slices.IndexFunc(shared, func(c core.ConnectionRef) bool { return string(c.ID) == name || c.Label == name })
			if i < 0 { // the same words for a personal one: nobody learns from here that it exists
				return nil, kelso.New(problem.InvalidInput, "connections: one of them is no shared connection of this workspace")
			}
			r.cons = append(r.cons, shared[i])
		}
		reaches = []reach{r}
	default:
		for _, a := range agents {
			reaches = append(reaches, reach{agent: displayLine(a.Name), cons: slices.DeleteFunc(slices.Clone(shared), func(c core.ConnectionRef) bool {
				return slices.ContainsFunc(a.LeftOut, func(g core.GivenConnection) bool { return g.ID == c.ID }) ||
					!a.EveryShared && !slices.ContainsFunc(a.Given, func(g core.GivenConnection) bool { return g.ID == c.ID })
			})})
		}
	}
	// Once for all of them: a draft is parsed for each question.
	asked := slices.DeleteFunc(shared, func(c core.ConnectionRef) bool {
		return !slices.ContainsFunc(reaches, func(r reach) bool { return hasConnection(r.cons, c.ID) })
	})
	rules, err := s.cfg.PolicyStore.RoleRules(ctx, p.Workspace, str(b.Source), asked)
	if err != nil {
		return nil, err
	}
	out := gen.PreviewAgentRules200JSONResponse{Rules: make([]gen.AgentRule, 0, len(rules))}
	for _, r := range rules {
		g := gen.AgentRule{Rule: r.Rule, Outcome: r.Outcome, Data: r.Data, Connections: []string{}, Agents: []string{}}
		for _, c := range asked {
			if slices.Contains(r.Connections, c.ID) {
				g.Connections = append(g.Connections, c.Label)
			}
		}
		for _, re := range reaches {
			if re.agent != "" && slices.ContainsFunc(r.Connections, func(id core.ConnectionID) bool { return hasConnection(re.cons, id) }) {
				g.Agents = append(g.Agents, re.agent)
			}
		}
		out.Rules = append(out.Rules, g)
	}
	if b.HandoverFrom != nil || b.HandoverAgent != nil {
		if b.HandoverFrom == nil || b.HandoverAgent == nil || core.PrincipalID(str(b.HandoverFrom)).Kind() != ids.KindUser ||
			core.PrincipalID(str(b.HandoverAgent)).Kind() != ids.KindAgent || str(b.Source) != "" {
			return nil, kelso.New(problem.InvalidInput, "handover: name the person and agent, using the active policy")
		}
		warnings, err := s.cfg.PolicyStore.HandoverWarnings(ctx, p.Workspace, *b.HandoverFrom, *b.HandoverAgent, asked)
		if err != nil {
			return nil, err
		}
		if len(warnings) > 0 {
			out.HandoverWarnings = &warnings
		}
	}
	return out, nil
}

func hasConnection(cons []core.ConnectionRef, id core.ConnectionID) bool {
	return slices.ContainsFunc(cons, func(c core.ConnectionRef) bool { return c.ID == id })
}
