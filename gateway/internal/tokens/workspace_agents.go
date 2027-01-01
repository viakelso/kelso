package tokens

import (
	"context"
	"errors"
	"maps"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

var (
	errManagedHasNone = kelso.New(problem.Conflict, "an app manages this workspace, and only its people's agents work there")
	errNoChoice       = kelso.New(problem.InvalidInput, "connections: name at least one shared connection, or choose every shared one")
	errNotByID        = kelso.New(problem.InvalidInput, "connections: a change names each connection by its id (con_…), not by its name; "+
		"GET /v1/connections/{name} shows it")
	errBothChoices = kelso.New(problem.InvalidInput, "connections: name some or choose every shared one, not both")
)

// workspaceAgentRights are what somebody needs to have agents of the workspace.
var workspaceAgentRights = []string{core.ScopeAdminUsers, core.ScopeAdminConnections}

// mayRunAgents admits whoever may have agents of the workspace: an owner or admin, on the web or after kelso login --admin. Both
// rights count, because such an agent is a member of the team and is given connections.
func mayRunAgents(p core.Principal) error {
	if _, err := accountUser(p); err != nil {
		return err
	}
	for _, s := range workspaceAgentRights {
		if !p.HasScope(s) {
			return kelso.New(problem.InsufficientScope, s)
		}
	}
	return nil
}

// workspaceAgentOf reads an active agent of the workspace. A person's is not found, and neither is a helper: it ends with the agent
// that registered it.
func workspaceAgentOf(ctx context.Context, q *store.Queries, p core.Principal, agent core.AgentID) (store.Agent, error) {
	if err := mayRunAgents(p); err != nil {
		return store.Agent{}, err
	}
	if ids.Check(ids.PrefixAgent, string(agent)) != nil {
		return store.Agent{}, errNotFound("agent")
	}
	a, err := q.GetAgent(ctx, string(p.Workspace), string(agent))
	switch {
	case store.IsNotFound(err), err == nil && (a.OwnerUserID != nil || a.ParentID != string(p.Workspace) || a.Status != "active"):
		return store.Agent{}, errNotFound("agent")
	case err != nil:
		return store.Agent{}, kelso.Wrap(problem.Internal, err, "")
	}
	return a, nil
}

// chosen resolves a choice to shared connections, by id with what the agent may do on each (nil: no limit of its own). It is nil for
// every one.
func chosen(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, c core.ConnectionChoice) (map[string][]string, error) {
	switch {
	case c.EveryShared && (len(c.Connections) > 0 || len(c.May) > 0):
		return nil, errBothChoices
	case c.EveryShared:
		return nil, nil
	case len(c.Connections) == 0:
		return nil, errNoChoice
	}
	if err := checkConnections(c.Connections); err != nil {
		return nil, kelso.New(problem.InvalidInput, err.Error())
	}
	// A name may lead to another connection by the time the confirmation is given.
	for _, ref := range slices.AppendSeq(slices.Clone(c.Connections), maps.Keys(c.May)) {
		if ids.Check(ids.PrefixConnection, ref) != nil {
			return nil, errNotByID
		}
	}
	rows, err := q.SharedConnectionsOf(ctx, string(wsp), c.Connections)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out, idOf := map[string][]string{}, map[string]string{}
	for _, ref := range c.Connections {
		i := slices.IndexFunc(rows, func(r store.SharedConnectionsOfRow) bool { return r.ID == ref })
		if i < 0 { // the same words for a personal one: nobody learns from here that it exists
			return nil, kelso.New(problem.InvalidInput, "connections: one of them is no shared connection of this workspace")
		}
		out[ref], idOf[ref] = nil, ref
	}
	may, err := mayByID(c.May, idOf)
	if err != nil {
		var le limitError
		if errors.As(err, &le) {
			return nil, kelso.New(problem.InvalidInput, le.Error())
		}
		return nil, err
	}
	maps.Copy(out, may)
	return out, nil
}

// give stores what chosen resolved.
func give(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, agent string, given map[string][]string) error {
	for _, con := range slices.Sorted(maps.Keys(given)) {
		if err := q.AddAgentConnection(ctx, string(wsp), agent, con, given[con]); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
	}
	return nil
}

// WorkspaceAgentStepUpDetails says what an owner or admin confirms about an agent of the workspace: which connections it gets, by the
// labels they have now, or what stops.
func (s *Service) WorkspaceAgentStepUpDetails(ctx context.Context, p core.Principal, act core.WorkspaceAgentAct, agent core.AgentID,
	req core.WorkspaceAgentRequest) ([]string, error) {
	if err := mayRunAgents(p); err != nil {
		return nil, err
	}
	var out []string
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		out = []string{"Agent: " + req.Name + ", a new one that belongs to the workspace and goes on when people leave"}
		if act != core.MakeWorkspaceAgent {
			a, err := workspaceAgentOf(ctx, q, p, agent)
			if err != nil {
				return err
			}
			out[0] = "Agent: " + a.Name + " (" + a.ID + "), of the workspace"
		}
		switch act {
		case core.ResetWorkspaceAgent:
			out = append(out, "Stops at once: its key and logins, what it is doing, and what waits for an approval",
				"Stays: its connections, its limits and its end, for whoever enters the code on its machine within 10 minutes")
			return nil
		case core.EndOfWorkspaceAgent:
			out = append(out, "Ends for good: the agent, its logins and helpers, and what waits for an approval")
			return nil
		}
		given, err := chosen(ctx, q, p.Workspace, req.Choice)
		if err != nil {
			return err
		}
		if req.Choice.EveryShared {
			out = append(out, "Connections: every shared one, also those made later")
		} else {
			rows, err := q.SharedConnectionsOf(ctx, string(p.Workspace), slices.Collect(maps.Keys(given)))
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			for _, c := range rows {
				may, ok := given[c.ID]
				switch {
				case ok && may == nil:
					out = append(out, "Connection: "+c.Label+" ("+c.ID+")")
				case ok:
					out = append(out, "Connection: "+c.Label+" ("+c.ID+"), "+mayLine(may))
				}
			}
		}
		if act == core.MakeWorkspaceAgent {
			scopes := req.Login.Scopes
			if scopes == nil {
				scopes = agentDefaultScopes
			}
			out = append(out, "Rights: "+rightsLine(scopes))
		}
		return nil
	})
	return out, asKelso(err)
}

// ListWorkspaceAgents implements core.WorkspaceAgentAdmin.
func (s *Service) ListWorkspaceAgents(ctx context.Context, p core.Principal) ([]core.WorkspaceAgent, error) {
	if err := mayRunAgents(p); err != nil {
		return nil, err
	}
	var out []core.WorkspaceAgent
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		out = nil
		agents, err := q.ListWorkspaceAgents(ctx, string(p.Workspace))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out, err = workspaceAgentViews(ctx, q, p.Workspace, agents)
		return err
	})
	return out, asKelso(err)
}

func workspaceAgentViews(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, agents []store.Agent) ([]core.WorkspaceAgent, error) {
	var only *string
	if len(agents) == 1 {
		only = &agents[0].ID
	}
	given, err := q.WorkspaceAgentConnections(ctx, string(wsp), only)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := make([]core.WorkspaceAgent, 0, len(agents))
	for _, a := range agents {
		v := core.WorkspaceAgent{Responsible: core.UserID(deref(a.Responsible)), EveryShared: a.EveryShared, SignedInDevice: core.SignedInDevice{
			ID: core.PrincipalID(a.ID), Kind: "agent", Name: a.Name, CreatedAt: a.CreatedAt, LastUsedAt: a.LastSeenAt, LastAddress: a.LastSeenAddress}}
		for _, g := range given {
			if g.AgentID == a.ID {
				v.Given = append(v.Given, core.GivenConnection{ID: core.ConnectionID(g.ID), Label: g.Label, Connector: g.Connector, May: g.May, Usable: g.Usable})
			}
		}
		fams, err := q.ListLiveTokenFamiliesByRoot(ctx, string(wsp), &a.ID)
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		own := slices.DeleteFunc(fams, func(f store.ListLiveTokenFamiliesByRootRow) bool { return f.TokenFamily.PrincipalID != a.ID })
		if len(own) > 0 { // one whose access ended stays listed: somebody has to see it to end it or to make another
			stopped, err := q.ListStoppedFamilies(ctx, string(wsp), []string{a.ID})
			if err != nil {
				return nil, kelso.Wrap(problem.Internal, err, "")
			}
			ends, err := accessEnds(ctx, q, wsp, a.ID)
			if err != nil {
				return nil, err
			}
			summarise(&v.SignedInDevice, own, ends, stopped, nil, unreadable(own))
		}
		out = append(out, v)
	}
	return out, nil
}

// CreateWorkspaceAgent implements core.WorkspaceAgentAdmin.
func (s *Service) CreateWorkspaceAgent(ctx context.Context, p core.Principal, req core.WorkspaceAgentRequest) (core.AgentLogin, error) {
	var out core.AgentLogin
	if err := mayRunAgents(p); err != nil {
		return out, err
	}
	if !validAgentName(req.Name) {
		return out, kelso.New(problem.InvalidInput, "name")
	}
	if !validJKT(req.JKT) {
		return out, kelso.New(problem.InvalidInput, "jkt")
	}
	if req.Login.Connections != nil || req.Login.May != nil {
		return out, kelso.New(problem.InvalidInput, "connections")
	}
	l, err := askedOf(req.Login)
	if err != nil {
		return out, err
	}
	switch {
	case l.scopes == nil:
		l.scopes = slices.Clone(agentDefaultScopes)
	case slices.Contains(l.scopes, core.ScopeEventsWatch), slices.Contains(l.scopes, core.ScopeEventsRead):
		return out, kelso.New(problem.InsufficientScope, "scopes"+core.NoEventsForWorkspaceAgents)
	case !subsetScopes(l.scopes, WorkspaceAgentScopes):
		return out, kelso.New(problem.InsufficientScope, "scopes beyond what an agent of the workspace may have")
	}
	if l.resources["mcp"] && len(intersectScopes(l.scopes, core.MCPScopes)) == 0 {
		return out, kelso.New(problem.InvalidInput, "no scope the MCP endpoint serves")
	}
	if req.Login.Ops != nil {
		if l.cons.Ops, err = checkList(req.Login.Ops, validGlob); err != nil {
			return out, kelso.New(problem.InvalidInput, "ops")
		}
	}
	st, err := s.withLiveRefreshIDs(ctx, p.Workspace, func(q *store.Queries, st core.Standing, fresh *refreshIDs) error {
		if st.App != "" {
			return errManagedHasNone
		}
		given, err := chosen(ctx, q, p.Workspace, req.Choice)
		if err != nil {
			return err
		}
		l.agent, err = q.InsertWorkspaceAgent(ctx, store.InsertWorkspaceAgentParams{WorkspaceID: string(p.Workspace), ID: ids.New(ids.PrefixAgent),
			Name: req.Name, Jkt: req.JKT, Responsible: string(p.ID), EveryShared: req.Choice.EveryShared})
		switch {
		case store.IsUniqueViolation(err):
			return kelso.New(problem.Conflict, "the workspace has an agent with this name already; choose another one or end it first")
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		}
		if err := give(ctx, q, p.Workspace, l.agent.ID, given); err != nil {
			return err
		}
		l.by, l.root = string(p.ID), core.PrincipalID(l.agent.ID)
		if err := s.appendAudit(ctx, q, p.Workspace, "agent.created", choiceFields(req.Choice.EveryShared, given, map[string]any{"agent": l.agent.ID,
			"name": l.agent.Name, "of": string(core.OfWorkspace), "by": string(p.ID), "responsible": string(p.ID), "jkt": l.agent.Jkt})); err != nil {
			return err
		}
		out, err = s.issueAgentLogin(ctx, q, fresh, p, st, l, req.Login)
		return err
	})
	if err != nil {
		return core.AgentLogin{}, st.Fault(asKelso(err), p.DPoP)
	}
	return out, nil
}

func choiceFields(every bool, given map[string][]string, fields map[string]any) map[string]any {
	if every {
		fields["every_shared"] = true
		return fields
	}
	fields["connections"] = slices.Sorted(maps.Keys(given))
	may := maps.Clone(given)
	maps.DeleteFunc(may, func(_ string, m []string) bool { return m == nil })
	if len(may) > 0 {
		fields["may"] = may
	}
	return fields
}

// SetWorkspaceAgentChoice implements core.WorkspaceAgentAdmin. Every use reads the choice, so nothing of the agent has to end.
func (s *Service) SetWorkspaceAgentChoice(ctx context.Context, p core.Principal, agent core.AgentID, c core.ConnectionChoice) (core.WorkspaceAgent, error) {
	var out core.WorkspaceAgent
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := workspaceAgentOf(ctx, q, p, agent); err != nil {
			return err
		}
		a, err := q.LockAgent(ctx, string(p.Workspace), string(agent))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if a.Status != "active" {
			return errNotFound("agent")
		}
		given, err := chosen(ctx, q, p.Workspace, c)
		if err != nil {
			return err
		}
		if err := q.DropAgentConnections(ctx, string(p.Workspace), a.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if err := give(ctx, q, p.Workspace, a.ID, given); err != nil {
			return err
		}
		if err := q.SetEveryShared(ctx, c.EveryShared, string(p.Workspace), a.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		a.EveryShared = c.EveryShared
		views, err := workspaceAgentViews(ctx, q, p.Workspace, []store.Agent{a})
		if err != nil {
			return err
		}
		out = views[0]
		return s.appendAudit(ctx, q, p.Workspace, "agent.connections_set", choiceFields(c.EveryShared, given,
			map[string]any{"agent": a.ID, "by": string(p.ID)}))
	})
	return out, asKelso(err)
}

// ResetWorkspaceAgentKey implements core.WorkspaceAgentAdmin.
func (s *Service) ResetWorkspaceAgentKey(ctx context.Context, p core.Principal, agent core.AgentID) (core.AgentKeyCode, error) {
	return s.resetKey(ctx, p, func(q *store.Queries) (store.Agent, error) { return workspaceAgentOf(ctx, q, p, agent) })
}

// EndWorkspaceAgent implements core.WorkspaceAgentAdmin. A helper hangs on the agent's families, so it ends with them.
func (s *Service) EndWorkspaceAgent(ctx context.Context, p core.Principal, agent core.AgentID) error {
	return asKelso(s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := workspaceAgentOf(ctx, q, p, agent)
		if err != nil {
			return err
		}
		return s.endAgent(ctx, q, p.Workspace, a, string(p.ID))
	}))
}
