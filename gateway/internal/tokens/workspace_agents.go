package tokens

import (
	"cmp"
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
	errNotShared   = kelso.New(problem.InvalidInput, "connections: one of them is no shared connection of this workspace")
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

// runsAgents is mayRunAgents as it is now, for a change. It holds the person, as a change of their roles and their removal do, and the
// login that asks, so that neither is taken away before the change is stored: what an agent of the workspace gets outlasts them.
func (s *Service) runsAgents(ctx context.Context, q *store.Queries, p core.Principal, st core.Standing) error {
	if err := mayRunAgents(p); err != nil {
		return err
	}
	rows, err := q.TeamLockUser(ctx, string(p.Workspace), string(p.ID))
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) != 1 || rows[0].Status != core.UserActive {
		return kelso.New(problem.NotAMember, "")
	}
	if p.Family != "" {
		if err := q.HoldFamily(ctx, string(p.Workspace), string(p.Family)); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
	}
	c, err := s.admitted(ctx, q, p, st)
	if err != nil {
		return err
	}
	_, has, err := userBound(ctx, q, p.Workspace, string(p.ID))
	if err != nil {
		return err
	}
	if c.lin != nil {
		has = intersectScopes(has, c.lin.scopes)
	}
	p.Scopes = intersectScopes(has, p.Scopes)
	return mayRunAgents(p)
}

// changeAgents is the transaction of a change by somebody who has agents of the workspace (runsAgents).
func (s *Service) changeAgents(ctx context.Context, p core.Principal, fn func(q *store.Queries) error) error {
	st := s.standing(ctx, p.Workspace)
	return st.Fault(asKelso(s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		if err := s.runsAgents(ctx, q, p, st); err != nil {
			return err
		}
		return fn(q)
	})), p.DPoP)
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
			return nil, errNotShared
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

// choicePlan is what a choice comes to for an agent of the workspace.
type choicePlan struct {
	handover []string            // the identity change and retained action limits, when confirming a handover
	given    map[string][]string // as chosen returns it
	gives    bool                // anything that the agent doesn't have yet
	lines    []string            // what a person confirms of it
}

// reachOfChoice is a choice as the limits of a login are, to compare two of them.
func reachOfChoice(every bool, given map[string][]string) constraintSet {
	if every {
		return constraintSet{}
	}
	c := constraintSet{Connections: slices.AppendSeq([]string{}, maps.Keys(given)), May: map[string][]string{}}
	for con, may := range given {
		if may != nil {
			c.May[con] = may
		}
	}
	return c
}

// planChoice works out a choice, for the agent a or for one that is still to be made (nil). With hold the connections it names stay as
// they are until the transaction ends.
func planChoice(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, a *store.Agent, c core.ConnectionChoice, hold bool) (pl choicePlan, err error) {
	had, id := map[string][]string{}, ""
	names := map[string]string{}
	current := func() error {
		if a == nil {
			return nil
		}
		id = a.ID
		rows, err := q.WorkspaceAgentConnections(ctx, string(wsp), &a.ID)
		for _, r := range rows {
			had[r.ID], names[r.ID] = r.May, r.Label+" ("+r.Connector+", "+r.ID+")"
		}
		return err
	}
	if err := current(); err != nil {
		return pl, kelso.Wrap(problem.Internal, err, "")
	}
	if hold {
		if _, err := q.HoldConnections(ctx, string(wsp), slices.AppendSeq(slices.Clone(c.Connections), maps.Keys(had))); err != nil {
			return pl, kelso.Wrap(problem.Internal, err, "")
		}
		clear(had)
		clear(names)
		if err := current(); err != nil { // as they are now that they are held
			return pl, kelso.Wrap(problem.Internal, err, "")
		}
	}
	if pl.given, err = chosen(ctx, q, wsp, c); err != nil {
		return pl, err
	}
	rows, err := q.SharedConnectionsOf(ctx, string(wsp), slices.AppendSeq([]string{}, maps.Keys(pl.given)))
	if err != nil {
		return pl, kelso.Wrap(problem.Internal, err, "")
	}
	for _, r := range rows {
		names[r.ID] = r.Label + " (" + r.Connector + ", " + r.ID + ")"
	}
	next := reachOfChoice(c.EveryShared, pl.given)
	if a != nil {
		was := reachOfChoice(a.EveryShared, had)
		on, all := gained(was, next)
		pl.gives = all || len(on) > 0
		pl.lines = workspaceReach.changed(was, next, false, false, names)
	} else {
		pl.gives = true
		if c.EveryShared {
			pl.lines = append(pl.lines, "Connections: "+workspaceReach.every)
		}
		for _, r := range rows {
			pl.lines = append(pl.lines, "Connection: "+names[r.ID]+", "+workspaceReach.on(next, r.ID))
		}
	}
	out, err := q.ConnectionsLeavingOut(ctx, string(wsp), id)
	if err != nil {
		return pl, kelso.Wrap(problem.Internal, err, "")
	}
	for _, con := range out {
		if _, ok := pl.given[con.ID]; ok || c.EveryShared {
			pl.lines = append(pl.lines, "It can't use this one yet, whose list of who may use it doesn't name it: "+con.Label+" ("+con.Connector+", "+con.ID+")")
		}
	}
	return pl, nil
}

// makeLines say what somebody confirms who makes an agent of the workspace.
func makeLines(req core.WorkspaceAgentRequest, pl choicePlan) []string {
	scopes := req.Login.Scopes
	if scopes == nil {
		scopes = agentDefaultScopes
	}
	return slices.Concat([]string{"Agent: " + req.Name + ", a new one that belongs to the workspace and goes on when people leave"}, pl.lines,
		[]string{"Rights: " + rightsLine(scopes)})
}

func ofWorkspaceLine(a store.Agent) string {
	return "Agent: " + a.Name + " (" + a.ID + "), of the workspace"
}

// resetLines say what somebody confirms who gives an agent of the workspace a new key.
func resetLines(a store.Agent, lives bool) []string {
	if !lives {
		return []string{ofWorkspaceLine(a), "Its access has ended. It gets a new one with the same rights, which ends by the same rules, counted from now",
			"Stays: its connections, for whoever enters the code on its machine within 10 minutes"}
	}
	return []string{ofWorkspaceLine(a), "Stops at once: its key and logins, what it is doing, what waits for an approval, and its watches",
		"Stays: its connections, its limits and its end, for whoever enters the code on its machine within 10 minutes"}
}

// WorkspaceAgentStepUpDetails says what an owner or admin confirms about an agent of the workspace. The change derives it again.
func (s *Service) WorkspaceAgentStepUpDetails(ctx context.Context, p core.Principal, act core.WorkspaceAgentAct, agent core.AgentID,
	req core.WorkspaceAgentRequest) ([]string, error) {
	if err := mayRunAgents(p); err != nil {
		return nil, err
	}
	var out []string
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		if act == core.MakeWorkspaceAgent {
			pl, err := planChoice(ctx, q, p.Workspace, nil, req.Choice, false)
			out = makeLines(req, pl)
			return err
		}
		a, err := workspaceAgentOf(ctx, q, p, agent)
		if err != nil {
			return err
		}
		if act == core.ResetWorkspaceAgent {
			fams, err := q.ListAgentAccessFamilies(ctx, string(p.Workspace), a.ID)
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			out = resetLines(a, len(fams) > 0)
			return nil
		}
		pl, err := planChoice(ctx, q, p.Workspace, &a, req.Choice, false)
		out = append([]string{ofWorkspaceLine(a)}, pl.lines...)
		return err
	})
	if err != nil {
		return nil, asKelso(err)
	}
	return out, nil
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
	kept, err := q.AgentKeptItems(ctx, string(wsp))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	drafts := map[string]int{}
	for _, k := range kept {
		drafts[k.AgentID] = int(k.Kept)
	}
	out := make([]core.WorkspaceAgent, 0, len(agents))
	for _, a := range agents {
		who, err := q.TeamGetUser(ctx, string(wsp), deref(a.Responsible))
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		v := core.WorkspaceAgent{Responsible: core.UserID(deref(a.Responsible)), EveryShared: a.EveryShared, Drafts: drafts[a.ID], SignedInDevice: core.SignedInDevice{
			ID: core.PrincipalID(a.ID), Kind: "agent", Name: a.Name, CreatedAt: a.CreatedAt, LastUsedAt: a.LastSeenAt, LastAddress: a.LastSeenAddress}}
		v.ResponsibleInactive = a.Responsible != nil && (len(who) == 0 || who[0].Status != core.UserActive)
		if len(who) > 0 {
			v.ResponsibleName = cmp.Or(who[0].DisplayName, who[0].Handle)
		}
		for _, g := range given {
			if g.AgentID == a.ID {
				v.Given = append(v.Given, core.GivenConnection{ID: core.ConnectionID(g.ID), Label: g.Label, Connector: g.Connector, May: g.May, Usable: g.Usable})
			}
		}
		without, err := q.ConnectionsLeavingOut(ctx, string(wsp), a.ID)
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		for _, con := range without {
			v.LeftOut = append(v.LeftOut, core.GivenConnection{ID: core.ConnectionID(con.ID), Label: con.Label, Connector: con.Connector})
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
		return out, kelso.New(problem.InvalidInput, agentNameRule)
	}
	if !validJKT(req.JKT) {
		return out, kelso.New(problem.InvalidInput, "jkt")
	}
	if req.Login.Connections != nil || req.Login.May != nil || req.Login.Follow != nil { // a bundle is a person's
		return out, kelso.New(problem.InvalidInput, "connections")
	}
	l, err := askedOf(req.Login)
	if err != nil {
		return out, err
	}
	switch {
	case l.scopes == nil:
		l.scopes = slices.Clone(agentDefaultScopes)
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
		if err := s.runsAgents(ctx, q, p, st); err != nil {
			return err
		}
		pl, err := planChoice(ctx, q, p.Workspace, nil, req.Choice, true)
		if err != nil {
			return err
		}
		if err := core.ShownMatches(ctx, makeLines(req, pl)); err != nil {
			return err
		}
		given := pl.given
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
func (s *Service) SetWorkspaceAgentChoice(ctx context.Context, p core.Principal, agent core.AgentID, c core.ConnectionChoice,
	stepped bool) (core.WorkspaceAgent, error) {
	var out core.WorkspaceAgent
	err := s.changeAgents(ctx, p, func(q *store.Queries) error {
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
		pl, err := planChoice(ctx, q, p.Workspace, &a, c, true)
		if err != nil {
			return err
		}
		if pl.gives {
			if !stepped {
				return kelso.New(problem.StepUpRequired, "more than the agent has now needs step-up")
			}
			if err := core.ShownMatches(ctx, append([]string{ofWorkspaceLine(a)}, pl.lines...)); err != nil {
				return err
			}
		}
		given := pl.given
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
			map[string]any{"agent": a.ID, "by": string(p.ID), "gives": pl.gives}))
	})
	if err != nil {
		return core.WorkspaceAgent{}, err
	}
	s.catalogChanged()
	return out, nil
}

// ResetWorkspaceAgentKey implements core.WorkspaceAgentAdmin.
func (s *Service) ResetWorkspaceAgentKey(ctx context.Context, p core.Principal, agent core.AgentID) (core.AgentKeyCode, error) {
	st := s.standing(ctx, p.Workspace)
	c, err := s.resetKey(ctx, p, func(q *store.Queries) (store.Agent, error) {
		if err := s.runsAgents(ctx, q, p, st); err != nil {
			return store.Agent{}, err
		}
		return workspaceAgentOf(ctx, q, p, agent)
	})
	return c, st.Fault(err, p.DPoP)
}

// EndWorkspaceAgent implements core.WorkspaceAgentAdmin. A helper hangs on the agent's families, so it ends with them.
func (s *Service) EndWorkspaceAgent(ctx context.Context, p core.Principal, agent core.AgentID) error {
	return s.changeAgents(ctx, p, func(q *store.Queries) error {
		a, err := workspaceAgentOf(ctx, q, p, agent)
		if err != nil {
			return err
		}
		return s.endAgent(ctx, q, p.Workspace, a, string(p.ID))
	})
}
