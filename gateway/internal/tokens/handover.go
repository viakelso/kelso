package tokens

import (
	"context"
	"encoding/json"
	"maps"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Handing a person's agent over to the workspace (05 Handing an agent over): its person offers it, and an owner or admin accepts. No
// setting and no role stands in for the offer.

// agentOfferTTL is how long an offer waits for an answer.
const agentOfferTTL = 7 * 24 * time.Hour

var (
	errNoOffer      = kelso.New(problem.Conflict, "this offer is no longer there: it was taken back, answered or replaced, it ran out, or its person is no active member any more")
	errOfferFromApp = kelso.New(problem.Conflict, "an app registered this agent, so it can't be handed over")
	errOfferHelper  = kelso.New(problem.Conflict, "another agent registered this one, so it ends with that one and can't be handed over")
	errOfferRights  = kelso.New(problem.Conflict, "nothing that this agent may do is open to an agent of the workspace: give it another login first")
	errOfferEmpty   = kelso.New(problem.Conflict, "none of the connections in this offer is there any more: its person has to offer it again")
	errOfferLimited = kelso.New(problem.Conflict, "this agent has action limits on individual connections: its person has to offer named shared connections instead of every shared one")
	errOfferName    = kelso.New(problem.Conflict, "the workspace has an agent with this name already; accept it under another one")
)

// lockActive locks the user as a removal does and reports whether they are an active member: an offer and a removal wait for each other.
func lockActive(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user string) (bool, error) {
	rows, err := q.TeamLockUser(ctx, string(wsp), user)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	return len(rows) == 1 && rows[0].Status == core.UserActive, nil
}

// offerable reads the agent for its person to offer and checks that it can go over: registered by the person or a device of theirs, with
// a living login of its own that holds something an agent of the workspace may have.
func (s *Service) offerable(ctx context.Context, q *store.Queries, p core.Principal, agent core.AgentID) (store.Agent, []string, error) {
	a, err := ownAgentOf(ctx, q, p, agent)
	if err != nil {
		return a, nil, err
	}
	switch k := core.PrincipalID(a.ParentID).Kind(); {
	case a.AppID != nil:
		return a, nil, errOfferFromApp
	case k != ids.KindUser && k != ids.KindDevice:
		return a, nil, errOfferHelper
	}
	fams, err := q.ListAgentAccessFamilies(ctx, string(p.Workspace), a.ID)
	if err != nil {
		return a, nil, kelso.Wrap(problem.Internal, err, "")
	}
	var scopes []string
	for _, f := range fams {
		if f.ParentFamilyID != nil {
			continue
		}
		fam, err := q.GetTokenFamily(ctx, string(p.Workspace), f.ID)
		if err != nil {
			return a, nil, kelso.Wrap(problem.Internal, err, "")
		}
		scopes = append(scopes, fam.Scopes...)
	}
	_, bound, err := userBound(ctx, q, p.Workspace, string(p.ID))
	if err != nil {
		return a, nil, err
	}
	scopes = intersectScopes(scopes, bound)
	switch {
	case len(fams) == 0:
		return a, nil, errNoAccessToReset
	case len(intersectScopes(scopes, WorkspaceAgentScopes)) == 0:
		return a, nil, errOfferRights
	}
	slices.Sort(scopes)
	return a, slices.Compact(scopes), nil
}

// planOffer is planChoice for a person, who offers only what they can use themselves. One that they can't gets the same answer as one
// that isn't there.
func planOffer(ctx context.Context, q *store.Queries, p core.Principal, c core.ConnectionChoice, hold bool) (choicePlan, error) {
	pl, err := planChoice(ctx, q, p.Workspace, nil, c, hold)
	if err != nil || pl.given == nil {
		return pl, err
	}
	rows, err := q.ListUsableConnections(ctx, string(p.Workspace), false, slices.Collect(maps.Keys(pl.given)), string(p.ID))
	if err != nil {
		return pl, kelso.Wrap(problem.Internal, err, "")
	}
	for id := range pl.given {
		if !slices.ContainsFunc(rows, func(r store.ListUsableConnectionsRow) bool { return r.ID == id }) {
			return pl, errNotShared
		}
	}
	return pl, nil
}

func checkOffer(req core.AgentOfferRequest) error {
	switch {
	case !req.Accept && req.Name != "":
		return kelso.New(problem.InvalidInput, "name: whoever accepts the offer chooses it")
	case req.Name != "" && !validAgentName(req.Name):
		return kelso.New(problem.InvalidInput, agentNameRule)
	}
	return nil
}

// lockPersons locks the rows of several users, in the order of their ids: two hand-overs between the same two people wait for each other.
func lockPersons(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, users ...string) error {
	slices.Sort(users)
	for _, u := range slices.Compact(users) {
		if _, err := lockActive(ctx, q, wsp, u); err != nil {
			return err
		}
	}
	return nil
}

// OfferAgent implements core.DeviceAdmin.
func (s *Service) OfferAgent(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentOfferRequest) (core.AgentOffered, error) {
	if _, err := accountUser(p); err != nil {
		return core.AgentOffered{}, err
	}
	if err := checkOffer(req); err != nil {
		return core.AgentOffered{}, err
	}
	st := s.standing(ctx, p.Workspace)
	if st.App != "" {
		return core.AgentOffered{}, errManagedHasNone
	}
	var out core.AgentOffered
	err := s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		out = core.AgentOffered{}
		if req.Accept {
			if err := s.runsAgents(ctx, q, p, st); err != nil {
				return err
			}
		} else if ok, err := lockActive(ctx, q, p.Workspace, string(p.ID)); err != nil {
			return err
		} else if !ok {
			return kelso.New(problem.NotAMember, "")
		}
		a, scopes, err := s.offerable(ctx, q, p, agent)
		if err != nil {
			return err
		}
		pl, err := planOffer(ctx, q, p, req.Choice, true)
		if err != nil {
			return err
		}
		if err := s.handoverDetails(ctx, q, p, deref(a.OwnerUserID), a.ID, req.Choice, req.Accept, &pl); err != nil {
			return err
		}
		if err := core.ShownMatches(ctx, offerLines(a, scopes, pl, req)); err != nil {
			return err
		}
		o, err := s.putOffer(ctx, q, p, a, req.Choice.EveryShared, pl.given)
		if err != nil {
			return err
		}
		if req.Accept {
			code, err := s.accept(ctx, q, p, o, req.Name, func(a store.Agent, _ string, scopes []string, pl choicePlan) error {
				return core.ShownMatches(ctx, offerLines(a, scopes, pl, req))
			})
			out.Code = &code
			return err
		}
		v, err := s.offerView(ctx, q, p, o, a.Name, false)
		out.Offer = &v
		return err
	})
	if err != nil {
		return core.AgentOffered{}, st.Fault(asKelso(err), p.DPoP)
	}
	if req.Accept {
		s.catalogChanged()
	}
	return out, nil
}

func (s *Service) putOffer(ctx context.Context, q *store.Queries, p core.Principal, a store.Agent, every bool, given map[string][]string) (store.AgentOffer, error) {
	if given == nil {
		given = map[string][]string{}
	}
	b, err := json.Marshal(given)
	if err != nil {
		return store.AgentOffer{}, kelso.Wrap(problem.Internal, err, "")
	}
	o, err := q.PutAgentOffer(ctx, store.PutAgentOfferParams{WorkspaceID: string(p.Workspace), AgentID: a.ID, ID: ids.New(ids.PrefixAgentOffer),
		OfferedBy: string(p.ID), EveryShared: every, Connections: b, TtlS: int32(agentOfferTTL / time.Second)})
	if err != nil {
		return o, kelso.Wrap(problem.Internal, err, "")
	}
	return o, s.appendAudit(ctx, q, p.Workspace, "agent.offered", choiceFields(every, given, map[string]any{"agent": a.ID, "offer": o.ID,
		"user": string(p.ID), "to": string(core.OfWorkspace)}))
}

// offerLines say what a person confirms who offers an agent of theirs.
func offerLines(a store.Agent, scopes []string, pl choicePlan, req core.AgentOfferRequest) []string {
	first := "Agent: " + a.Name + " (" + a.ID + "), yours until an owner or admin accepts it"
	last := []string{"The offer is open for 7 days. You can take it back until somebody accepts it"}
	if req.Accept {
		first, last = "Agent: "+a.Name+" ("+a.ID+"), yours until now"+renamed(a, req.Name), stopsAtHandOver
	}
	return slices.Concat([]string{first}, pl.lines, []string{"Rights: " + rightsLine(intersectScopes(scopes, WorkspaceAgentScopes)),
		"From then on it isn't yours: you can't take it back, and it goes on when you leave",
		"Goes with it: what it keeps on its machine, also what it read from your personal connections",
		"Stays with you: your personal connections, and kelso's records, files and drafts of what it did so far"}, pl.handover, last)
}

// acceptLines say what an owner or admin confirms who accepts an offer.
func acceptLines(a store.Agent, by string, scopes []string, pl choicePlan, name string) []string {
	return slices.Concat([]string{"Agent: " + a.Name + " (" + a.ID + "), offered by " + by + renamed(a, name)}, pl.lines,
		[]string{"Rights: " + rightsLine(scopes), "It belongs to the workspace from then on, and you are who to ask about it"}, pl.handover, stopsAtHandOver)
}

var stopsAtHandOver = []string{"Stops at once: its key and logins, its helpers, what it is doing, what waits for an approval, and its watches",
	"It goes on for whoever enters the code on its machine within 10 minutes"}

func renamed(a store.Agent, name string) string {
	if name == "" || name == a.Name {
		return ""
	}
	return ", from now on " + name
}

// offerView is an offer with its connections by the labels they have now. One that was removed meanwhile is left out.
func (s *Service) offerView(ctx context.Context, q *store.Queries, reader core.Principal, o store.AgentOffer, name string, accepting bool) (core.AgentOffer, error) {
	wsp := reader.Workspace
	out := core.AgentOffer{ID: o.ID, Agent: core.AgentID(o.AgentID), Name: name, By: core.UserID(o.OfferedBy), EveryShared: o.EveryShared,
		CreatedAt: o.CreatedAt, ExpiresAt: o.ExpiresAt}
	given := map[string][]string{}
	if err := json.Unmarshal(o.Connections, &given); err != nil {
		return out, kelso.Wrap(problem.Internal, err, "")
	}
	rows, err := q.SharedConnectionsOf(ctx, string(wsp), slices.Collect(maps.Keys(given)))
	if err != nil {
		return out, kelso.Wrap(problem.Internal, err, "")
	}
	for _, r := range rows {
		out.Given = append(out.Given, core.GivenConnection{ID: core.ConnectionID(r.ID), Label: r.Label, Connector: r.Connector, May: given[r.ID]})
	}
	fams, err := q.ListAgentAccessFamilies(ctx, string(wsp), o.AgentID)
	if err != nil {
		return out, kelso.Wrap(problem.Internal, err, "")
	}
	_, bound, err := userBound(ctx, q, wsp, o.OfferedBy)
	if err != nil {
		return out, err
	}
	for _, f := range fams {
		fam, err := q.GetTokenFamily(ctx, string(wsp), f.ID)
		if err != nil {
			return out, kelso.Wrap(problem.Internal, err, "")
		}
		var limits constraintSet
		if err := json.Unmarshal(fam.Constraints, &limits); err != nil {
			return out, kelso.Wrap(problem.Internal, err, "")
		}
		out.RequiresNamedConnections = out.RequiresNamedConnections || len(limits.May) > 0
		if f.ParentFamilyID != nil {
			continue
		}
		out.Scopes = append(out.Scopes, intersectScopes(intersectScopes(fam.Scopes, bound), WorkspaceAgentScopes)...)
	}
	slices.Sort(out.Scopes)
	out.Scopes = slices.Compact(out.Scopes)
	choice := core.ConnectionChoice{EveryShared: o.EveryShared}
	for _, c := range out.Given {
		choice.Connections = append(choice.Connections, string(c.ID))
	}
	out.PolicyWarnings, err = s.handoverWarnings(ctx, q, reader, o.OfferedBy, o.AgentID, choice, accepting)
	return out, err
}

// WithdrawAgentOffer implements core.DeviceAdmin.
func (s *Service) WithdrawAgentOffer(ctx context.Context, p core.Principal, agent core.AgentID) error {
	return asKelso(s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := ownAgentOf(ctx, q, p, agent)
		if err != nil {
			return err
		}
		return s.closeOffer(ctx, q, p, a.ID, nil, "withdrawn")
	}))
}

// closeOffer deletes an offer without a hand-over. id, when set, is the one that was answered.
func (s *Service) closeOffer(ctx context.Context, q *store.Queries, p core.Principal, agent string, id *string, how string) error {
	n, err := q.DropAgentOffer(ctx, string(p.Workspace), agent, id)
	switch {
	case err != nil:
		return kelso.Wrap(problem.Internal, err, "")
	case n == 0:
		return errNoOffer
	}
	return s.appendAudit(ctx, q, p.Workspace, "agent.offer_closed", map[string]any{"agent": agent, "outcome": how, "by": string(p.ID)})
}

// ListAgentOffers implements core.WorkspaceAgentAdmin.
func (s *Service) ListAgentOffers(ctx context.Context, p core.Principal) ([]core.AgentOffer, error) {
	if err := mayRunAgents(p); err != nil {
		return nil, err
	}
	var out []core.AgentOffer
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.ListAgentOffers(ctx, string(p.Workspace), nil)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, r := range rows {
			o, err := s.offerView(ctx, q, p, r.AgentOffer, r.Name, true)
			if err != nil {
				return err
			}
			out = append(out, o)
		}
		return nil
	})
	return out, asKelso(err)
}

// DeclineAgentOffer implements core.WorkspaceAgentAdmin.
func (s *Service) DeclineAgentOffer(ctx context.Context, p core.Principal, agent core.AgentID, offer string) error {
	if err := mayRunAgents(p); err != nil {
		return err
	}
	return asKelso(s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		return s.closeOffer(ctx, q, p, string(agent), &offer, "declined")
	}))
}

// openOffer is the offer that the caller names, with its agent, as they are now.
func openOffer(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, agent core.AgentID, offer string, hold bool) (store.AgentOffer, store.Agent, error) {
	var o store.AgentOffer
	var err error
	if hold {
		o, err = q.LockAgentOffer(ctx, string(wsp), string(agent), offer)
	} else {
		o, err = q.GetAgentOffer(ctx, string(wsp), string(agent))
	}
	switch {
	case store.IsNotFound(err), err == nil && o.ID != offer:
		return o, store.Agent{}, errNoOffer
	case err != nil:
		return o, store.Agent{}, kelso.Wrap(problem.Internal, err, "")
	}
	a, err := q.GetAgent(ctx, string(wsp), o.AgentID)
	switch {
	case store.IsNotFound(err), err == nil && (a.Status != "active" || deref(a.OwnerUserID) != o.OfferedBy):
		return o, a, errNoOffer
	case err != nil:
		return o, a, kelso.Wrap(problem.Internal, err, "")
	}
	return o, a, nil
}

// AcceptAgentOffer implements core.WorkspaceAgentAdmin. The HTTP layer has verified the step-up. Like a reset it ends everything that
// was begun with the key that the agent had, which its former person may have a copy of; its accesses go on under the agent's own root
// once its machine has entered the code.
func (s *Service) AcceptAgentOffer(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentOfferAnswer) (core.AgentKeyCode, error) {
	if err := mayRunAgents(p); err != nil {
		return core.AgentKeyCode{}, err
	}
	if req.Name != "" && !validAgentName(req.Name) {
		return core.AgentKeyCode{}, kelso.New(problem.InvalidInput, agentNameRule)
	}
	st := s.standing(ctx, p.Workspace)
	if st.App != "" {
		return core.AgentKeyCode{}, errManagedHasNone
	}
	var out core.AgentKeyCode
	err := s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		o, _, err := openOffer(ctx, q, p.Workspace, agent, req.Offer, false)
		if err != nil {
			return err
		}
		if err := lockPersons(ctx, q, p.Workspace, string(p.ID), o.OfferedBy); err != nil {
			return err
		}
		if err := s.runsAgents(ctx, q, p, st); err != nil {
			return err
		}
		out, err = s.accept(ctx, q, p, o, req.Name, func(a store.Agent, by string, scopes []string, pl choicePlan) error {
			return core.ShownMatches(ctx, acceptLines(a, by, scopes, pl, req.Name))
		})
		return err
	})
	if err != nil {
		return core.AgentKeyCode{}, st.Fault(asKelso(err), p.DPoP)
	}
	s.catalogChanged()
	return out, nil
}

// planOf is the choice in an offer as it can be given now: a connection that was removed meanwhile is left out.
func planOf(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, v core.AgentOffer, hold bool) (choicePlan, error) {
	c := core.ConnectionChoice{EveryShared: v.EveryShared}
	for _, g := range v.Given {
		c.Connections = append(c.Connections, string(g.ID))
		if g.May != nil {
			if c.May == nil {
				c.May = map[string][]string{}
			}
			c.May[string(g.ID)] = g.May
		}
	}
	switch {
	case !c.EveryShared && len(c.Connections) == 0:
		return choicePlan{}, errOfferEmpty
	case len(v.Scopes) == 0:
		return choicePlan{}, errOfferRights
	}
	return planChoice(ctx, q, wsp, nil, c, hold)
}

// accept hands the agent of the offer o over to the workspace. The caller has locked the two persons; the agent's accesses and the agent
// follow, in the order of a removal, and then it reads once more what the offer says. confirmed, when set, compares that with what the
// person who accepts has seen.
func (s *Service) accept(ctx context.Context, q *store.Queries, p core.Principal, o store.AgentOffer, name string,
	confirmed func(a store.Agent, by string, scopes []string, pl choicePlan) error) (core.AgentKeyCode, error) {
	var none core.AgentKeyCode
	if ok, err := lockActive(ctx, q, p.Workspace, o.OfferedBy); err != nil {
		return none, err
	} else if !ok {
		return none, errNoOffer
	}
	a := store.Agent{ID: o.AgentID}
	fams, err := s.lockAgentAccess(ctx, q, p.Workspace, &a)
	if err != nil {
		return none, err
	}
	if o, a, err = openOffer(ctx, q, p.Workspace, core.AgentID(o.AgentID), o.ID, true); err != nil {
		return none, err
	}
	if len(fams) == 0 {
		return none, errNoAccessToReset
	}
	view, err := s.offerView(ctx, q, p, o, a.Name, true)
	if err != nil {
		return none, err
	}
	pl, err := planOf(ctx, q, p.Workspace, view, true)
	if err != nil {
		return none, err
	}
	choice := core.ConnectionChoice{EveryShared: o.EveryShared}
	for _, c := range view.Given {
		choice.Connections = append(choice.Connections, string(c.ID))
	}
	if err := s.handoverDetails(ctx, q, p, o.OfferedBy, o.AgentID, choice, true, &pl); err != nil {
		return none, err
	}
	if confirmed != nil {
		by, err := nameOf(ctx, q, p.Workspace, o.OfferedBy)
		if err != nil {
			return none, err
		}
		if err := confirmed(a, by, view.Scopes, pl); err != nil {
			return none, err
		}
	}
	if name == "" {
		name = a.Name
	}
	return s.handOver(ctx, q, p, o, a, fams, name, view.Scopes, pl.given)
}

// handOver makes a, which the caller has locked with its accesses fams, an agent of the workspace.
func (s *Service) handOver(ctx context.Context, q *store.Queries, p core.Principal, o store.AgentOffer, a store.Agent,
	fams []store.ListAgentAccessFamiliesRow, name string, scopes []string, given map[string][]string) (core.AgentKeyCode, error) {
	var none core.AgentKeyCode
	wsp, internal := string(p.Workspace), func(err error) error { return kelso.Wrap(problem.Internal, err, "") }

	_, bound, err := userBound(ctx, q, p.Workspace, o.OfferedBy)
	if err != nil {
		return none, err
	}

	// What hangs on it is its person's and ends: helpers, their watches, and watches on connections that aren't shared.
	helpers, err := q.RevokeHelpersOf(ctx, wsp, a.ID)
	if err != nil {
		return none, internal(err)
	}
	if err := q.LockSubscriptionsOfClients(ctx, wsp, append(slices.Clone(helpers), a.ID)); err != nil {
		return none, internal(err)
	}
	sources, err := q.DropWatchesAtHandOver(ctx, wsp, a.ID)
	if err != nil {
		return none, internal(err)
	}
	if err := q.DropSubscriptionsOfClients(ctx, wsp, helpers); err != nil {
		return none, internal(err)
	}
	if err := q.DropAgentBundles(ctx, wsp, a.ID); err != nil {
		return none, internal(err)
	}

	goesOn, err := s.replaceAccess(ctx, q, p.Workspace, a.ID, fams)
	if err != nil {
		return none, err
	}
	if len(goesOn) == 0 {
		return none, errNoAccessToReset
	}
	next := slices.Collect(maps.Values(goesOn))
	for _, id := range next {
		f, err := q.GetTokenFamily(ctx, wsp, id)
		if err != nil {
			return none, internal(err)
		}
		limits, err := handoverLimits(f.Constraints, o.EveryShared, given)
		if err != nil {
			return none, err
		}
		if err := q.MoveFamilyRoot(ctx, store.MoveFamilyRootParams{Root: a.ID,
			Scopes: intersectScopes(intersectScopes(f.Scopes, bound), WorkspaceAgentScopes), Constraints: limits, WorkspaceID: wsp, ID: id}); err != nil {
			return none, internal(err)
		}
	}
	if err := q.DropFamilyBundles(ctx, wsp, next); err != nil { // the bundles are its former person's
		return none, internal(err)
	}
	if err := q.MoveSessionsRoot(ctx, a.ID, wsp, next); err != nil {
		return none, internal(err)
	}
	moved, err := q.MoveWatchesRoot(ctx, a.ID, s.now(), wsp)
	if err != nil {
		return none, internal(err)
	}
	sources = append(sources, moved...)
	if err := q.LockSources(ctx, wsp, sources); err != nil {
		return none, internal(err)
	}
	if err := q.RemoveUnwatchedSources(ctx, s.now(), wsp, sources); err != nil {
		return none, internal(err)
	}
	subs, err := q.MoveSubscriptionsRoot(ctx, a.ID, wsp)
	if err != nil {
		return none, internal(err)
	}
	if err := q.DropQueued(ctx, wsp, subs); err != nil {
		return none, internal(err)
	}
	if err := q.DropDeadLettered(ctx, wsp, subs); err != nil {
		return none, internal(err)
	}

	if _, err := q.AgentToWorkspace(ctx, store.AgentToWorkspaceParams{Name: name, Responsible: string(p.ID), EveryShared: o.EveryShared,
		WorkspaceID: wsp, ID: a.ID, Was: o.OfferedBy}); store.IsUniqueViolation(err) {
		return none, errOfferName
	} else if err != nil {
		return none, internal(err)
	}
	if err := give(ctx, q, p.Workspace, a.ID, given); err != nil {
		return none, err
	}
	if n, err := q.DropAgentOffer(ctx, wsp, a.ID, &o.ID); err != nil {
		return none, internal(err)
	} else if n != 1 {
		return none, errNoOffer
	}
	code, err := s.putKeyCode(ctx, q, p.Workspace, a.ID)
	if err != nil {
		return none, err
	}
	return code, s.appendAudit(ctx, q, p.Workspace, "agent.handed_over", choiceFields(o.EveryShared, given, map[string]any{"agent": a.ID, "offer": o.ID,
		"name": name, "name_before": a.Name, "from": o.OfferedBy, "to": string(core.OfWorkspace), "by": string(p.ID), "responsible": string(p.ID),
		"jkt": a.Jkt, "goes_on": goesOn, "scopes": scopes}))
}

// SetAgentResponsible implements core.WorkspaceAgentAdmin. It gives the person no right, so nothing is confirmed.
func (s *Service) SetAgentResponsible(ctx context.Context, p core.Principal, agent core.AgentID, user core.UserID) (core.WorkspaceAgent, error) {
	var out core.WorkspaceAgent
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := workspaceAgentOf(ctx, q, p, agent); err != nil {
			return err
		}
		was, err := q.LockAgent(ctx, string(p.Workspace), string(agent)) // or a change at the same time would be missing in the log
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if was.Status != "active" {
			return errNotFound("agent")
		}
		a, err := q.SetAgentResponsible(ctx, string(user), string(p.Root()), string(p.Workspace), was.ID)
		if store.IsNotFound(err) {
			return kelso.New(problem.InvalidInput, "user: no active member of this workspace")
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		views, err := workspaceAgentViews(ctx, q, p.Workspace, []store.Agent{a})
		if err != nil {
			return err
		}
		if out = views[0]; deref(was.Responsible) == string(user) { // nothing changed
			return nil
		}
		return s.appendAudit(ctx, q, p.Workspace, "agent.responsible_set", map[string]any{"agent": a.ID, "responsible": string(user),
			"responsible_before": deref(was.Responsible), "by": string(p.ID)})
	})
	return out, asKelso(err)
}

// AskedAbout implements core.DeviceAdmin. Nothing of the agent but its name is shown: being asked about it gives no right to see more.
func (s *Service) AskedAbout(ctx context.Context, p core.Principal) ([]core.AskedAbout, error) {
	if !isPerson(p) {
		return nil, nil
	}
	var out []core.AskedAbout
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		rows, err := q.AgentsAskedAbout(ctx, string(p.Root()), string(p.Workspace))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = make([]core.AskedAbout, len(rows))
		for i, r := range rows {
			if out[i] = (core.AskedAbout{Agent: core.AgentID(r.ID), Name: r.Name}); !r.Asked {
				out[i].Instead = r.NowNamed
			}
			if r.ChangedAt.Unix() > 0 {
				out[i].ChangedAt = r.ChangedAt
			}
		}
		return nil
	})
	return out, asKelso(err)
}

// nameOf is a person as a confirmation names them.
func nameOf(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, user string) (string, error) {
	rows, err := q.TeamGetUser(ctx, string(wsp), user)
	if err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 || rows[0].DisplayName == "" {
		return user, nil
	}
	return rows[0].DisplayName + " (" + user + ")", nil
}

// AgentOfferStepUpDetails says what a person confirms who offers an agent of theirs. The offer derives it again.
func (s *Service) AgentOfferStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentOfferRequest) ([]string, error) {
	if err := checkOffer(req); err != nil {
		return nil, err
	}
	if req.Accept {
		if err := mayRunAgents(p); err != nil {
			return nil, err
		}
	}
	var out []string
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		a, scopes, err := s.offerable(ctx, q, p, agent)
		if err != nil {
			return err
		}
		pl, err := planOffer(ctx, q, p, req.Choice, false)
		if err != nil {
			return err
		}
		if err := s.handoverDetails(ctx, q, p, deref(a.OwnerUserID), a.ID, req.Choice, req.Accept, &pl); err != nil {
			return err
		}
		out = offerLines(a, scopes, pl, req)
		return err
	})
	if err != nil {
		return nil, asKelso(err)
	}
	return out, nil
}

// AgentAcceptStepUpDetails says what an owner or admin confirms who accepts an offer. Accepting derives it again.
func (s *Service) AgentAcceptStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentOfferAnswer) ([]string, error) {
	if err := mayRunAgents(p); err != nil {
		return nil, err
	}
	var out []string
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		o, a, err := openOffer(ctx, q, p.Workspace, agent, req.Offer, false)
		if err != nil {
			return err
		}
		view, err := s.offerView(ctx, q, p, o, a.Name, true)
		if err != nil {
			return err
		}
		pl, err := planOf(ctx, q, p.Workspace, view, false)
		if err != nil {
			return err
		}
		choice := core.ConnectionChoice{EveryShared: o.EveryShared}
		for _, c := range view.Given {
			choice.Connections = append(choice.Connections, string(c.ID))
		}
		if err := s.handoverDetails(ctx, q, p, o.OfferedBy, o.AgentID, choice, true, &pl); err != nil {
			return err
		}
		by, err := nameOf(ctx, q, p.Workspace, o.OfferedBy)
		out = acceptLines(a, by, view.Scopes, pl, req.Name)
		return err
	})
	if err != nil {
		return nil, asKelso(err)
	}
	return out, nil
}

// A former bundle follower now owns the offer's selection, so lending without a list carries both that selection and its limits.
func handoverLimits(stored []byte, every bool, given map[string][]string) (json.RawMessage, error) {
	var limits constraintSet
	if err := json.Unmarshal(stored, &limits); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	// Stored action caps live in named connection entries. An unrestricted list cannot represent them without dropping a limit.
	if every && len(limits.May) != 0 {
		return nil, errOfferLimited
	}
	choice := reachOfChoice(every, given)
	limits.Personal = false
	limits.Connections, limits.Except = choice.Connections, nil
	limits = intersect(limits, choice)
	slices.Sort(limits.Connections)
	b, err := json.Marshal(limits)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return b, nil
}

const handoverPersonRules = "Workspace rules about you no longer hold for the agent after handover; whoever accepts sees which rules change."
const handoverActionLimits = "Its logins limit actions on individual connections: name shared connections to keep those limits; every shared connection cannot keep them."

func namedHandover(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, agent string) (bool, error) {
	families, err := q.ListAgentAccessFamilies(ctx, string(wsp), agent)
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	for _, f := range families {
		row, err := q.GetTokenFamily(ctx, string(wsp), f.ID)
		if err != nil {
			return false, kelso.Wrap(problem.Internal, err, "")
		}
		var limits constraintSet
		if err := json.Unmarshal(row.Constraints, &limits); err != nil {
			return false, kelso.Wrap(problem.Internal, err, "")
		}
		if len(limits.May) > 0 {
			return true, nil
		}
	}
	return false, nil
}

func (s *Service) handoverWarnings(ctx context.Context, q *store.Queries, reader core.Principal, person, agent string,
	choice core.ConnectionChoice, accepting bool) ([]string, error) {
	if !accepting && !reader.HasScope(core.ScopeAdminPolicy) {
		return []string{handoverPersonRules}, nil
	}
	if s.handoverPolicy == nil {
		return nil, kelso.New(problem.Internal, "policy is not available for the handover confirmation")
	}
	rows, err := q.AgentOfferConnections(ctx, string(reader.Workspace), choice.EveryShared, choice.Connections)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	cons := make([]core.ConnectionRef, 0, len(rows))
	for _, c := range rows {
		cons = append(cons, core.ConnectionRef{ID: core.ConnectionID(c.ID), Label: c.Label, Connector: c.Connector, Env: c.Env, Scope: c.Scope})
	}
	return s.handoverPolicy.HandoverWarningsIn(ctx, q, reader.Workspace, person, agent, cons)
}

func (s *Service) handoverDetails(ctx context.Context, q *store.Queries, reader core.Principal, person, agent string,
	choice core.ConnectionChoice, accepting bool, pl *choicePlan) error {
	named, err := namedHandover(ctx, q, reader.Workspace, agent)
	if err != nil {
		return err
	}
	if named && choice.EveryShared {
		return errOfferLimited
	}
	if named {
		pl.handover = append(pl.handover, handoverActionLimits)
	}
	warnings, err := s.handoverWarnings(ctx, q, reader, person, agent, choice, accepting)
	pl.handover = append(pl.handover, warnings...)
	return err
}
