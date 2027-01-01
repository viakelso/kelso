package team

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// Proposer sends a change proposal to the broker that holds a connection (tunnelhub.Hub.Propose).
type Proposer interface {
	Propose(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error)
}

// Members is who may use a shared connection (14 Membership and policy): everyone in the workspace (no
// connection_members rows) or the listed users and agents of the workspace. A personal connection's members are its owner only.
type Members struct {
	Everyone bool
	Users    []core.UserID
	Agents   []core.AgentID
	// Roles are role members the data may hold; the API sets none.
	Roles []string
}

// ConnectionMembers implements core.TeamService: the users a connection lists (none: everyone may use it).
func (s *Service) ConnectionMembers(ctx context.Context, p core.Principal, con core.ConnectionID) ([]core.UserID, error) {
	m, err := s.Members(ctx, p, con)
	return m.Users, err
}

// Members returns who may use connection con (its id or label). For a personal connection it is its owner.
func (s *Service) Members(ctx context.Context, p core.Principal, con core.ConnectionID) (Members, error) {
	var out Members
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := managerOf(ctx, q, p); err != nil {
			return err
		}
		c, err := lockConnection(ctx, q, p.Workspace, con)
		if err != nil {
			return err
		}
		out, err = members(ctx, q, p.Workspace, c)
		return err
	})
	return out, internal(err)
}

func members(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, c store.MemberConnectionRow) (Members, error) {
	out := Members{Users: []core.UserID{}}
	if c.Scope == "personal" {
		if c.OwnerUserID != nil {
			out.Users = append(out.Users, core.UserID(*c.OwnerUserID))
		}
		return out, nil
	}
	rows, err := q.MemberListConnectionMembers(ctx, string(wsp), c.ID)
	if err != nil {
		return out, err
	}
	for _, r := range rows {
		switch {
		case r.AgentStatus != nil && *r.AgentStatus != "active":
			// An agent that was ended stays listed too.
		case r.AgentStatus != nil:
			out.Agents = append(out.Agents, core.AgentID(*r.PrincipalID))
		case r.PrincipalID != nil && r.UserStatus != nil && *r.UserStatus == core.UserLeft:
			// A member who left stays listed, admitting nobody (Membership.Visible wants an active user): dropping the
			// row would turn a list of one into no list, which is everyone (14 Members leaving: a narrowing).
		case r.PrincipalID != nil:
			out.Users = append(out.Users, core.UserID(*r.PrincipalID))
		case r.RoleName != nil:
			out.Roles = append(out.Roles, *r.RoleName)
		}
	}
	out.Everyone = len(rows) == 0 // a list of members who all left is nobody, not everyone
	return out, nil
}

// lockConnection locks the connection con names by its id or label (store.ConnectionByRef, as the API takes it).
func lockConnection(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID) (store.MemberConnectionRow, error) {
	c, ok, err := store.ConnectionByRef(ctx, q, string(wsp), string(con))
	if err != nil {
		return store.MemberConnectionRow{}, err
	}
	if !ok {
		return store.MemberConnectionRow{}, kelso.New(problem.NotFound, "connection")
	}
	rows, err := q.MemberConnection(ctx, string(wsp), c.ID)
	if err != nil {
		return store.MemberConnectionRow{}, err
	}
	if len(rows) != 1 || rows[0].Status == "removed" {
		return store.MemberConnectionRow{}, kelso.New(problem.NotFound, "connection")
	}
	return rows[0], nil
}

// SetConnectionMembers implements core.TeamService: the listed users, or everyone when the list is empty. A change
// that widens needs a step-up, which this call has none of: SetMembers takes one.
func (s *Service) SetConnectionMembers(ctx context.Context, p core.Principal, con core.ConnectionID, users []core.UserID) error {
	_, err := s.SetMembers(ctx, p, con, len(users) == 0, users, nil, nil)
	return err
}

// errNeedsStepUp is SetMembers' signal that the change widens and the step-up wasn't verified yet.
var errNeedsStepUp = errors.New("team: widening needs a step-up")

// SetMembers sets who may use a shared connection con (its id or label): everyone, or the listed active users and
// agents of the workspace. With nil agents those that are listed stay. A change that widens (everyone where some were listed, or one
// who wasn't listed) needs stepUp, called before the change; nil
// refuses a widening with step_up_required. A personal connection's members are its owner only, whoever asks
// (personal_connection), as the database also enforces.
func (s *Service) SetMembers(ctx context.Context, p core.Principal, con core.ConnectionID, everyone bool, users []core.UserID,
	agents []core.AgentID, stepUp func(context.Context) error) (Members, error) {
	if everyone && len(users)+len(agents) > 0 {
		return Members{}, kelso.New(problem.InvalidInput, "users: none with everyone")
	}
	want := Members{Everyone: everyone, Users: sortedSet(users), Agents: sortedSet(agents)}
	stepped := false
	for {
		out, err := s.setMembers(ctx, p, con, want, stepped)
		if !errors.Is(err, errNeedsStepUp) {
			if err == nil && s.cfg.CatalogChanged != nil {
				s.cfg.CatalogChanged()
			}
			return out, internal(err)
		}
		if stepped {
			return Members{}, kelso.New(problem.Conflict, "the members changed: retry")
		}
		if stepUp == nil {
			return Members{}, kelso.New(problem.StepUpRequired, "")
		}
		if err := stepUp(ctx); err != nil {
			return Members{}, err
		}
		stepped = true
	}
}

// sortedSet is list in order and without doubles; nil stays nil.
func sortedSet[T ~string](list []T) []T {
	out := slices.Clone(list)
	slices.Sort(out)
	return slices.Compact(out)
}

func idStrings[T ~string](list []T) []string {
	out := make([]string, len(list))
	for i, x := range list {
		out[i] = string(x)
	}
	return out
}

func (s *Service) setMembers(ctx context.Context, p core.Principal, con core.ConnectionID, want Members, stepped bool) (Members, error) {
	var out Members
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		if _, err := managerOf(ctx, q, p); err != nil {
			return err
		}
		c, err := lockConnection(ctx, q, p.Workspace, con)
		if err != nil {
			return err
		}
		if c.Scope == "personal" {
			return kelso.New(problem.PersonalConnection, "a personal connection's members are its owner only")
		}
		if len(want.Users) > 0 {
			active, err := q.MemberActiveUsers(ctx, string(p.Workspace), idStrings(want.Users))
			if err != nil {
				return err
			}
			if len(active) != len(want.Users) {
				return kelso.New(problem.InvalidInput, "users: every user must be an active member of the workspace")
			}
		}
		if len(want.Agents) > 0 {
			active, err := q.MemberActiveAgents(ctx, string(p.Workspace), idStrings(want.Agents))
			if err != nil {
				return err
			}
			if len(active) != len(want.Agents) { // a person's agent goes by its person
				return kelso.New(problem.InvalidInput, "agents: every one must be an active agent of the workspace")
			}
		}
		before, err := members(ctx, q, p.Workspace, c)
		if err != nil {
			return err
		}
		out = Members{Everyone: want.Everyone, Users: want.Users, Agents: want.Agents}
		if !want.Everyone && want.Agents == nil {
			out.Agents = before.Agents
		}
		if !out.Everyone && len(out.Users)+len(out.Agents) == 0 { // an empty list would be read as everyone
			return kelso.New(problem.InvalidInput, "users: at least one, or everyone")
		}
		if out.Users == nil {
			out.Users = []core.UserID{}
		}
		widening := !before.Everyone && (out.Everyone || slices.ContainsFunc(out.Users, func(u core.UserID) bool { return !slices.Contains(before.Users, u) }) ||
			slices.ContainsFunc(out.Agents, func(a core.AgentID) bool { return !slices.Contains(before.Agents, a) }))
		if widening && !stepped {
			return errNeedsStepUp
		}
		if _, err := q.MemberClearConnectionMembers(ctx, string(p.Workspace), c.ID); err != nil {
			return err
		}
		for _, id := range append(idStrings(out.Users), idStrings(out.Agents)...) {
			if err := q.MemberAddConnectionMember(ctx, string(p.Workspace), ids.New(ids.PrefixMember), c.ID, &id); err != nil {
				return err
			}
		}
		fields := map[string]any{"connection": c.ID, "everyone": out.Everyone, "users": out.Users, "widening": widening}
		if len(out.Agents) > 0 {
			fields["agents"] = out.Agents
		}
		return s.audit(ctx, q, p, core.AuditAdmin, audit.EventConnectionMembersChanged, fields)
	})
	return out, err
}

// disableAtBroker narrows a connection's record at its broker to disabled (14 Members leaving: a narrowing change
// brokers apply at once) and records what the broker applied. It reports whether the broker applied it. A record that is
// disabled already is sent too: only the broker's outcome confirms the stop, which is c.Stops. A broker that has no such
// connection has nothing left to disable: that counts as well, and is recorded as such.
func (s *Service) disableAtBroker(ctx context.Context, wsp core.WorkspaceID, c store.Connection) bool {
	d := sha256.Sum256(c.Record)
	if s.cfg.Hub == nil || len(c.Record) == 0 || c.BrokerID == nil || !bytes.Equal(d[:], c.RecordDigest) {
		return false
	}
	rec, err := brokerlocal.DecodeRecord(c.Record)
	if err != nil || rec.ID != c.ID {
		s.cfg.Log.Warn("disable at the broker: the stored record", "connection", c.ID, "err", fmt.Sprint(err))
		return false
	}
	rec.Status = brokerlocal.StatusDisabled
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		return false
	}
	brk := core.BrokerID(*c.BrokerID)
	out, err := s.cfg.Hub.Propose(ctx, wsp, brk, &brokerv1.ChangeProposal{ChangeId: ids.New(ids.PrefixChange),
		Kind: brokerv1.ChangeProposal_NARROW, ConnectionId: c.ID, Object: obj})
	if err == nil && out.NoConnection(c.ID) {
		told := false
		if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
			told, err = routing.DeletedAtBroker(ctx, q, s.cfg.Audit, wsp, brk, c.ID, out.Place(), s.now())
			return err
		}); err != nil {
			s.cfg.Log.Warn("disable at the broker: record", "connection", c.ID, "err", err.Error())
			return false
		}
		return told
	}
	if err != nil || (out.GetStatus() != brokerlocal.OutcomeApplied && out.GetStatus() != brokerlocal.OutcomeClipped) {
		s.cfg.Log.Warn("disable at the broker", "connection", c.ID, "code", string(kelso.CodeOf(err)), "status", out.GetStatus())
		return false
	}
	if err := s.tx(ctx, wsp, func(q *store.Queries) error {
		if _, err := routing.Applied(ctx, q, wsp, brk, c.ID, rec, obj, out.Place(), s.now()); err != nil {
			return err
		}
		_, err := q.ConnectionStopConfirmed(ctx, store.ConnectionStopConfirmedParams{Stop: c.Stops, Run: out.Place().Run, Revision: out.Place().Revision,
			WorkspaceID: string(wsp), ID: c.ID, BrokerID: *c.BrokerID})
		return err
	}); err != nil {
		s.cfg.Log.Warn("disable at the broker: record", "connection", c.ID, "err", err.Error())
	}
	return true
}
