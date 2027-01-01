package tokens

import (
	"cmp"
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// TokenAdmin: what a caller may see and change is its own lineage. A user's web session sees everything rooted at
// the user. A token sees its own family and the families below it, the agents its principal registered, and the
// sessions created in its lineage (by an ancestor, by itself or by a descendant). An app's token acts as its user, but of the
// user's agents it sees only those that the app registered. Everything else is not_found, so ids of other lineages can't
// be probed.

var errNotFound = func(what string) error { return kelso.New(problem.NotFound, what) }

// caller is the resolved view of a TokenAdmin caller.
type caller struct {
	p      core.Principal
	web    bool
	root   core.PrincipalID
	lin    *lineage // token callers only
	family []string // token callers: the ids of their family and its descendants
}

// asCaller runs fn in the caller's workspace, once the caller was checked again there. It ends as VerifyAccess and Current do:
// what was stopped since the caller was admitted is over, and only a proven caller is told a cause.
func (s *Service) asCaller(ctx context.Context, p core.Principal, fn func(q *store.Queries, c *caller) error) error {
	st := s.standing(ctx, p.Workspace)
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		c, err := s.admitted(ctx, q, p, st)
		if err != nil {
			return err
		}
		return fn(q, c)
	})
	return st.Fault(asKelso(err), p.DPoP)
}

func (s *Service) admitted(ctx context.Context, q *store.Queries, p core.Principal, st core.Standing) (*caller, error) {
	c, err := s.resolveCaller(ctx, q, p, st)
	if refused := late(err); refused != nil && !p.DPoP {
		return nil, refused.unproven()
	}
	if err != nil {
		return nil, err
	}
	if st.Epoch != p.ManagedEpoch {
		return nil, errRevoked
	}
	return c, nil
}

// resolveCaller checks the caller again in the transaction; st is what standing said before it.
func (s *Service) resolveCaller(ctx context.Context, q *store.Queries, p core.Principal, st core.Standing) (*caller, error) {
	if ids.Check(ids.PrefixWorkspace, string(p.Workspace)) != nil {
		return nil, kelso.New(problem.Unauthenticated, "")
	}
	if p.Family == "" {
		if err := webUser(p); err != nil {
			return nil, kelso.New(problem.Unauthenticated, "")
		}
		if _, refusal := st.Check(core.ManagedSide{}); refusal != nil { // nobody signs in to a managed workspace on the web
			return nil, refusal
		}
		return &caller{p: p, web: true, root: p.ID}, nil
	}
	l, err := s.loadLineage(ctx, q, p.Workspace, string(p.Family), st)
	if err != nil {
		return nil, err
	}
	if l.leaf().PrincipalID != string(p.ID) {
		return nil, kelso.New(problem.Unauthenticated, "")
	}
	tree, err := q.ListTokenFamilyTree(ctx, string(p.Workspace), "", maxPageSize*5, string(p.Family))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	c := &caller{p: p, root: l.root, lin: l}
	for _, f := range tree {
		c.family = append(c.family, f.TokenFamily.ID)
	}
	return c, nil
}

// app is the app that acts as its user here, "" for the user and for an agent, also for one that an app made.
func (c *caller) app() string {
	if c.p.ID != c.root {
		return ""
	}
	return c.p.App
}

// by names the caller in the audit log: an app by its own id, since its principal is the user.
func (c *caller) by() string { return cmp.Or(c.app(), string(c.p.ID)) }

// ownerUnder is the owner of an agent that is registered in a chain from root: its person, or nobody in the chain of an agent of
// the workspace.
func ownerUnder(root core.PrincipalID) *string {
	if root.Kind() != ids.KindUser {
		return nil
	}
	return strPtr(string(root))
}

// belongsTo reports whether the agent has the owner that an agent in a chain from root has. Which of the workspace's agents a
// helper is from, its parent says.
func belongsTo(a store.Agent, root core.PrincipalID) bool {
	owner := ownerUnder(root)
	return (a.OwnerUserID == nil) == (owner == nil) && deref(a.OwnerUserID) == deref(owner)
}

// withOwner adds the agent's person to the fields of an audit entry, and nothing for an agent of the workspace.
func withOwner(key string, a store.Agent, fields map[string]any) map[string]any {
	if a.OwnerUserID != nil {
		fields[key] = *a.OwnerUserID
	}
	return fields
}

// hasAgent reports whether the agent is the caller's to see and remove.
func (c *caller) hasAgent(a store.Agent) bool {
	if !belongsTo(a, c.root) {
		return false
	}
	own := a.ParentID == deref(a.OwnerUserID) && a.AppID == nil // it has an access of its own (CreateAgentLogin)
	return c.web || a.ParentID == string(c.p.ID) && (c.app() == "" || deref(a.AppID) == c.app()) || own && isDevice(c.p)
}

// isDevice reports whether p is a person's signed-in CLI itself, and nothing that was lent from it.
func isDevice(p core.Principal) bool {
	return p.App == "" && p.Kind == ids.KindDevice && p.Family != "" && len(p.Chain.IDs) == 2
}

func (c *caller) seesSession(ws store.WorkSession) bool {
	if ws.RootPrincipalID != string(c.root) {
		return false
	}
	if c.web {
		return true
	}
	if ws.CreatorFamilyID == nil {
		return deref(ws.CreatorPrincipalID) == string(c.root) && ws.ID == string(c.p.Session)
	}
	return slices.Contains(c.lin.familyIDs(), *ws.CreatorFamilyID) || slices.Contains(c.family, *ws.CreatorFamilyID)
}

func pageOf(pg core.TokenPage) (string, int32, error) {
	lim := pg.Limit
	switch {
	case lim == 0:
		lim = defaultPageSize
	case lim < 0 || lim > maxPageSize:
		return "", 0, kelso.New(problem.InvalidInput, "limit")
	}
	if pg.Cursor != "" && ids.Check(ids.PrefixFamily, pg.Cursor) != nil && ids.Check(ids.PrefixAgent, pg.Cursor) != nil {
		return "", 0, kelso.New(problem.CursorInvalid, "")
	}
	return pg.Cursor, int32(lim), nil
}

// familyView is f, which ends at end (kelso_family_end; seconds since 1970, 0: never) and follows bundles.
func familyView(f store.TokenFamily, end int64, bundles []store.ListFollowedBundlesRow) core.TokenFamily {
	var conns []string
	var follows []core.Named
	for _, b := range bundles {
		conns, follows = append(conns, b.Connections...), append(follows, core.Named{ID: b.BundleID, Name: b.Name})
	}
	cs, err := reached(f.Constraints, f.Reach, conns)
	if err != nil { // every use of it is refused: an empty set would show it as a login without a limit
		cs = constraintSet{Connections: []string{emptyMark}, Ops: []string{emptyMark}}
	}
	v := core.TokenFamily{
		ID: core.FamilyID(f.ID), Principal: core.PrincipalID(f.PrincipalID), Parent: core.FamilyID(deref(f.ParentFamilyID)),
		Level: core.Level(f.Level), Scopes: f.Scopes, Constraints: cs.toCore(f.CreatedAt, nil), LimitsUnreadable: err != nil,
		Reach: f.Reach, Follows: follows,
		Session: core.SessionID(deref(f.Wsid)), ClientID: deref(f.ClientID), DPoP: f.DpopJkt != nil,
		CreatedAt: f.CreatedAt, ExpiresAt: endOf(end, nil), RevokedAt: f.RevokedAt,
	}
	return v
}

func familyViews(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, fams []store.TokenFamily, ends []int64) ([]core.TokenFamily, error) {
	bundles, err := followed(ctx, q, wsp, fams)
	if err != nil {
		return nil, err
	}
	out := make([]core.TokenFamily, len(fams))
	for i, f := range fams {
		out[i] = familyView(f, ends[i], bundles[f.ID])
	}
	return out, nil
}

// ListFamilies implements core.TokenAdmin.
func (s *Service) ListFamilies(ctx context.Context, p core.Principal, pg core.TokenPage) ([]core.TokenFamily, string, error) {
	after, lim, err := pageOf(pg)
	if err != nil {
		return nil, "", err
	}
	var out []core.TokenFamily
	err = s.asCaller(ctx, p, func(q *store.Queries, c *caller) error {
		if c.web {
			root := string(c.root)
			rows, err := q.ListTokenFamiliesByRoot(ctx, string(p.Workspace), &root, after, lim+1)
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			fams, ends := make([]store.TokenFamily, len(rows)), make([]int64, len(rows))
			for i, r := range rows {
				fams[i], ends[i] = r.TokenFamily, r.EndsAt
			}
			out, err = familyViews(ctx, q, p.Workspace, fams, ends)
			return err
		}
		rows, err := q.ListTokenFamilyTree(ctx, string(p.Workspace), after, lim+1, string(p.Family))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		fams, ends := make([]store.TokenFamily, len(rows)), make([]int64, len(rows))
		for i, r := range rows {
			fams[i], ends[i] = r.TokenFamily, r.EndsAt
		}
		out, err = familyViews(ctx, q, p.Workspace, fams, ends)
		return err
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > int(lim) {
		out = out[:lim]
		next = string(out[len(out)-1].ID)
	}
	return out, next, nil
}

// stopAs is asCaller for whatever ends an access, run again after a deadlock.
func (s *Service) stopAs(ctx context.Context, p core.Principal, fn func(q *store.Queries, c *caller) error) error {
	return store.AgainAfterDeadlock(func() error { return s.asCaller(ctx, p, fn) })
}

// RevokeFamilyAs implements core.TokenAdmin.
func (s *Service) RevokeFamilyAs(ctx context.Context, p core.Principal, fam core.FamilyID) error {
	if ids.Check(ids.PrefixFamily, string(fam)) != nil {
		return errNotFound("family")
	}
	var revoked []string
	err := s.stopAs(ctx, p, func(q *store.Queries, c *caller) error {
		f, err := q.GetTokenFamily(ctx, string(p.Workspace), string(fam))
		if err != nil {
			if store.IsNotFound(err) {
				return errNotFound("family")
			}
			return kelso.Wrap(problem.Internal, err, "")
		}
		if deref(f.RootPrincipalID) != string(c.root) || (!c.web && !slices.Contains(c.family, f.ID)) {
			return errNotFound("family")
		}
		revoked, err = s.revokeTree(ctx, q, p.Workspace, f.ID, "revoked by "+c.by())
		return err
	})
	if err == nil && len(revoked) > 0 {
		accessuse.Count(ctx)
	}
	return err
}

// ListAgents implements core.TokenAdmin.
func (s *Service) ListAgents(ctx context.Context, p core.Principal, pg core.TokenPage) ([]core.AgentRecord, string, error) {
	after, lim, err := pageOf(pg)
	if err != nil {
		return nil, "", err
	}
	var out []core.AgentRecord
	err = s.asCaller(ctx, p, func(q *store.Queries, c *caller) error {
		var rows []store.Agent
		app := c.app()
		switch {
		case c.web:
			rows, err = q.ListAgentsByOwner(ctx, string(p.Workspace), string(c.root), after, lim+1)
		case app != "":
			rows, err = q.ListAgentsByApp(ctx, store.ListAgentsByAppParams{WorkspaceID: string(p.Workspace), ParentID: string(p.ID),
				AppID: &app, After: after, Lim: lim + 1})
		case isDevice(p):
			rows, err = q.ListAgentsForDevice(ctx, store.ListAgentsForDeviceParams{WorkspaceID: string(p.Workspace), Device: string(p.ID),
				OwnerUserID: string(c.root), After: after, Lim: lim + 1})
		default:
			rows, err = q.ListAgentsByParent(ctx, string(p.Workspace), string(p.ID), after, lim+1)
		}
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, a := range rows {
			out = append(out, agentView(a))
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(out) > int(lim) {
		out = out[:lim]
		next = string(out[len(out)-1].ID)
	}
	return out, next, nil
}

func agentView(a store.Agent) core.AgentRecord {
	return core.AgentRecord{ID: core.AgentID(a.ID), Name: a.Name, Parent: core.PrincipalID(a.ParentID), JKT: a.Jkt, CreatedAt: a.CreatedAt}
}

// agentNameRule is what a refused agent name is answered with.
const agentNameRule = "name: 1 to 64 letters, digits, dots, hyphens or underscores, for example my-agent"

// validAgentName accepts 1–64 characters of letters, digits, '.', '_' and '-'.
func validAgentName(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// CreateAgent implements core.TokenAdmin (05 Agent identity, step 2): the minting client registers the agent and the
// thumbprint of the key it generated for it; the agent is owned by the caller's root user.
func (s *Service) CreateAgent(ctx context.Context, p core.Principal, name, jkt string, bundles ...string) (core.AgentRecord, error) {
	if !validAgentName(name) {
		return core.AgentRecord{}, kelso.New(problem.InvalidInput, agentNameRule)
	}
	if !validJKT(jkt) {
		return core.AgentRecord{}, kelso.New(problem.InvalidInput, "jkt")
	}
	switch p.Kind {
	case ids.KindUser, ids.KindDevice, ids.KindAgent:
	default:
		return core.AgentRecord{}, kelso.New(problem.InsufficientScope, "agents are registered by users, devices or agents")
	}
	if len(p.Chain.IDs) >= MaxChainLen {
		return core.AgentRecord{}, kelso.New(problem.InvalidInput, "delegation too deep")
	}
	var out core.AgentRecord
	err := s.asCaller(ctx, p, func(q *store.Queries, c *caller) error {
		a, err := q.InsertAgent(ctx, store.InsertAgentParams{
			WorkspaceID: string(p.Workspace), ID: ids.New(ids.PrefixAgent), ParentID: string(p.ID), AppID: strPtr(c.app()),
			OwnerUserID: ownerUnder(c.root), Name: name, Jkt: jkt,
		})
		if err != nil {
			if store.IsUniqueViolation(err) {
				return kelso.New(problem.Conflict, "an agent with this name exists under this parent")
			}
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = agentView(a)
		if len(bundles) > 0 {
			if err := noteBundles(ctx, q, p, a.ID, bundles); err != nil {
				return err
			}
		}
		return s.appendAudit(ctx, q, p.Workspace, "agent.created", withOwner("owner", a, map[string]any{"agent": a.ID, "parent": a.ParentID,
			"by": c.by(), "jkt": jkt}))
	})
	return out, err
}

// DeleteAgent implements core.TokenAdmin: the agent is revoked and every family it holds, with their subtrees.
func (s *Service) DeleteAgent(ctx context.Context, p core.Principal, agent core.AgentID) error {
	if ids.Check(ids.PrefixAgent, string(agent)) != nil {
		return errNotFound("agent")
	}
	return s.stopAs(ctx, p, func(q *store.Queries, c *caller) error {
		a, err := q.GetAgent(ctx, string(p.Workspace), string(agent))
		if err != nil {
			if store.IsNotFound(err) {
				return errNotFound("agent")
			}
			return kelso.Wrap(problem.Internal, err, "")
		}
		if !c.hasAgent(a) || a.Status != "active" {
			return errNotFound("agent")
		}
		return s.endAgent(ctx, q, p.Workspace, a, c.by())
	})
}

// endAgent revokes the agent and every family it holds, with their subtrees.
func (s *Service) endAgent(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, a store.Agent, by string) error {
	if _, err := q.RevokeAgent(ctx, string(wsp), a.ID); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	now, reason := s.now(), "agent deleted"
	revoked, err := q.RevokePrincipalFamilyTrees(ctx, &now, &reason, string(wsp), a.ID)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if err := s.afterRevoke(ctx, q, wsp, revoked, reason); err != nil {
		return err
	}
	return s.appendAudit(ctx, q, wsp, "agent.deleted", withOwner("user", a, map[string]any{"agent": a.ID, "by": by}))
}

func sessionView(ws store.WorkSession) core.WorkSession {
	return core.WorkSession{
		ID: core.SessionID(ws.ID), Taint: core.Taint(ws.Taint), ConfMax: ws.ConfMax, CreatedAt: ws.CreatedAt,
		ExpiresAt: ws.ExpiresAt, ClosedAt: ws.ClosedAt,
	}
}

// CreateSession implements core.TokenAdmin: users and devices only, not an app acting for one (05 Work sessions). An
// agent gets session_inherit_required: it can't start a clean session.
func (s *Service) CreateSession(ctx context.Context, p core.Principal, req core.SessionRequest) (core.WorkSession, error) {
	switch p.Kind {
	case ids.KindUser, ids.KindDevice:
	case ids.KindAgent:
		return core.WorkSession{}, kelso.New(problem.SessionInheritRequired, "")
	default:
		return core.WorkSession{}, kelso.New(problem.InsufficientScope, "sessions:create")
	}
	if p.App != "" { // an app acts as its user, and needs a policy rule that doesn't exist yet
		return core.WorkSession{}, kelso.New(problem.InsufficientScope, "sessions:create")
	}
	taint := req.Taint
	switch taint {
	case "":
		taint = core.TaintNone
	case core.TaintNone, core.TaintBase, core.TaintHigh:
	default:
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "taint")
	}
	ttl := req.TTL
	switch {
	case ttl == 0:
		ttl = s.cfg.SessionMax
	case ttl < time.Minute || ttl > s.cfg.SessionMax:
		return core.WorkSession{}, kelso.New(problem.InvalidInput, "ttl")
	}
	var out core.WorkSession
	err := s.asCaller(ctx, p, func(q *store.Queries, c *caller) error {
		now := s.now()
		params := store.InsertWorkSessionParams{
			WorkspaceID: string(p.Workspace), ID: ids.New(ids.PrefixSession), RootPrincipalID: string(c.root),
			Taint: string(taint), ConfMax: "public", CreatedAt: now, ExpiresAt: now.Add(ttl),
		}
		if c.web {
			params.CreatorPrincipalID = strPtr(string(c.root))
		} else {
			params.CreatorFamilyID = strPtr(string(p.Family))
		}
		ws, err := q.InsertWorkSession(ctx, params)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		out = sessionView(ws)
		return s.appendAudit(ctx, q, p.Workspace, "session.created", map[string]any{"session": ws.ID, "by": string(p.ID), "taint": ws.Taint})
	})
	return out, err
}

func (s *Service) visibleSession(ctx context.Context, q *store.Queries, c *caller, id core.SessionID) (store.WorkSession, error) {
	if ids.Check(ids.PrefixSession, string(id)) != nil {
		return store.WorkSession{}, errNotFound("session")
	}
	ws, err := q.GetWorkSession(ctx, string(c.p.Workspace), string(id))
	if err != nil {
		if store.IsNotFound(err) {
			return store.WorkSession{}, errNotFound("session")
		}
		return store.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
	}
	if !c.seesSession(ws) && ws.ID != string(c.p.Session) {
		return store.WorkSession{}, errNotFound("session")
	}
	return ws, nil
}

// GetSession implements core.TokenAdmin.
func (s *Service) GetSession(ctx context.Context, p core.Principal, id core.SessionID) (core.WorkSession, error) {
	var out core.WorkSession
	err := s.asCaller(ctx, p, func(q *store.Queries, c *caller) error {
		ws, err := s.visibleSession(ctx, q, c, id)
		if err != nil {
			return err
		}
		out = sessionView(ws)
		return nil
	})
	return out, err
}

// CloseSession implements core.TokenAdmin. Closing narrows, so a session (or token) in the lineage suffices. It closes the
// sessions this one went on in too: whoever names an app's earlier session means to end its access, not a part of it.
func (s *Service) CloseSession(ctx context.Context, p core.Principal, id core.SessionID) error {
	ended := false
	err := s.asCaller(ctx, p, func(q *store.Queries, c *caller) error {
		ws, err := s.visibleSession(ctx, q, c, id)
		if err != nil {
			return err
		}
		now := s.now()
		for next := &ws.ID; next != nil; {
			// The update waits for a renewal that is continuing the session, and returns the row with continued_by.
			closed, err := q.CloseWorkSession(ctx, &now, string(p.Workspace), *next)
			switch {
			case store.IsNotFound(err): // already closed
				if closed, err = q.GetWorkSession(ctx, string(p.Workspace), *next); err != nil {
					return kelso.Wrap(problem.Internal, err, "")
				}
			case err != nil:
				return kelso.Wrap(problem.Internal, err, "")
			default:
				ended = true
				if err := s.appendAudit(ctx, q, p.Workspace, "session.closed", map[string]any{"session": closed.ID, "by": c.by()}); err != nil {
					return err
				}
			}
			next = closed.ContinuedBy
		}
		return nil
	})
	if err == nil && ended {
		accessuse.Count(ctx)
	}
	return err
}
