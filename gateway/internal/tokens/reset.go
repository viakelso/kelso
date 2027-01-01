package tokens

import (
	"context"
	"errors"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	agentKeyCodeTTL   = 10 * time.Minute
	agentKeyCodeTries = 5
	// resetReason is the revocation reason of what a reset ends. The watches read it (WatchesOfRevokedFamilies).
	resetReason = "credentials_reset"
)

var (
	errAgentKeyCode = kelso.New(problem.InvalidInput, "code: it is wrong, used or older than 10 minutes, or there were too many wrong "+
		"ones; whoever looks after the agent can ask for another one")
	errNoAccessToReset = kelso.New(problem.Conflict, "the agent has no login of its own, or it has ended: give it a new one")
	errSameAgentKey    = kelso.New(problem.InvalidInput, "this is the key that was replaced: make a new one")
)

// ownAgentOf reads an active agent of the user p for them to reset.
func ownAgentOf(ctx context.Context, q *store.Queries, p core.Principal, agent core.AgentID) (store.Agent, error) {
	user, err := accountUser(p)
	if err != nil {
		return store.Agent{}, err
	}
	if ids.Check(ids.PrefixAgent, string(agent)) != nil {
		return store.Agent{}, errNotFound("agent")
	}
	a, err := q.GetAgent(ctx, string(p.Workspace), string(agent))
	switch {
	case store.IsNotFound(err), err == nil && (deref(a.OwnerUserID) != user || a.Status != "active"):
		return store.Agent{}, errNotFound("agent")
	case err != nil:
		return store.Agent{}, kelso.Wrap(problem.Internal, err, "")
	}
	return a, nil
}

// AgentResetStepUpDetails says what a person confirms who gives an agent a new key.
func (s *Service) AgentResetStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID) ([]string, error) {
	var out []string
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := ownAgentOf(ctx, q, p, agent)
		if err != nil {
			return err
		}
		out = []string{
			"Agent: " + a.Name + " (" + a.ID + ")",
			"Stops at once: its key and logins, what it is doing, what waits for an approval, and its watches",
			"Stays: its limits, its end and what it may do, for whoever enters the code on its machine within 10 minutes",
		}
		return nil
	})
	return out, asKelso(err)
}

// ResetAgentKey implements core.DeviceAdmin. The HTTP layer has verified the step-up. Everything begun with the old key belongs to a
// family that is revoked here, so that whatever asks whether its access still lives refuses it for good; no check has to know of
// resets. The limits and all else that a person chose, and the line of sessions, go over to the families that follow.
func (s *Service) ResetAgentKey(ctx context.Context, p core.Principal, agent core.AgentID) (core.AgentKeyCode, error) {
	return s.resetKey(ctx, p, func(q *store.Queries) (store.Agent, error) { return ownAgentOf(ctx, q, p, agent) })
}

// resetKey resets the agent that find reads, which refuses one that isn't p's to reset. An agent of the workspace whose access has
// ended starts a new one: nobody could give it a login otherwise, and with another agent its choice, the member lists that name it
// and the rules about its id would be lost.
func (s *Service) resetKey(ctx context.Context, p core.Principal, find func(q *store.Queries) (store.Agent, error)) (core.AgentKeyCode, error) {
	var out core.AgentKeyCode
	err := s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		a, err := find(q)
		if err != nil {
			return err
		}
		fams, err := s.lockAgentAccess(ctx, q, p.Workspace, &a)
		if err != nil {
			return err
		}
		if a.Status != "active" {
			return errNotFound("agent")
		}
		ofWorkspace := a.OwnerUserID == nil
		if ofWorkspace {
			if err := core.ShownMatches(ctx, resetLines(a, len(fams) > 0)); err != nil {
				return err
			}
		} else if len(fams) == 0 {
			return errNoAccessToReset
		}
		goesOn, err := s.replaceAccess(ctx, q, p.Workspace, a.ID, fams)
		if err == nil && len(goesOn) == 0 && ofWorkspace {
			goesOn, err = s.renewAccess(ctx, q, p.Workspace, a.ID)
		}
		if err != nil {
			return err
		}
		if len(goesOn) == 0 {
			return errNoAccessToReset
		}
		if err := q.WatchesOfAgentBeforeReset(ctx, s.now(), string(p.Workspace), a.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if out, err = s.putKeyCode(ctx, q, p.Workspace, a.ID); err != nil {
			return err
		}
		return s.appendAudit(ctx, q, p.Workspace, "agent.credentials_reset", map[string]any{"agent": a.ID, "by": string(p.ID),
			"jkt": a.Jkt, "goes_on": goesOn})
	})
	if err != nil {
		return core.AgentKeyCode{}, asKelso(err)
	}
	return out, nil
}

// putKeyCode stores a new code for the agent's machine, in place of one before.
func (s *Service) putKeyCode(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, agent string) (core.AgentKeyCode, error) {
	code := NewUserCode()
	ends, err := q.PutAgentKeyCode(ctx, string(wsp), agent, HashSecret(NormalizeUserCode(code)), int32(agentKeyCodeTTL/time.Second))
	if err != nil {
		return core.AgentKeyCode{}, kelso.Wrap(problem.Internal, err, "")
	}
	return core.AgentKeyCode{Code: code, ExpiresAt: ends}, nil
}

// lockAgentAccess locks the agent, whose row it reads again, and all its families, and returns the living ones of its own accesses.
// The families come first, as a renewal takes them; whoever waited for the agent locks also those made meanwhile.
func (s *Service) lockAgentAccess(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, a *store.Agent) ([]store.ListAgentAccessFamiliesRow, error) {
	if _, err := q.LockPrincipalFamilies(ctx, string(wsp), a.ID); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	locked, err := q.LockAgent(ctx, string(wsp), a.ID)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	*a = locked
	if _, err := q.LockPrincipalFamilies(ctx, string(wsp), a.ID); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	fams, err := q.ListAgentAccessFamilies(ctx, string(wsp), a.ID)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return fams, nil
}

// replaceAccess revokes every family of the agent with all that hangs on it, and lets each access of fams, with its newest family for
// each further resource, go on in a new family that waits for a key. It returns which goes on in which.
func (s *Service) replaceAccess(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, agent string,
	fams []store.ListAgentAccessFamiliesRow) (map[string]string, error) {
	// The sessions first: a revocation closes those that the revoked families started.
	next, session := map[string]string{}, map[string]string{}
	for _, f := range fams {
		if f.ParentFamilyID != nil {
			continue
		}
		id := ids.New(ids.PrefixFamily)
		if f.Wsid != nil {
			old, err := lockSession(ctx, q, wsp, *f.Wsid)
			if err != nil {
				return nil, err
			}
			if old.ClosedAt != nil { // closed meanwhile: that stopped the agent for good
				continue
			}
			ws, err := s.followSession(ctx, q, wsp, old, &id, id, s.accessTTL(core.LevelStandard))
			if err != nil {
				return nil, err
			}
			session[id] = ws.ID
		}
		next[f.ID] = id
	}
	now, reason := s.now(), resetReason
	revoked, err := q.RevokePrincipalFamilyTrees(ctx, &now, &reason, string(wsp), agent)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if err := s.afterRevoke(ctx, q, wsp, revoked, reason); err != nil {
		return nil, err
	}
	type further struct{ parent, resource string }
	done := map[further]bool{}
	for _, f := range fams {
		id, parent := next[f.ID], (*string)(nil)
		if f.ParentFamilyID != nil {
			above, ok := next[*f.ParentFamilyID]
			k := further{above, deref(f.Resource)}
			if !ok || done[k] {
				continue
			}
			id, parent, done[k] = ids.New(ids.PrefixFamily), &above, true
			next[f.ID], session[id] = id, session[above]
		} else if id == "" {
			continue
		}
		if _, err := q.FollowFamily(ctx, id, parent, string(wsp), f.ID); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if err := q.CarryBundles(ctx, id, string(wsp), f.ID); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if err := q.FollowUse(ctx, string(wsp), id, f.ID); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if err := q.CarryEndsTold(ctx, id, string(wsp), f.ID); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		if ws := session[id]; ws != "" {
			if _, err := q.MoveFamilySession(ctx, ws, string(wsp), id); err != nil {
				return nil, kelso.Wrap(problem.Internal, err, "")
			}
		}
	}
	return next, nil
}

// renewAccess starts a new access for an agent of the workspace in place of its last one, which has ended, with the same rights and age
// rules. It waits for a key. Its session is a new one with everything that the agent ever read, so that an end cleans nothing. It
// returns which goes on in which, nothing if the agent never had an access.
func (s *Service) renewAccess(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, agent string) (map[string]string, error) {
	rows, err := q.LastAgentAccess(ctx, string(wsp), agent)
	if err != nil || len(rows) == 0 {
		return nil, asKelso(err)
	}
	marks, err := q.AgentMarks(ctx, string(wsp), agent)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	top := ids.New(ids.PrefixFamily)
	now := s.now()
	ws, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp), ID: ids.New(ids.PrefixSession), RootPrincipalID: agent,
		CreatorFamilyID: &top, Taint: marks.Taint, ConfMax: marks.ConfMax, CreatedAt: now, ExpiresAt: now.Add(s.cfg.SessionMax)})
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	if err := s.appendAudit(ctx, q, wsp, "session.created", map[string]any{"session": ws.ID, "family": top, "taint": ws.Taint, "conf_max": ws.ConfMax}); err != nil {
		return nil, err
	}
	next, done := map[string]string{}, map[string]bool{}
	for _, f := range rows {
		id, parent := top, (*string)(nil)
		if f.ID != rows[0].ID {
			if done[deref(f.Resource)] {
				continue
			}
			id, parent, done[deref(f.Resource)] = ids.New(ids.PrefixFamily), &top, true
		}
		if _, err := q.RenewAccess(ctx, store.RenewAccessParams{ID: id, Parent: parent, Wsid: ws.ID, WorkspaceID: string(wsp), Was: f.ID}); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		next[f.ID] = id
	}
	return next, nil
}

// lockSession locks the session that id goes on in, so that a taint raised meanwhile is copied too.
func lockSession(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, id string) (store.WorkSession, error) {
	for {
		ws, err := q.LockWorkSession(ctx, string(wsp), id)
		if err != nil {
			return store.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
		if ws.ContinuedBy == nil {
			return ws, nil
		}
		id = *ws.ContinuedBy
	}
}

// BindAgentKey implements core.DeviceAdmin.
func (s *Service) BindAgentKey(ctx context.Context, wsp core.WorkspaceID, agent core.AgentID, req core.AgentKeyRequest) ([]core.AgentLogin, error) {
	if req.DPoP == "" {
		return nil, kelso.New(problem.InvalidDPoP, "proof required")
	}
	pr, err := s.verifyProof(ctx, proofInput{wsp: wsp, proof: req.DPoP, method: req.Method, url: req.URL})
	if errors.Is(err, errUseNonce) {
		return nil, &kelso.Error{Code: problem.InvalidDPoP, Detail: "use_dpop_nonce", Err: &core.NonceWanted{Workspace: wsp}}
	}
	if err != nil {
		return nil, dpopKelsoErr(err)
	}
	code := NormalizeUserCode(req.Code)
	if ids.Check(ids.PrefixAgent, string(agent)) != nil || code == "" {
		return nil, errAgentKeyCode
	}
	var out []core.AgentLogin
	missed := false
	st, err := s.withLiveRefreshIDs(ctx, wsp, func(q *store.Queries, st core.Standing, fresh *refreshIDs) error {
		out, missed = nil, false
		a := store.Agent{ID: string(agent)}
		// Read first without a lock: a stranger who knows the agent's id must not be able to hold it up.
		if waits, err := q.AgentAwaitsKey(ctx, string(wsp), a.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		} else if !waits {
			return errAgentKeyCode
		}
		fams, err := s.lockAgentAccess(ctx, q, wsp, &a)
		if err != nil {
			return err
		}
		kc, err := q.LockAgentKeyCode(ctx, string(wsp), a.ID)
		switch {
		case store.IsNotFound(err):
			return errAgentKeyCode
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		case a.Status != "active" || !kc.InTime || kc.Attempts >= agentKeyCodeTries:
			return errAgentKeyCode
		case !SecretMatches(code, kc.CodeHash):
			missed = true // counted, so the transaction has to commit
			if err := q.MissAgentKeyCode(ctx, string(wsp), a.ID); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			return nil
		}
		if hmacEqual(pr.jkt, a.Jkt) {
			return errSameAgentKey
		}
		if err := s.spend(&pr); err != nil {
			return dpopKelsoErr(err)
		}
		was := a.Jkt
		a.Jkt = pr.jkt
		if out, err = s.bindFamilies(ctx, q, wsp, st, fresh, a, fams); err != nil {
			return err
		}
		if len(out) == 0 {
			return errNoAccessToReset
		}
		if err := q.SetAgentKey(ctx, a.Jkt, string(wsp), a.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if err := q.DropAgentKeyCode(ctx, string(wsp), a.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		return s.appendAudit(ctx, q, wsp, "agent.key_bound", withOwner("user", a, map[string]any{"agent": a.ID, "jkt": a.Jkt, "jkt_before": was}))
	})
	if err != nil {
		return nil, st.Fault(asKelso(err), true)
	}
	if missed {
		return nil, errAgentKeyCode
	}
	return out, nil
}

// bindFamilies binds the families that wait to a's key, and gives each its first refresh token: a login for each access.
func (s *Service) bindFamilies(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, st core.Standing, fresh *refreshIDs, a store.Agent,
	fams []store.ListAgentAccessFamiliesRow) ([]core.AgentLogin, error) {
	var out []core.AgentLogin
	at := map[string]int{} // the login of an access
	for _, f := range fams {
		if n, err := q.BindFamilyKey(ctx, a.Jkt, string(wsp), f.ID); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		} else if n == 0 {
			continue
		}
		l, err := s.loadLineage(ctx, q, wsp, f.ID, st)
		if err != nil {
			return nil, err
		}
		refresh, err := s.insertRefresh(ctx, q, fresh, wsp, f.ID, nil, s.locatorEnd(true, l.notAfter))
		if err != nil {
			return nil, err
		}
		access := string(l.access())
		if f.ID == access {
			bundles, err := q.ListFollowedBundles(ctx, string(wsp), []string{f.ID})
			if err != nil {
				return nil, kelso.Wrap(problem.Internal, err, "")
			}
			var follows []core.Named
			for _, b := range bundles {
				follows = append(follows, core.Named{ID: b.BundleID, Name: b.Name})
			}
			at[access] = len(out)
			out = append(out, core.AgentLogin{Agent: agentView(a), Scopes: l.leaf().Scopes, Connections: l.reaches(), May: l.eff.May, Reach: l.leaf().Reach, Follows: follows,
				Session: core.SessionID(deref(f.Wsid)), ExpiresAt: f.NotAfter, UntilEnded: f.IdleLifted, RefreshTokens: map[string]string{}})
		}
		if i, ok := at[access]; ok {
			out[i].RefreshTokens[strings.TrimPrefix(deref(f.Resource), s.issuer)] = refresh
		}
	}
	return out, nil
}
