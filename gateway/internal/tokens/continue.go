package tokens

import (
	"context"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// An app's own family and an agent's own access outlive their work session (05 Work sessions, ADR-0063, ADR-0066): when
// the session has ended by time, or is about to, a renewal starts another one of the same grant, tainted as the old one,
// and the old one names it in continued_by. Nobody else's session goes on, and nobody gets a clean one by waiting: that
// would launder taint, so a person starts those.

// outlivesSession reports whether the lineage is one whose sessions follow each other.
func outlivesSession(l *lineage) bool { return !l.asserted() && (appOwn(l) || agentOwn(l)) }

// agentOwn reports whether the lineage is an agent's own access: a person authorized the agent itself, so the root family is
// the agent's too. An agent lent by a device, an app or another agent hangs on theirs.
func agentOwn(l *lineage) bool {
	return l.leafKind() == ids.KindAgent && l.fams[len(l.fams)-1].PrincipalID == l.leaf().PrincipalID
}

// currentSession returns the session that id goes on in: itself, or the last of the sessions that continued it.
func currentSession(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, id string) (store.WorkSession, error) {
	for {
		ws, err := q.GetWorkSession(ctx, string(wsp), id)
		if err != nil {
			if store.IsNotFound(err) {
				return store.WorkSession{}, errRevoked
			}
			return store.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
		if ws.ContinuedBy == nil {
			return ws, nil
		}
		id = *ws.ContinuedBy
	}
}

// enterSession reads the lineage's work session (nil without one). A lineage that outlives its session gets the one it
// goes on in, and acts in that one from here on: a second family of the same access may still name the old session.
func (s *Service) enterSession(ctx context.Context, q *store.Queries, l *lineage) (*store.WorkSession, error) {
	if l.leaf().Wsid == nil {
		return nil, nil
	}
	id := *l.leaf().Wsid
	if outlivesSession(l) {
		ws, err := currentSession(ctx, q, l.wsp, id)
		if err != nil {
			return nil, err
		}
		l.fams[0].Wsid = &ws.ID
		return &ws, nil
	}
	ws, err := q.GetWorkSession(ctx, string(l.wsp), id)
	if err != nil {
		if store.IsNotFound(err) {
			return nil, errRevoked
		}
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	return &ws, nil
}

// errSessionOver refuses a grant to a family whose work session is over for good: every request with its tokens is
// refused. The cause is named only to a client that proved who it is.
func errSessionOver(ctx context.Context, l *lineage) error {
	e := oauthErr("invalid_grant", "session ended")
	if l.leaf().DpopJkt != nil || clientAuthenticated(ctx, deref(l.leaf().ClientID)) {
		no := false
		e.Problem, e.CanPass = problem.SessionEnded, &no
	}
	return e
}

// lasts reports whether a usable session outlives an access token minted now.
func (s *Service) lasts(ws store.WorkSession, ttl time.Duration) bool {
	end := ws.LastActiveAt.Add(s.cfg.SessionIdle)
	if ws.ExpiresAt.Before(end) {
		end = ws.ExpiresAt
	}
	return !end.Before(s.now().Add(ttl))
}

// goesOn reports whether a renewal by the lineage continues ws once it ended by time: the lineage outlives its sessions,
// and its grant started this one. A closed session never goes on, nor one the person started for the holder to join.
func (l *lineage) goesOn(ws store.WorkSession) bool {
	return outlivesSession(l) && ws.ClosedAt == nil && ws.RootPrincipalID == string(l.root) &&
		ws.CreatorFamilyID != nil && slices.Contains(l.familyIDs(), *ws.CreatorFamilyID)
}

// checkRenewalSession refuses a renewal whose tokens no request would accept, because the family's session ended and
// doesn't go on. It writes nothing.
func (s *Service) checkRenewalSession(ctx context.Context, q *store.Queries, l *lineage) error {
	ws, err := s.enterSession(ctx, q, l)
	if err != nil || ws == nil {
		return err
	}
	if !s.sessionUsable(*ws, l.root) && !l.goesOn(*ws) {
		return errSessionOver(ctx, l)
	}
	return nil
}

// checkExchangeSession refuses the exchange of a token whose work session (ws, nil without one) has ended, by time or by a
// close: it could otherwise carry the access into a session that is open. The caller has passed every check of the client
// and the key.
func (s *Service) checkExchangeSession(ctx context.Context, l *lineage, ws *store.WorkSession) error {
	switch {
	case ws == nil || s.sessionUsable(*ws, l.root):
		return nil
	case l.goesOn(*ws): // not over: a renewal gives a token that can be exchanged
		return oauthErr("invalid_grant", "subject_token")
	}
	return errSessionOver(ctx, l)
}

// renewSession gives a renewed family, whose stored session is stored, a session that outlives the access token (ttl):
// the one it has, the one another renewal of the same grant just started, or a new one. The caller has passed every
// check of the client, the key and the grant, and holds the family's row: revocation locks families before sessions.
func (s *Service) renewSession(ctx context.Context, q *store.Queries, l *lineage, stored string, ttl time.Duration) error {
	if stored == "" || !outlivesSession(l) {
		return nil
	}
	ws, err := currentSession(ctx, q, l.wsp, stored)
	if err != nil {
		return err
	}
	if !s.sessionUsable(ws, l.root) || (!s.lasts(ws, ttl) && l.goesOn(ws)) {
		if ws, err = s.continueSession(ctx, q, l, ws.ID, ttl); err != nil {
			return err
		}
	}
	l.fams[0].Wsid = &ws.ID
	if ws.ID == stored {
		return nil
	}
	n, err := q.MoveFamilySession(ctx, ws.ID, string(l.wsp), l.leaf().ID)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if n == 0 {
		return errRevoked
	}
	return nil
}

// continueSession starts the session that id goes on in. It decides on the locked row, so that of two renewals the
// second finds the first one's session, and a taint raised meanwhile is copied.
func (s *Service) continueSession(ctx context.Context, q *store.Queries, l *lineage, id string, ttl time.Duration) (store.WorkSession, error) {
	var old store.WorkSession
	for {
		var err error
		if old, err = q.LockWorkSession(ctx, string(l.wsp), id); err != nil {
			return store.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
		}
		if old.ContinuedBy == nil {
			break
		}
		id = *old.ContinuedBy
	}
	if s.sessionUsable(old, l.root) && s.lasts(old, ttl) {
		return old, nil
	}
	if !l.goesOn(old) {
		return store.WorkSession{}, errSessionOver(ctx, l)
	}
	return s.followSession(ctx, q, l.wsp, old, old.CreatorFamilyID, l.leaf().ID, ttl)
}

// followSession starts the session that old, which the caller has locked, goes on in: with all that old has read. creator is the
// family whose renewals continue it further.
func (s *Service) followSession(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, old store.WorkSession, creator *string,
	family string, ttl time.Duration) (store.WorkSession, error) {
	// As long as the old one was given, so that a short one stays short, but long enough for the access token.
	length := max(min(old.ExpiresAt.Sub(old.CreatedAt), s.cfg.SessionMax), ttl)
	now := s.now()
	ws, err := q.InsertWorkSession(ctx, store.InsertWorkSessionParams{WorkspaceID: string(wsp),
		ID: ids.New(ids.PrefixSession), RootPrincipalID: old.RootPrincipalID, CreatorFamilyID: creator,
		Taint: old.Taint, ConfMax: old.ConfMax, CreatedAt: now, ExpiresAt: now.Add(length)})
	if err != nil {
		return store.WorkSession{}, kelso.Wrap(problem.Internal, err, "")
	}
	n, err := q.ContinueWorkSession(ctx, ws.ID, string(wsp), old.ID)
	if err != nil || n != 1 {
		return store.WorkSession{}, kelso.Wrap(problem.Internal, err, "continue work session")
	}
	return ws, s.appendAudit(ctx, q, wsp, "session.created", map[string]any{"session": ws.ID, "family": family,
		"taint": ws.Taint, "conf_max": ws.ConfMax, "continues": old.ID})
}

// sessionOfHeld returns the session in which work of the lineage runs now that was held in the session held ("" for none), where
// ws is the lineage's own (nil without one). An access whose sessions follow each other carries it out in the one that held went
// on in, and starts that one if held ran out and nobody has renewed since. In a managed workspace what waited in a session ends
// with it (37 Which work session a token has).
func (s *Service) sessionOfHeld(ctx context.Context, q *store.Queries, l *lineage, st core.Standing, held core.SessionID,
	ws *store.WorkSession) (core.SessionID, error) {
	over := kelso.New(problem.Unauthenticated, "session ended")
	if ws == nil {
		if held != "" {
			return "", over
		}
		return "", nil
	}
	usable := s.sessionUsable(*ws, l.root)
	if usable && (held == "" || string(held) == ws.ID) {
		return core.SessionID(ws.ID), nil
	}
	if held == "" || st.App != "" || !usable && !l.goesOn(*ws) {
		return "", over
	}
	if ok, err := q.SessionWentOnIn(ctx, ws.ID, string(l.wsp), string(held)); err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	} else if !ok {
		return "", over
	}
	if usable {
		return core.SessionID(ws.ID), nil
	}
	// Moving the family to the session it is in locks its row first, as a renewal does, and finds a revocation.
	if n, err := q.MoveFamilySession(ctx, ws.ID, string(l.wsp), l.leaf().ID); err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	} else if n == 0 {
		return "", errRevoked
	}
	if err := s.renewSession(ctx, q, l, ws.ID, 0); err != nil {
		if oe := (*core.OAuthError)(nil); errors.As(err, &oe) { // closed meanwhile
			return "", over
		}
		return "", err
	}
	return core.SessionID(*l.leaf().Wsid), nil
}

// raiseSession raises a session's taint, and that of the sessions it went on in.
func raiseSession(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, id string, to core.Taint) error {
	for {
		ws, err := q.RaiseWorkSessionTaint(ctx, string(to), string(wsp), id)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if ws.ContinuedBy == nil {
			return nil
		}
		id = *ws.ContinuedBy
	}
}
