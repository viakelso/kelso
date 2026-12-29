package authn

import (
	"context"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// WebSession implements core.WebSessions: the state of a web session for workspace wsp, for the packages that check
// one recorded earlier. The session's member is found through the two-sided membership check; a session whose
// account is disabled, or no member any more, has no user.
func (s *Service) WebSession(ctx context.Context, wsp core.WorkspaceID, id string) (core.WebSessionState, error) {
	notFound := kelso.New(problem.NotFound, "web session")
	if ids.Check(ids.PrefixWebSession, id) != nil || ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return core.WebSessionState{}, notFound
	}
	now := s.now()
	var row identitydb.GetSessionByIDRow
	err := s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		row, err = q.GetSessionByID(ctx, string(wsp), id)
		return err
	})
	if store.IsNotFound(err) {
		return core.WebSessionState{}, notFound
	}
	if err != nil {
		return core.WebSessionState{}, internal("get web session", err)
	}
	st := core.WebSessionState{IdleExpiresAt: row.IdleExpiresAt, ExpiresAt: row.AbsoluteExpiresAt,
		Ended: row.RevokedAt != nil || row.GrantEndedAt != nil || !now.Before(row.GrantExpiresAt)}
	if row.DpopJkt != nil {
		st.DPoPJKT = *row.DpopJkt
	}
	if row.AccountStatus != "active" {
		return st, nil // a disabled or deleted account acts nowhere
	}
	user, err := s.dir.member(ctx, row.AccountID, wsp)
	switch {
	case err == nil:
		st.User = user
	case !refusedMembership(err):
		return core.WebSessionState{}, err
	}
	return st, nil
}

// session returns the caller's web session with its grant for the gateway's workspace, refusing one that ended:
// the account a session-bound operation acts for.
func (s *Service) session(ctx context.Context, p core.Principal) (identitydb.GetSessionByIDRow, error) {
	refused := kelso.New(problem.Unauthenticated, "a web session is needed")
	if p.WebSession == "" || p.Workspace != s.cfg.Workspace || ids.Check(ids.PrefixWebSession, p.WebSession) != nil {
		return identitydb.GetSessionByIDRow{}, refused
	}
	now := s.now()
	var row identitydb.GetSessionByIDRow
	err := s.itx(ctx, func(q *identitydb.Queries) error {
		var err error
		row, err = q.GetSessionByID(ctx, s.wsp(), p.WebSession)
		return err
	})
	switch {
	case store.IsNotFound(err):
		return identitydb.GetSessionByIDRow{}, refused
	case err != nil:
		return identitydb.GetSessionByIDRow{}, internal("get web session", err)
	case !inForce(row, now):
		return identitydb.GetSessionByIDRow{}, refused
	}
	return row, nil
}

// inForce reports whether a session, its grant for the workspace and its account are in force at now.
func inForce(row identitydb.GetSessionByIDRow, now time.Time) bool {
	return row.RevokedAt == nil && row.GrantEndedAt == nil && now.Before(row.GrantExpiresAt) &&
		now.Before(row.AbsoluteExpiresAt) && row.AccountStatus == "active"
}
