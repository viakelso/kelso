package tokens

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// lateRefusal is a lineage that is whole but may not be used now: its access ended by the clock (05 The clock), its root user
// is disabled, or the live check of a managed workspace refuses it (37 Refusals). It says what would bring the access back, or that it is over, so it is answered after
// every other check and only to a caller that proved the token is theirs: by the family's DPoP key, or as its authenticated
// client. Anyone else gets the answer of a revoked family, before any other check.
type lateRefusal struct{ why *kelso.Error }

func (l *lateRefusal) Error() string { return l.why.Error() }
func (l *lateRefusal) Unwrap() error { return l.why }

// late returns the late refusal in err, nil for any other error or none.
func late(err error) *lateRefusal {
	var l *lateRefusal
	if errors.As(err, &l) {
		return l
	}
	return nil
}

// unproven is the refusal for a caller that proved nothing. check_unavailable stays: it names no cause, and "revoked" would
// make a client drop a token that is good.
func (l *lateRefusal) unproven() error {
	if l.why.Code == problem.CheckUnavailable {
		return l
	}
	return errRevoked
}

// standing reads the identity side's part of the live check. Call it before the workspace's transaction, never in it.
func (s *Service) standing(ctx context.Context, wsp ids.WorkspaceID) core.Standing {
	if s.managed == nil {
		return core.Standing{}
	}
	return s.managed.Standing(ctx, wsp)
}

// withinCeiling refuses a token request that names a scope outside the managing app's ceiling, and names the scope.
func withinCeiling(st core.Standing, asked []string) error {
	for _, sc := range asked {
		if st.Ceiling != nil && !st.Ceiling.AllowsScope(sc) {
			return asOAuth(&kelso.Error{Code: problem.CeilingDenied, Detail: sc, Layer: kelso.LayerOperator})
		}
	}
	return nil
}

// fault is the answer to a database fault met before anything was proven, such as reading the workspace's keys. A managed
// workspace says check_unavailable, whatever else holds: a stop is told only to whoever proved the token is theirs.
func (s *Service) fault(ctx context.Context, wsp ids.WorkspaceID, err error) error {
	if err == nil || kelso.CodeOf(err) != problem.Internal {
		return err
	}
	return s.standing(ctx, wsp).Fault(err, false)
}

// faultOAuth is asOAuth for the end of a workspace transaction: a managed workspace that can't be read is check_unavailable.
func faultOAuth(st core.Standing, err error, proven bool) error {
	err = asOAuth(err)
	if !oauthFault(err) {
		return err
	}
	return asOAuth(st.Fault(kelso.Wrap(problem.Internal, errors.Unwrap(err), ""), proven))
}

func oauthFault(err error) bool {
	var oe *core.OAuthError
	return errors.As(err, &oe) && oe.Code == "server_error"
}

// Lives is whether the access that p came with still lives, with its session, for work that outlives its request. What it may do
// then is for its caller to judge.
func (s *Service) Lives(ctx context.Context, p core.Principal) error {
	st := s.standing(ctx, p.Workspace)
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		l, err := s.loadLineage(ctx, q, p.Workspace, string(p.Family), st)
		if err != nil {
			return err
		}
		ws, err := s.enterSession(ctx, q, l)
		if err == nil && ws != nil && !s.sessionUsable(*ws, l.root) {
			err = kelso.New(problem.Unauthenticated, "session ended")
		}
		return err
	})
	if err != nil {
		return st.Fault(asKelso(err), true)
	}
	return nil
}

// MaySign is the live check right before a grant is signed for p (37 The live check). It asks again what the request was
// checked for when it came: a run can last for minutes and sign many grants. Work that began before a stop isn't taken up
// after the start: p carries the number of stops it began under, also where it has no token (kelso's own work, which without
// a number counts as begun before the first stop). The same goes for a ceiling lowered since the call was decided: what was
// decided under the old one gets no further signature. Never call it for the home workspace, which no app runs, nor in a
// transaction.
//
// The number of stops is read first, on its own: no transaction spans both sides of the database. A stop that commits after that
// read may let this one signature through; its grant still ends in time, because the caller sets the grant's end before it
// asks.
//
// A renewal of an item kelso keeps (core.IsRenewal) goes on while the workspace rests (core.Standing.CheckRenewal), whoever
// asked for the item. The ending of one (core.IsEnding) goes on while the workspace is being deleted (core.Standing.CheckEnding).
func (s *Service) MaySign(ctx context.Context, p core.Principal) error {
	st := s.standing(ctx, p.Workspace)
	renewal := core.IsRenewal(ctx)
	keeps := renewal || core.IsEnding(ctx) && st.Deleting // kelso's own duty, whatever became of the caller or the number of stops
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		if !keeps && p.Family != "" && (st.App != "" || st.Refusal != nil) {
			_, err := s.loadLineage(ctx, q, p.Workspace, string(p.Family), st)
			return err
		}
		r, err := q.GetManagedSide(ctx, string(p.Workspace))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		side := core.ManagedSide{App: core.AppID(r.Manager), History: r.History, NoToken: true}
		var refusal *kelso.Error
		switch {
		case renewal:
			refusal = st.CheckRenewal(side)
		case keeps:
			refusal = st.CheckEnding(side)
		default:
			_, refusal = st.Check(side)
		}
		if refusal != nil {
			return refusal
		}
		return nil
	})
	if err != nil {
		return st.Fault(asKelso(err), true)
	}
	switch {
	case keeps:
	case p.ManagedEpoch != st.Epoch:
		return kelso.New(problem.Conflict, core.StoppedSince)
	case p.Family == "" || st.App == "": // kelso's own work isn't decided by the ceiling: it only acts on what was recorded
	case p.Ceiling == nil: // decided without it
		return kelso.Wrap(problem.Internal, errors.New("tokens: a managed caller without its app's ceiling"), "")
	case p.Ceiling.Narrowings != st.Narrowings:
		return kelso.New(problem.Conflict, core.NarrowedSince)
	}
	return nil
}
