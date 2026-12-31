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

// lateRefusal is a lineage that is whole but may not be used now: its root user is disabled, or the live check of a managed
// workspace refuses it (37 Refusals). It says what would bring the access back, or that it is over, so it is answered after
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

// CodeStopped is the detail of a conflict: the app or the workspace was stopped after the work began, and started again.
const CodeStopped = "stopped_since"

// MaySign is the live check right before a grant is signed for p (37 The live check). It asks again what the request was
// checked for when it came: a run can last for minutes and sign many grants. Work that began before a stop isn't taken up
// after the start. Never call it for the home workspace, which no app runs, nor in a transaction.
//
// A renewal of an item kelso keeps (core.IsRenewal) goes on while access is stopped: without it a draft that is scheduled
// at the service posts by itself.
func (s *Service) MaySign(ctx context.Context, p core.Principal) error {
	st := s.standing(ctx, p.Workspace)
	if core.IsRenewal(ctx) {
		p.Family = "" // kelso's own act, whoever asked for the item
	}
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		if p.Family != "" && (st.App != "" || st.Refusal != nil) {
			_, err := s.loadLineage(ctx, q, p.Workspace, string(p.Family), st)
			return err
		}
		r, err := q.GetManagedSide(ctx, string(p.Workspace))
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if _, refusal := st.Check(core.ManagedSide{App: core.AppID(r.Manager), History: r.History, NoToken: true}); refusal != nil {
			return refusal
		}
		return nil
	})
	if err != nil {
		err = st.Fault(asKelso(err), true)
		var ke *kelso.Error
		if core.IsRenewal(ctx) && errors.As(err, &ke) && core.Rests(ke) {
			return nil
		}
		return err
	}
	if p.Family != "" && p.ManagedEpoch != st.Epoch {
		return kelso.New(problem.Conflict, CodeStopped)
	}
	return nil
}
