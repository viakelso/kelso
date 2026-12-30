package tokens

import (
	"context"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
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

// faultOAuth is asOAuth for the end of a workspace transaction: a managed workspace that can't be read is check_unavailable.
func faultOAuth(st core.Standing, err error, proven bool) error {
	err = asOAuth(err)
	var oe *core.OAuthError
	if !errors.As(err, &oe) || oe.Code != "server_error" {
		return err
	}
	return asOAuth(st.Fault(kelso.Wrap(problem.Internal, oe.Err, ""), proven))
}
