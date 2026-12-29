package tunnel

import (
	"errors"
	"testing"

	"connectrpc.com/connect"
)

// TestRefusalKinds: only a refused join token is Denied (the hint to revoke a stuck broker); a revocation and the
// gateway's changed keys (FailedPrecondition) are not.
func TestRefusalKinds(t *testing.T) {
	denied := connect.NewError(connect.CodePermissionDenied, errors.New("join token refused"))
	revoked := connect.NewError(connect.CodePermissionDenied, errors.New(RevokedMessage))
	rotated := connect.NewError(connect.CodeFailedPrecondition, errors.New("trust bundle changed"))
	for _, c := range []struct {
		err                      error
		refused, denied, revoked bool
	}{
		{denied, true, true, false},
		{revoked, true, false, true},
		{rotated, true, false, false},
		{errors.New("io"), false, false, false},
	} {
		if Refused(c.err) != c.refused || Denied(c.err) != c.denied || Revoked(c.err) != c.revoked {
			t.Errorf("%v: refused %v denied %v revoked %v", c.err, Refused(c.err), Denied(c.err), Revoked(c.err))
		}
	}
}
