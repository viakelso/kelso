package authn

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
)

// Failed is the end of every refused ceremony, for a client that is gone by then.
func (s *Service) Failed(ctx context.Context, c core.ClientInfo, reason string) error {
	return s.failed(ctx, c, reason, "", nil)
}

// SetSignInHook runs f at the points of a sign-in where a concurrent change can commit ("checked": the assertion
// is checked, the transaction not begun; "recorded": inside it, the use recorded) until the returned func resets it.
// It sets a package variable without synchronisation: fine while no test of this package calls t.Parallel.
func SetSignInHook(f func(point string)) (reset func()) {
	signInHook = f
	return func() { signInHook = func(string) {} }
}

// SetInviteRegisterHook runs f between an invite registration's join and the storage of its passkey, until the
// returned func resets it.
func SetInviteRegisterHook(f func()) (reset func()) {
	inviteRegisterHook = f
	return func() { inviteRegisterHook = func() {} }
}

// SetStepUpFields makes the x-kelso-step-up metadata of key ("METHOD route") list fields, until the returned func
// resets the route table. It sets a package variable without synchronisation, as SetSignInHook does.
func SetStepUpFields(key string, fields ...string) (reset func()) {
	prev := stepUpRoutes
	stepUpRoutes = func() (map[string]stepUpRoute, error) {
		routes, err := prev()
		if err != nil {
			return nil, err
		}
		out := make(map[string]stepUpRoute, len(routes))
		for k, r := range routes {
			out[k] = r
		}
		r := out[key]
		r.Fields = fields
		out[key] = r
		return out, nil
	}
	return func() { stepUpRoutes = prev }
}
