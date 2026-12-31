package tokens_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// What outlives its request asks before each further order whether its access still lives. The end of the access, of the one it
// was lent by, or of the session stops it; a narrowing doesn't, that is for the judge of the call.
func TestLives(t *testing.T) {
	for name, c := range map[string]struct {
		change func(e *env, device, agent core.Principal) error
		over   bool
	}{
		"nothing changed": {func(*env, core.Principal, core.Principal) error { return nil }, false},
		"narrowed": {func(e *env, _, a core.Principal) error {
			return e.svc.NarrowFamily(e.ctx, e.wsp, a.Family, tokens.ConstraintRequest{}, []string{core.ScopeOpsRead})
		}, false},
		"revoked":              {func(e *env, _, a core.Principal) error { return e.svc.RevokeFamily(e.ctx, e.wsp, a.Family, "t") }, true},
		"its lender signs out": {func(e *env, d, _ core.Principal) error { return e.svc.RevokeFamily(e.ctx, e.wsp, d.Family, "t") }, true},
		"session closed":       {func(e *env, _, a core.Principal) error { return e.svc.CloseSession(e.ctx, e.web(e.owner), a.Session) }, true},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			dev, _, p := e.device(allScope)
			a, ak := e.agent(p, "worker")
			agent := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read ops:write", session: "new"}).AccessToken, ak)
			if err := c.change(e, p, agent); err != nil {
				t.Fatal(err)
			}
			if err := e.svc.Lives(e.ctx, agent); (err != nil) != c.over || c.over && code(err) != problem.Unauthenticated {
				t.Errorf("lives: %v", err)
			}
		})
	}
}
