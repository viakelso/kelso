package tokens_test

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// A watch goes on when the work session of its agent has ended, with the rights that its access has now, and not after that
// access is over.
func TestStanding(t *testing.T) {
	e := setup(t)
	dev, _, p := e.device(allScope)
	a, ak := e.agent(p, "worker")
	agent := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read ops:write", session: "new"}).AccessToken, ak)
	if err := e.svc.CloseSession(e.ctx, e.web(e.owner), agent.Session); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, agent.Family, tokens.ConstraintRequest{}, []string{core.ScopeOpsRead}); err != nil {
		t.Fatal(err)
	}
	now, err := e.svc.Standing(e.ctx, e.wsp, agent.Family)
	if err != nil || now.ID != agent.ID || now.Family != agent.Family || !slices.Equal(now.Scopes, []string{core.ScopeOpsRead}) ||
		core.OwnerOf(now) != core.OwnerOf(agent) {
		t.Errorf("%v, %+v", err, now)
	}
	for range 5 { // the agent renews nothing, while the access that lent it is in use
		e.usedBefore(p.Family, 0, daySec)
		e.pass(7 * day)
	}
	if _, err := e.svc.Current(e.ctx, agent); code(err) != problem.Unauthenticated {
		t.Fatalf("the agent's own family hasn't lapsed: %v", err)
	}
	if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
		_, err := q.DeleteUserRoleBindings(e.ctx, string(e.wsp), string(e.owner))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if now, err := e.svc.Standing(e.ctx, e.wsp, agent.Family); err != nil || now.ID != agent.ID || len(now.Scopes) != 0 {
		t.Errorf("the rights of a lapsed family don't follow its person: %v, %v", err, now.Scopes)
	}
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, p.Family, "test"); err != nil { // the access that lent it
		t.Fatal(err)
	}
	if _, err := e.svc.Standing(e.ctx, e.wsp, agent.Family); code(err) != problem.Unauthenticated {
		t.Errorf("below an ended access: %v", err)
	}
}
