package tokens_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// A watch goes on when the work session of its agent has run out, with the rights that its access has now, and not after that
// access is over.
func TestStanding(t *testing.T) {
	e := setup(t)
	dev, _, p := e.device(allScope)
	a, ak := e.agent(p, "worker")
	agent := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read ops:write", session: "new"}).AccessToken, ak)
	storetest.EndSessionAt(t, e.db, string(agent.Session), e.clock.Now().Add(-time.Hour))
	if _, err := e.svc.Current(e.ctx, agent); code(err) != problem.Unauthenticated {
		t.Fatalf("the session hasn't run out: %v", err)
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

// An access whose connections were all taken away is refused like an ended one, but whoever asks for work that waits can tell the two
// apart: it may be given something again.
func TestAnAccessThatReachesNothingHasNotEnded(t *testing.T) {
	e := setup(t)
	e.connection("work")
	e.connection("other")
	dev, _, p := e.device(allScope)
	a, ak := e.agent(p, "worker")
	agent := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{constraints: named("work"), session: "new"}).AccessToken, ak)
	if err := e.svc.NarrowFamily(e.ctx, e.wsp, p.Family, tokens.ConstraintRequest{Connections: []string{"other"}}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Standing(e.ctx, e.wsp, agent.Family); code(err) != problem.Unauthenticated || !errors.Is(err, core.ErrNothingAllowed) {
		t.Errorf("without a connection: %v", err)
	}
	nothing := e.standing(agent.Family)
	for name, tc := range map[string]struct {
		do, undo string
		cause    error
	}{
		"a disabled user":  {`UPDATE users SET status = 'disabled' WHERE id = $1`, `UPDATE users SET status = 'active' WHERE id = $1`, kelso.New(problem.UserDisabled, "")},
		"a closed session": {`UPDATE work_sessions SET closed_at = now() WHERE id = $1`, `UPDATE work_sessions SET closed_at = NULL WHERE id = $1`, nil},
	} {
		id := string(e.owner)
		if tc.cause == nil {
			id = string(agent.Session)
		}
		e.exec(tc.do, id)
		err := e.standing(agent.Family)
		if code(err) != problem.Unauthenticated || errors.Is(err, core.ErrNothingAllowed) || tc.cause != nil && (!errors.Is(err, tc.cause) || err.Error() != nothing.Error()) {
			t.Errorf("%s: %v", name, err)
		}
		e.exec(tc.undo, id)
	}
	if err := e.standing(agent.Family); !errors.Is(err, core.ErrNothingAllowed) {
		t.Fatal("it ended for good", err)
	}
	e.pass(1000 * day)
	if err := e.standing(agent.Family); err == nil || errors.Is(err, core.ErrNothingAllowed) {
		t.Errorf("past its end: %v", err)
	}
}

func (e *env) standing(family core.FamilyID) error {
	_, err := e.svc.Standing(e.ctx, e.wsp, family)
	return err
}

// Closing its work session stops an agent for good, and its watches too: they do nothing more and are no use of its access, or
// one that somebody stopped would never end for lack of use. That holds for a session that went on in another one.
func TestAStoppedAgentHasNoStandingWork(t *testing.T) {
	e := setup(t)
	storetest.WatchSources(t, e.db, string(e.wsp), string(e.owner))
	l, k := e.ownAgent(30 * sessionIdle)
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	first := e.mustVerify(tok.AccessToken, k).Session
	storetest.EndSessionAt(t, e.db, string(first), e.clock.Now().Add(time.Minute))
	tok = e.mustRefreshAt(k, tok.RefreshToken)
	agent := e.mustVerify(tok.AccessToken, k)
	if agent.Session == first {
		t.Fatal("the session didn't go on in another one")
	}
	storetest.AddWatch(t, e.db, string(e.wsp), string(e.owner), string(agent.Family), "src_a", false)
	if _, err := e.svc.Standing(e.ctx, e.wsp, agent.Family); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CloseSession(e.ctx, e.web(e.owner), first); err != nil {
		t.Fatal(err)
	}
	e.usedBefore(agent.Access, 5*day, daySec)
	if err := e.svc.RecordUses(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if ago, _ := e.lastUse(agent.Access); ago < 5*day {
		t.Error("the watch of a stopped agent counts as use")
	}
	if _, err := e.svc.Standing(e.ctx, e.wsp, agent.Family); code(err) != problem.Unauthenticated {
		t.Errorf("the standing work of a stopped agent: %v", err)
	}
}
