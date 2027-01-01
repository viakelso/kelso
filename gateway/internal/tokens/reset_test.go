package tokens_test

import (
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func (e *env) reset(a core.AgentID) string {
	e.t.Helper()
	c, err := e.svc.ResetAgentKey(e.ctx, e.web(e.owner), a)
	if err != nil {
		e.t.Fatal(err)
	}
	return c.Code
}

func second[T any](_ T, err error) error { return err }

func (e *env) bind(a core.AgentID, k *tokenstest.Key, code string) ([]core.AgentLogin, error) {
	url := issuer + "/v1/agents/" + string(a) + "/key"
	return e.svc.BindAgentKey(e.ctx, e.wsp, a, core.AgentKeyRequest{Code: code, Method: "POST", URL: url,
		DPoP: e.proof(k, "POST", url, tokenstest.ProofOpts{})})
}

// The access of an agent that gets a new key goes on with all that its person chose and all that the agent has read, and nothing of
// the old key works any more: no token, no helper, and no renewal, also not one that came late and would else count as a retry.
func TestAResetKeepsTheAccessAndEndsTheKey(t *testing.T) {
	e := setup(t)
	mail := e.connection("mail", e.owner)
	a, k := e.agent(e.web(e.owner), "worker")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{TTL: 48 * time.Hour,
		Connections: []string{"mail"}, May: map[string][]string{"mail": {"read"}}, Scopes: []string{core.ScopeOpsRead}})
	if err != nil {
		t.Fatal(err)
	}
	mcp := e.mustRefreshAt(k, l.RefreshTokens["/mcp"])
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	helper, hk := e.agent(p, "helper")
	lent := e.mustExchange(tok.AccessToken, helper, hk, exch{scope: "ops:read"})
	e.taint(l.Session, core.TaintHigh)
	e.usedBefore(p.Access, 5*time.Hour, 60)
	old := e.familyOf(p.Access)

	given := e.reset(a.ID)

	refused := func(when string) {
		t.Helper()
		for what, err := range map[string]error{
			"the access token":   second(e.verify(tok.AccessToken, k, "/v1")),
			"the token for /mcp": second(e.verify(mcp.AccessToken, k, "/mcp")),
			"the helper":         second(e.verify(lent.AccessToken, hk, "/v1")),
		} {
			if code(err) != problem.Unauthenticated {
				t.Errorf("%s, %s: %v", when, what, err)
			}
		}
		for what, rt := range map[string]string{"a late retry": l.RefreshTokens["/v1"], "a renewal": tok.RefreshToken,
			"a renewal for /mcp": mcp.RefreshToken} {
			if _, err := e.refreshAt(k, rt); oauthCode(err) != "invalid_grant" {
				t.Errorf("%s, %s: %v", when, what, err)
			}
		}
	}
	refused("while it waits")
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil || !slices.ContainsFunc(list, func(d core.SignedInDevice) bool { return string(d.ID) == string(a.ID) && d.AwaitsKey }) {
		t.Errorf("the agent isn't listed as waiting: %v", err)
	}
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{}); code(err) != problem.Conflict {
		t.Errorf("a new login for the old key: %v", err)
	}

	next := tokenstest.NewES256()
	logins, err := e.bind(a.ID, next, strings.ToLower(given))
	if err != nil || len(logins) != 1 {
		t.Fatalf("%d logins, %v", len(logins), err)
	}
	n := logins[0]
	if n.Agent.JKT != next.JKT() || !slices.Equal(n.Scopes, l.Scopes) || !slices.Equal(n.Connections, []string{mail}) ||
		!sameRights(n.May, map[string][]string{mail: {"read"}}) ||
		n.ExpiresAt == nil || !n.ExpiresAt.Equal(*l.ExpiresAt) || len(n.RefreshTokens) != 2 {
		t.Errorf("the login: %+v, before: %+v", n, l)
	}
	refused("with the new key")
	if list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner)); err != nil || slices.ContainsFunc(list, func(d core.SignedInDevice) bool { return d.AwaitsKey }) {
		t.Errorf("it is listed as waiting still: %v", err)
	}
	for resource, rt := range n.RefreshTokens {
		if _, err := e.refreshAt(k, rt); err == nil {
			t.Errorf("%s: the old key renews the new login", resource)
		}
	}
	now := e.mustRefreshAt(next, n.RefreshTokens["/v1"])
	np := e.mustVerify(now.AccessToken, next)
	if !sameRights(np.Constraints.May, p.Constraints.May) {
		t.Errorf("may do %v, before %v", np.Constraints.May, p.Constraints.May)
	}
	if np.ID != p.ID || np.Access == p.Access {
		t.Errorf("acts as %s under %s", np.ID, np.Access)
	}
	if m := e.mustRefreshAt(next, n.RefreshTokens["/mcp"]); second(e.verify(m.AccessToken, next, "/mcp")) != nil {
		t.Error("the new token for /mcp is refused")
	}
	if ws := e.workSession(np.Session); ws.Taint != string(core.TaintHigh) {
		t.Errorf("the new key washed the taint off: %s", ws.Taint)
	}
	f := e.familyOf(np.Access)
	if !f.CreatedAt.Equal(old.CreatedAt) {
		t.Errorf("its age counts from %s, not from %s", f.CreatedAt, old.CreatedAt)
	}
	if countEvents(e, "agent.credentials_reset") != 1 || countEvents(e, "agent.key_bound") != 1 {
		t.Error("the audit log misses the reset or the new key")
	}
	e.noLeaks()
}

// A reset holds every watch of the agent and of its helpers for the person, also one whose login somebody had ended before: with that
// login the old key may have made it. A watch of the person's own stays as it is.
func TestAResetHoldsTheWatchesOfAnEndedLogin(t *testing.T) {
	e := setup(t)
	storetest.WatchSources(t, e.db, string(e.wsp), string(e.owner))
	a, k := e.agent(e.web(e.owner), "worker")
	login := func() core.Principal {
		t.Helper()
		l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	}
	watch := func(p core.Principal) func() string {
		t.Helper()
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		return storetest.AddPausedWatch(t, e.db, string(e.wsp), string(e.owner), string(raw), string(core.PauseRevoked))
	}
	first := login()
	helper, _ := e.agent(first, "helper")
	lent := first
	lent.ID, lent.Chain.IDs = core.PrincipalID(helper.ID), append(slices.Clone(first.Chain.IDs), core.PrincipalID(helper.ID))
	_, _, own := e.device(allScope)
	made, byHelper, byPerson := watch(first), watch(lent), watch(own)
	if err := e.svc.RevokeFamily(e.ctx, e.wsp, first.Family, "test"); err != nil {
		t.Fatal(err)
	}
	login()
	e.reset(a.ID)
	for what, c := range map[string]struct {
		now  func() string
		want core.WatchPauseReason
	}{"the agent's": {made, core.PauseReset}, "its helper's": {byHelper, core.PauseReset}, "the person's": {byPerson, core.PauseRevoked}} {
		if got := c.now(); got != string(c.want) {
			t.Errorf("%s watch is paused for %q, not %q", what, got, c.want)
		}
	}
}

// The access that goes on is the old one in all but its key, also in what its person was told of its end. A new column of
// token_families fails this until FollowFamily carries it over, or it is named here.
func TestAResetCarriesEverythingOver(t *testing.T) {
	e := setup(t)
	want := []string{"awaits_key", "counts_for", "id", "revoked_at", "revoked_reason", "wsid"} // its own id, and the next session
	for name, limit := range map[string][]string{"everything": nil, "limited": {e.connection("work")}} {
		a, k := e.agent(e.web(e.owner), name)
		l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{Connections: limit})
		if err != nil {
			t.Fatal(err)
		}
		p := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
		storetest.FillFamily(t, e.db, string(p.Access))
		e.reset(a.ID)
		if got := storetest.FamiliesDiffer(t, e.db, string(p.Access)); !slices.Equal(got, want) {
			t.Errorf("%s: they differ in %v, want %v", name, got, want)
		}
	}
}

// Neither the reset nor the code is a use: an agent that nobody works with ends when it would have ended.
func TestAResetIsNoUse(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(0)
	p := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	e.usedBefore(p.Access, 10*day, 60)
	before := e.endOf(core.PrincipalID(l.Agent.ID))
	given := e.reset(l.Agent.ID)
	after := e.endOf(core.PrincipalID(l.Agent.ID))
	if before == nil || after == nil || before.At.Sub(*after.At).Abs() > time.Second {
		t.Errorf("the end moved from %+v to %+v", before, after)
	}
	if _, err := e.bind(l.Agent.ID, tokenstest.NewES256(), given); err != nil {
		t.Fatal(err)
	}
	if after := e.endOf(core.PrincipalID(l.Agent.ID)); after == nil || before.At.Sub(*after.At).Abs() > time.Second {
		t.Errorf("with the new key the end moved from %+v to %+v", before, after)
	}
}

// The code works once, for ten minutes, for its own agent and with a new key. One that a stranger guesses at is over after five
// wrong ones. The person gets another one with another touch, and only the last works.
func TestTheCodeForANewKey(t *testing.T) {
	const wrong = "BBBB-BBBB"
	for name, c := range map[string]struct {
		before func(e *env, a core.AgentID, code *string)
		key    func(old *tokenstest.Key) *tokenstest.Key
		works  bool
	}{
		"right away":          {works: true},
		"after nine minutes":  {works: true, before: func(e *env, _ core.AgentID, _ *string) { e.pass(9 * time.Minute) }},
		"after eleven":        {before: func(e *env, _ core.AgentID, _ *string) { e.pass(11 * time.Minute) }},
		"wrong":               {before: func(_ *env, _ core.AgentID, code *string) { *code = wrong }},
		"no code":             {before: func(_ *env, _ core.AgentID, code *string) { *code = "" }},
		"with the old key":    {key: func(old *tokenstest.Key) *tokenstest.Key { return old }},
		"after four wrong":    {works: true, before: guesses(4)},
		"after five wrong":    {before: guesses(5)},
		"replaced by another": {before: func(e *env, a core.AgentID, _ *string) { e.reset(a) }},
		"the later of two":    {works: true, before: func(e *env, a core.AgentID, code *string) { *code = e.reset(a) }},
		"used":                {before: func(e *env, a core.AgentID, code *string) { _, _ = e.bind(a, tokenstest.NewES256(), *code) }},
		"of another agent": {before: func(e *env, _ core.AgentID, code *string) {
			o, _ := e.agent(e.web(e.owner), "other")
			if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), o.ID, core.AgentLoginRequest{}); err != nil {
				e.t.Fatal(err)
			}
			*code = e.reset(o.ID)
		}},
		"after the agent was removed": {before: func(e *env, a core.AgentID, _ *string) {
			if err := e.svc.DeleteAgent(e.ctx, e.web(e.owner), a); err != nil {
				e.t.Fatal(err)
			}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := setup(t)
			l, old := e.ownAgent(0)
			given := e.reset(l.Agent.ID)
			if c.before != nil {
				c.before(e, l.Agent.ID, &given)
			}
			k := tokenstest.NewES256()
			if c.key != nil {
				k = c.key(old)
			}
			bound := countEvents(e, "agent.key_bound")
			logins, err := e.bind(l.Agent.ID, k, given)
			if c.works {
				if err != nil || len(logins) != 1 {
					t.Fatalf("%d logins, %v", len(logins), err)
				}
				e.mustRefreshAt(k, logins[0].RefreshTokens["/v1"])
				return
			}
			if code(err) != problem.InvalidInput || len(logins) != 0 || countEvents(e, "agent.key_bound") != bound {
				t.Errorf("%d logins, %v", len(logins), err)
			}
		})
	}
}

func guesses(n int) func(e *env, a core.AgentID, _ *string) {
	return func(e *env, a core.AgentID, _ *string) {
		for range n {
			if _, err := e.bind(a, tokenstest.NewES256(), "BBBB-BBBB"); code(err) != problem.InvalidInput {
				e.t.Fatalf("a wrong code: %v", err)
			}
		}
	}
}

// Whoever enters the code acts for the agent's person, so nobody else gets one, and neither do the agent nor the person's CLI. An
// agent that hangs on a CLI's login has no access to keep.
func TestWhoGivesAnAgentANewKey(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(0)
	self := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	dev, _, dp := e.device("ops:read agents:mint")
	lent, lk := e.agent(dp, "lent")
	e.mustExchange(dev.AccessToken, lent, lk, exch{scope: "ops:read"})
	for name, c := range map[string]struct {
		p    core.Principal
		a    core.AgentID
		want problem.Code
	}{
		"another person":    {e.web(e.addUser("bob")), l.Agent.ID, problem.NotFound},
		"the agent itself":  {self, l.Agent.ID, problem.InsufficientScope},
		"the person's CLI":  {dp, l.Agent.ID, problem.InsufficientScope},
		"an agent of a CLI": {e.web(e.owner), lent.ID, problem.Conflict},
		"no agent at all":   {e.web(e.owner), "agt_x", problem.NotFound},
	} {
		if got, err := e.svc.ResetAgentKey(e.ctx, c.p, c.a); code(err) != c.want || got.Code != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
	e.mustVerify(e.mustRefreshAt(k, e.mustLogin(l.Agent.ID)).AccessToken, k) // nothing was ended
}

// Two touches at once leave one access that waits, and one code that works.
func TestTwoResetsAtOnce(t *testing.T) {
	e := setup(t)
	a := e.busyAgent()
	codes := make([]string, 2)
	free := storetest.HoldAccess(t, e.db, string(a.access))
	var both sync.WaitGroup
	for i := range codes {
		both.Go(func() {
			c, err := e.svc.ResetAgentKey(e.ctx, e.web(e.owner), a.Agent.ID)
			if err != nil {
				t.Error(err)
			}
			codes[i] = c.Code
		})
	}
	free()
	both.Wait()
	works := 0
	for _, c := range codes {
		if logins, err := e.bind(a.Agent.ID, tokenstest.NewES256(), c); err == nil {
			works++
			if len(logins) != 1 {
				t.Errorf("%d accesses came out of one", len(logins))
			}
		}
	}
	if works != 1 {
		t.Errorf("%d of two codes worked", works)
	}
}
