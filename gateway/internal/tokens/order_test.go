package tokens_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// busyAgent is an agent with a login of its own that has renewed, on both resources, and has lent to two helpers.
type busyAgent struct {
	core.AgentLogin
	key    *tokenstest.Key
	token  core.TokenResult
	access core.FamilyID
}

func (e *env) busyAgent() busyAgent {
	e.t.Helper()
	l, k := e.ownAgent(48 * time.Hour)
	e.mustRefreshAt(k, l.RefreshTokens["/mcp"])
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	for _, name := range []string{"helper-a", "helper-b"} {
		h, hk := e.agent(p, name)
		e.mustExchange(tok.AccessToken, h, hk, exch{scope: "ops:read"})
	}
	return busyAgent{AgentLogin: l, key: k, token: e.mustRefreshAt(k, tok.RefreshToken), access: p.Access}
}

// stops are the ways to end an agent's access with all that hangs on it.
var stops = map[string]func(e *env, a busyAgent) error{
	"the person signs it out": func(e *env, a busyAgent) error {
		return e.svc.RevokeSignedIn(e.ctx, e.web(e.owner), core.PrincipalID(a.Agent.ID))
	},
	"the person removes the agent": func(e *env, a busyAgent) error { return e.svc.DeleteAgent(e.ctx, e.web(e.owner), a.Agent.ID) },
	"the person revokes the family": func(e *env, a busyAgent) error {
		return e.svc.RevokeFamilyAs(e.ctx, e.web(e.owner), a.access)
	},
	"kelso revokes the family": func(e *env, a busyAgent) error { return e.svc.RevokeFamily(e.ctx, e.wsp, a.access, "test") },
	"the agent signs out": func(e *env, a busyAgent) error {
		return e.svc.Revoke(e.ctx, e.wsp, a.token.RefreshToken, "")
	},
	"the person gives the agent a new key": func(e *env, a busyAgent) error {
		_, err := e.svc.ResetAgentKey(e.ctx, e.web(e.owner), a.Agent.ID)
		return err
	},
	"a used refresh token comes back":      reuse,
	"a used one, without the grace period": reuse,
}

func reuse(e *env, a busyAgent) error {
	if _, err := e.refreshAt(a.key, a.RefreshTokens["/v1"]); oauthCode(err) != "invalid_grant" {
		return fmt.Errorf("the used token was answered with %w", err)
	}
	return nil
}

func setupStop(t *testing.T, name string) *env {
	t.Helper()
	return setup(t, func(c *tokens.Config) {
		if strings.HasSuffix(name, "without the grace period") {
			c.RefreshGrace = -1
		}
	})
}

// Whatever stops an access locks it before what hangs on it, as whoever changes its end does: two that lock in different orders end
// in a deadlock.
func TestAStopLocksTheAccessFirst(t *testing.T) {
	for name, stop := range stops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := setupStop(t, name)
			a := e.busyAgent()
			free := storetest.HoldAccess(t, e.db, string(a.access))
			done := make(chan error, 1)
			go func() { done <- stop(e, a) }()
			free()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if n := storetest.LivingFamilies(t, e.db, string(a.access)); n != 0 {
				t.Errorf("%d families live on", n)
			}
		})
	}
}

// A stop that Postgres ends for something else is tried again: else the access would live on.
func TestAStopOutlivesADeadlock(t *testing.T) {
	for name, stop := range stops {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := setupStop(t, name)
			a := e.busyAgent()
			meet := storetest.DeadlockWith(t, e.db, string(a.access))
			done := make(chan error, 1)
			go func() { done <- stop(e, a) }()
			meet()
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if n := storetest.LivingFamilies(t, e.db, string(a.access)); n != 0 {
				t.Errorf("%d families live on", n)
			}
		})
	}
}

// A person changes the end of an agent's access at the moment it is stopped. The stop holds, whichever comes first.
func TestAStopHoldsWhileTheEndIsChanged(t *testing.T) {
	for _, name := range []string{"the person signs it out", "a used one, without the grace period"} {
		for change, how := range map[string]core.Keep{"until ended": core.KeepUntilEnded, "without the chosen end": core.KeepWithoutChosenEnd} {
			t.Run(name+", "+change, func(t *testing.T) {
				t.Parallel()
				e := setupStop(t, name)
				for range 15 {
					a := e.busyAgent()
					var both sync.WaitGroup
					both.Go(func() { _, _ = e.svc.KeepAccess(e.ctx, e.web(e.owner), string(a.Agent.ID), how) })
					err := stops[name](e, a)
					both.Wait()
					if err != nil {
						t.Fatal(err)
					}
					if n := storetest.LivingFamilies(t, e.db, string(a.access)); n != 0 {
						t.Fatalf("%d families live on", n)
					}
					if err := e.svc.DeleteAgent(e.ctx, e.web(e.owner), a.Agent.ID); err != nil && name != "the person signs it out" {
						t.Fatal(err)
					}
				}
			})
		}
	}
}

// A helper that an agent starts while its person takes the chosen end off goes on as long as the agent: it read the old end, and the
// change couldn't see it yet.
func TestAHelperMadeWhileAChosenEndIsTakenOff(t *testing.T) {
	loc := &ending{}
	e := setupDeps(t, func(d *tokens.Deps) {
		loc.Identity = d.Locators.(*store.Identity)
		d.Locators = loc
	})
	l, k := e.ownAgent(48 * time.Hour)
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	h, hk := e.agent(p, "helper")
	taken := make(chan struct{})
	loc.added = func() { // before the round that would commit
		release, _ := storetest.HoldEndTakenOff(t, e.db, string(p.Access))
		time.AfterFunc(300*time.Millisecond, func() { defer close(taken); release() })
	}
	lent := e.mustExchange(tok.AccessToken, h, hk, exch{scope: "ops:read"})
	<-taken
	storetest.PassTime(t, e.db, 3*day)
	if _, err := e.verify(lent.AccessToken, hk, "/v1"); err != nil {
		t.Errorf("after the old end: %v", err)
	}
}

// What says that a person was told locks their accesses in the order in which a removal of the member does, and not in that of the ends.
func TestToldEndsLocksInOrder(t *testing.T) {
	e := setup(t)
	a := string(e.busyAgent().access)
	_, _, dp := e.device("ops:read")
	b := string(dp.Family)
	first, second := min(a, b), max(a, b)
	at := e.clock.Now()
	end := func(family string) core.NearEnd {
		return core.NearEnd{EndingAccess: core.EndingAccess{End: core.AccessEnd{At: &at}}, Family: core.FamilyID(family)}
	}
	free := storetest.HoldAccess(t, e.db, first, second)
	done := make(chan error, 1)
	go func() { done <- e.svc.ToldEnds(e.ctx, e.wsp, e.owner, []core.NearEnd{end(second), end(first)}) }()
	free()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
