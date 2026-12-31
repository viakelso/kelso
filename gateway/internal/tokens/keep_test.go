package tokens_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

func (e *env) endOf(holder core.PrincipalID) *core.AccessEnd {
	e.t.Helper()
	ends, err := e.svc.AccessEnds(e.ctx, e.wsp, e.owner)
	if err != nil {
		e.t.Fatal(err)
	}
	if end, ok := ends[string(holder)]; ok {
		return &end
	}
	return nil
}

// in reports whether an access ends that far from now, by its next use or not.
func in(end core.AccessEnd, d time.Duration) bool {
	return end.At != nil && time.Until(*end.At) > d-time.Hour && time.Until(*end.At) < d+time.Hour
}

// A person keeps an access that is about to end: for another time without use, or until they end it, with what was exchanged
// from it and lent. A maximum of whoever runs kelso still ends it. Taking it back starts the time without use anew: it ends
// nothing at once.
func TestAPersonKeepsAnAccess(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	mcp, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	keep := func(how core.Keep) core.AccessEnd {
		t.Helper()
		end, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), how)
		if err != nil {
			t.Fatal(err)
		}
		if now := e.endOf(p.ID); now == nil || now.Kept != end.Kept || now.Soon != end.Soon {
			t.Fatalf("the answer says %+v, the list %+v", end, now)
		}
		return end
	}
	e.usedBefore(p.Family, 25*day, daySec)
	if end := e.endOf(p.ID); end == nil || !end.Soon || !end.UnlessUsed || end.Kept || !in(*end, 6*day) {
		t.Fatalf("after 25 days without use: %+v", end)
	}
	if end := keep(core.KeepNow); end.Soon || end.Kept || !end.UnlessUsed || !in(end, 31*day) {
		t.Fatalf("kept once: %+v", end)
	}
	if end := keep(core.KeepUntilEnded); end.At != nil || end.Soon || !end.Kept {
		t.Fatalf("kept until ended: %+v", end)
	}
	storetest.PassTime(t, e.db, 400*day)
	for resource, tok := range map[string]string{"/v1": dev.AccessToken, "/mcp": mcp.AccessToken} {
		if _, err := e.verify(tok, dk, resource); err != nil {
			t.Errorf("%s of a kept access after a year: %v", resource, err)
		}
	}
	list, err := e.svc.ListSignedIn(e.ctx, e.web(e.owner))
	if err != nil || len(list) != 1 || list[0].Access == nil || !list[0].Access.Kept || list[0].ExpiresAt != nil {
		t.Fatalf("listed as %+v: %v", list, err)
	}
	if end := keep(core.KeepByDefault); end.Kept || !end.UnlessUsed || !in(end, 31*day) {
		t.Fatalf("while it is used again: %+v", end)
	}
	keep(core.KeepUntilEnded)
	most := tokens.AccessLimits{IdleDefault: 30 * dayS, IdleMax: 90 * dayS}
	e.ask(most)
	e.apply(most)
	if end := e.endOf(p.ID); end == nil || !end.Kept || !in(*end, 91*day) {
		t.Fatalf("under a maximum of 90 days: %+v", end)
	}
	if n := countEvents(e, "access.kept"); n != 4 {
		t.Errorf("%d entries in the audit log for 4 changes", n)
	}
	var asked []any
	for _, a := range e.audit.Entries() {
		if a.Event == "access.kept" {
			asked = append(asked, a.Fields["asked"])
		}
	}
	if want := []any{"once", "until_ended", "while_used", "until_ended"}; !slices.Equal(asked, want) {
		t.Errorf("the audit log says %v was asked for, want %v", asked, want)
	}
}

func countEvents(e *env, event string) (n int) {
	for _, a := range e.audit.Entries() {
		if a.Event == event {
			n++
		}
	}
	return n
}

// Nobody but the person keeps an access: an agent that could would never end. What has ended isn't brought back, and what
// was only lent has no end of its own to move.
func TestWhoMayKeepAnAccess(t *testing.T) {
	e := setup(t)
	dev, _, p := e.device(allScope)
	a, ak := e.agent(p, "lent")
	lent := e.mustVerify(e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"}).AccessToken, ak)
	l, ok := e.ownAgent(8 * time.Hour)
	own := e.mustVerify(e.mustRefreshAt(ok, l.RefreshTokens["/v1"]).AccessToken, ok)
	_, _, over := e.device(allScope)
	e.usedBefore(p.Family, 10*day, daySec)
	storetest.EndFamilyAt(t, e.db, string(over.Family), -time.Second)
	bob := e.web(e.addUser("bob"))
	for name, c := range map[string]struct {
		by     core.Principal
		holder core.PrincipalID
		want   problem.Code
	}{
		"the device itself":        {p, p.ID, problem.InsufficientScope},
		"the agent itself":         {own, own.ID, problem.InsufficientScope},
		"a lent agent, its lender": {lent, p.ID, problem.InsufficientScope},
		"another person":           {bob, p.ID, problem.NotFound},
		"a lent agent":             {e.web(e.owner), lent.ID, problem.NotFound},
		"one that has ended":       {e.web(e.owner), over.ID, problem.NotFound},
		"nobody's":                 {e.web(e.owner), "dev_unknown", problem.NotFound},
	} {
		for _, how := range []core.Keep{core.KeepNow, core.KeepUntilEnded, core.KeepByDefault} {
			if _, err := e.svc.KeepAccess(e.ctx, c.by, string(c.holder), how); code(err) != c.want {
				t.Errorf("%s: %v, want %s", name, err, c.want)
			}
		}
	}
	if end := e.endOf(p.ID); end.Kept || !in(*end, 21*day) {
		t.Errorf("a refused wish moved the end: %+v", end)
	}
	if e.endOf(over.ID) != nil || e.endOf(lent.ID) != nil {
		t.Error("an ended or a lent access is listed as one")
	}
	if n := countEvents(e, "access.kept"); n != 0 {
		t.Errorf("%d entries in the audit log", n)
	}
}

// A chosen end is said as one, and stays when the person keeps the access. A day before it ends, a login for two days isn't
// near its end yet.
func TestAChosenEndStays(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(48 * time.Hour)
	p := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	end, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), core.KeepUntilEnded)
	if err != nil || end.UnlessUsed || end.Soon || !end.Kept || !in(end, 48*time.Hour) {
		t.Fatalf("a login for two days: %+v, %v", end, err)
	}
	storetest.AgeFamily(t, e.db, string(p.Family), 37*time.Hour)
	storetest.EndFamilyAt(t, e.db, string(p.Family), 11*time.Hour)
	if end := e.endOf(p.ID); end == nil || !end.Soon {
		t.Fatalf("eleven hours before its end: %+v", end)
	}
}

// Without a chosen end an agent's login ends by lack of use, or not at all if its person said so when they made it.
func TestAnAgentLoginWithoutAChosenEnd(t *testing.T) {
	for name, kept := range map[string]bool{"while used": false, "until ended": true} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			a, k := e.agent(e.web(e.owner), "worker")
			l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{UntilEnded: kept})
			if err != nil || l.ExpiresAt != nil {
				t.Fatalf("ends at %v: %v", l.ExpiresAt, err)
			}
			tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
			storetest.PassTime(t, e.db, 32*day)
			_, err = e.verify(tok.AccessToken, k, "/v1")
			if kept && err != nil || !kept && code(err) != problem.AuthorizationInactive {
				t.Fatalf("after 32 days without use: %v", err)
			}
			mcp, err := e.refreshAt(k, l.RefreshTokens["/mcp"])
			if kept != (err == nil) || kept && mcp.AccessToken == "" {
				t.Fatalf("its token for /mcp: %v", err)
			}
		})
	}
}

// An agent that a person lets work alone goes on for as long as they want: with short tokens, a refresh token that changes at
// each renewal, and the taint of its first day.
func TestAnAgentThatIsKeptWorksOn(t *testing.T) {
	e := setup(t)
	a, k := e.agent(e.web(e.owner), "worker")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{UntilEnded: true})
	if err != nil {
		t.Fatal(err)
	}
	rt := l.RefreshTokens["/v1"]
	var seen []string
	raised := false
	for range 12 { // it wakes every 40 days, for more than a year
		tok := e.mustRefreshAt(k, rt)
		p := e.mustVerify(tok.AccessToken, k)
		if slices.Contains(seen, tok.RefreshToken) || tok.RefreshToken == rt || tok.ExpiresIn > 15*60 {
			t.Fatalf("a token for %d s, or a refresh token that was there before", tok.ExpiresIn)
		}
		if ws := e.workSession(p.Session); raised && ws.Taint != string(core.TaintHigh) {
			t.Fatalf("its session starts at %s", ws.Taint)
		}
		if !raised {
			e.taint(p.Session, core.TaintHigh)
			raised = true
		}
		seen, rt = append(seen, tok.RefreshToken), tok.RefreshToken
		storetest.PassTime(t, e.db, 40*day)
		e.clock.Advance(40 * day)
		if _, err := e.verify(tok.AccessToken, k, "/v1"); code(err) != problem.Unauthenticated {
			t.Fatalf("an access token 40 days old: %v", err)
		}
	}
	if _, err := e.refreshAt(k, seen[0]); err == nil {
		t.Fatal("an old refresh token still works")
	}
	if _, err := e.refreshAt(tokenstest.NewES256(), rt); err == nil {
		t.Fatal("another key renews")
	}
}

// A person who keeps an agent until they end it keeps its next login too: the lists show one end for each holder, and
// the holder goes on with the new login. Nothing is taken over from another holder's, from one that was closed, or by a login with a
// chosen end.
func TestANewLoginIsKeptLikeTheOneBefore(t *testing.T) {
	for name, c := range map[string]struct {
		keep  bool
		close bool // the session of the first login
		ttl   time.Duration
		want  bool
	}{
		"kept":                     {keep: true, want: true},
		"not kept":                 {},
		"kept, a chosen end":       {keep: true, ttl: 40 * time.Hour},
		"kept, but it was stopped": {keep: true, close: true},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			web := e.web(e.owner)
			a, k := e.agent(web, "quarterly")
			first, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{UntilEnded: c.keep})
			if err != nil || first.UntilEnded != c.keep {
				t.Fatalf("the first login: kept %v, %v", first.UntilEnded, err)
			}
			if c.close {
				if err := e.svc.CloseSession(e.ctx, web, first.Session); err != nil {
					t.Fatal(err)
				}
			}
			second, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{TTL: c.ttl})
			if err != nil || second.UntilEnded != c.want || (second.ExpiresAt != nil) != (c.ttl != 0) {
				t.Fatalf("the second login: kept %v until %v, %v", second.UntilEnded, second.ExpiresAt, err)
			}
			api, mcp := e.mustRefreshAt(k, second.RefreshTokens["/v1"]), e.mustRefreshAt(k, second.RefreshTokens["/mcp"])
			storetest.PassTime(t, e.db, 40*day)
			for resource, tok := range map[string]string{"/v1": api.AccessToken, "/mcp": mcp.AccessToken} {
				if _, err := e.verify(tok, k, resource); (err == nil) != c.want {
					t.Errorf("%s of the second login after 40 days without use: %v", resource, err)
				}
			}
		})
	}
	t.Run("the one before too", func(t *testing.T) {
		e := setup(t)
		web := e.web(e.owner)
		a, k := e.agent(web, "quarterly")
		first, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{})
		if err != nil {
			t.Fatal(err)
		}
		tok := e.mustRefreshAt(k, first.RefreshTokens["/v1"])
		if _, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{UntilEnded: true}); err != nil {
			t.Fatal(err)
		}
		storetest.PassTime(t, e.db, 40*day)
		if _, err := e.verify(tok.AccessToken, k, "/v1"); err != nil {
			t.Errorf("the list says that the agent is kept, and its first login ended: %v", err)
		}
	})
	t.Run("another holder's", func(t *testing.T) {
		e := setup(t)
		_, _, p := e.device(allScope)
		if _, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), core.KeepUntilEnded); err != nil {
			t.Fatal(err)
		}
		_, _, other := e.device(allScope)
		if end := e.endOf(other.ID); other.ID == p.ID || end == nil || end.Kept {
			t.Errorf("another device: %+v", end)
		}
	})
}

// A person hears which of their accesses end soon, by name, from the web and from any of their devices. An agent hears nothing of
// them, nor another person.
func TestOnlyThePersonHearsWhichAccessesEndSoon(t *testing.T) {
	e := setup(t)
	_, _, dev := e.device(allScope)
	login, k := e.ownAgent(0)
	agent := e.mustVerify(e.mustRefreshAt(k, login.RefreshTokens["/v1"]).AccessToken, k)
	soon := func(p core.Principal) []core.EndingAccess {
		t.Helper()
		out, err := e.svc.EndingSoon(e.ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if got := soon(dev); len(got) != 0 {
		t.Fatalf("nothing ends soon, but: %+v", got)
	}
	// One made for a job of a few hours says nothing in its last ones, and one made for a day does.
	given := func(name string, ttl time.Duration) string {
		t.Helper()
		a, _ := e.agent(e.web(e.owner), name)
		if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{TTL: ttl}); err != nil {
			t.Fatal(err)
		}
		return string(a.ID)
	}
	given("a-job", 8*time.Hour)
	aDay := given("a-day", 24*time.Hour)
	storetest.PassTime(t, e.db, 7*time.Hour)
	if got := soon(dev); len(got) != 0 {
		t.Fatalf("a chosen end of today is news: %+v", got)
	}
	storetest.PassTime(t, e.db, 16*time.Hour)
	if got := soon(dev); len(got) != 1 || got[0].Holder != aDay {
		t.Fatalf("an hour before the end of a login for a day: %+v", got)
	}
	storetest.PassTime(t, e.db, 2*time.Hour)
	e.usedBefore(agent.Family, 25*day, daySec)
	for who, p := range map[string]core.Principal{"web": e.web(e.owner), "device": dev} {
		got := soon(p)
		if len(got) != 1 || got[0].Holder != string(agent.ID) || got[0].Name != login.Agent.Name || got[0].Name == "" || !got[0].End.Soon {
			t.Errorf("%s hears %+v", who, got)
		}
	}
	for who, p := range map[string]core.Principal{"the agent": agent, "another person": e.web(e.addUser("other", "member"))} {
		if got := soon(p); len(got) != 0 {
			t.Errorf("%s hears %+v", who, got)
		}
	}
}

// The holder of an access learns when that ends, with every token of it. What only works with the access of somebody else, and a
// web session, have none.
func TestAHolderLearnsWhenItsOwnAccessEnds(t *testing.T) {
	e := setup(t)
	login, k := e.ownAgent(48 * time.Hour)
	agent := e.mustVerify(e.mustRefreshAt(k, login.RefreshTokens["/v1"]).AccessToken, k)
	dev, dk, p := e.device(allScope)
	mcp, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	onMCP, err := e.verify(mcp.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	lent, app := p, p
	lent.ID, lent.Kind = agent.ID, agent.Kind
	app.App = "app_x"
	own := func(p core.Principal) *core.AccessEnd {
		t.Helper()
		end, err := e.svc.OwnAccess(e.ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return end
	}
	if end := own(agent); end == nil || !in(*end, 48*time.Hour) || end.UnlessUsed {
		t.Errorf("an agent with an end of its own: %+v", end)
	}
	for what, p := range map[string]core.Principal{"a device": p, "its token for /mcp": onMCP} {
		if end := own(p); end == nil || !end.UnlessUsed || !in(*end, 31*day) {
			t.Errorf("%s: %+v", what, end)
		}
	}
	storetest.CrowdAccesses(t, e.db, string(agent.Access), 2000) // more than a list of the person's accesses holds
	if end := own(agent); end == nil || !in(*end, 48*time.Hour) {
		t.Errorf("an agent of a person with thousands of accesses: %+v", end)
	}
	for what, p := range map[string]core.Principal{"a lent agent": lent, "an app under a device's access": app, "a web session": e.web(e.owner)} {
		if end := own(p); end != nil {
			t.Errorf("%s: %+v", what, end)
		}
	}
}
