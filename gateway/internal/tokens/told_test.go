package tokens_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// Each end is told once: not again while it stands, and again when a use has moved it and it has come near once more.
func TestAnEndIsToldOnceUntilAUseMovesIt(t *testing.T) {
	e := setup(t)
	login, k := e.ownAgent(0)
	agent := e.mustVerify(e.mustRefreshAt(k, login.RefreshTokens["/v1"]).AccessToken, k)
	near := func(want int, told bool) []core.NearEnd {
		t.Helper()
		got, err := e.svc.NearEnds(e.ctx, e.wsp, e.owner)
		if err != nil || len(got) != want || want > 0 && (got[0].Told != told || got[0].Holder != string(agent.ID) || got[0].Name != login.Agent.Name) {
			t.Fatalf("near ends: %+v %v", got, err)
		}
		return got
	}
	near(0, false)
	e.usedBefore(agent.Family, 25*day, daySec)
	if err := e.svc.ToldEnds(e.ctx, e.wsp, e.owner, near(1, false)); err != nil {
		t.Fatal(err)
	}
	near(1, true)
	e.usedBefore(agent.Family, 25*day-time.Hour, daySec) // an hour later is the same end, as after a pause that isn't counted yet
	near(1, true)
	e.usedBefore(agent.Family, 25*day-3*time.Hour, daySec)
	near(1, false)
	e.usedBefore(agent.Family, 25*day+5*time.Minute, daySec) // an earlier one is news, however little: they were told a time that is too late
	near(1, false)
	e.usedBefore(agent.Family, 25*day, daySec)
	storetest.PassTime(t, e.db, 2*24*time.Hour)
	near(1, true)
	e.usedBefore(agent.Family, 24*day, daySec)
	near(1, false)
}

// Somebody whose access ended by itself is told what ended and why, until they say that they saw it. Nobody else hears of it,
// and it isn't said of what they ended themselves, of a job for a few hours, or of a holder that has a new access.
func TestThePersonSeesWhatEndedAndWhy(t *testing.T) {
	e := setup(t)
	web := e.web(e.owner)
	unused, k := e.ownAgent(0)
	agent := e.mustVerify(e.mustRefreshAt(k, unused.RefreshTokens["/v1"]).AccessToken, k)
	given := func(name string, ttl time.Duration) core.AgentID {
		t.Helper()
		a, _ := e.agent(web, name)
		if _, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{TTL: ttl}); err != nil {
			t.Fatal(err)
		}
		return a.ID
	}
	given("a-job", 8*time.Hour)
	aDay, again, removed, ended := given("a-day", 24*time.Hour), given("again", 24*time.Hour), given("removed", 24*time.Hour), given("by-hand", 24*time.Hour)
	if err := e.svc.RevokeSignedIn(e.ctx, web, core.PrincipalID(ended)); err != nil {
		t.Fatal(err)
	}
	sweep := func() {
		t.Helper()
		if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil {
			t.Fatal(err)
		}
	}
	list := func(p core.Principal) []core.EndedAccess {
		t.Helper()
		got, err := e.svc.Ended(e.ctx, p)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	storetest.PassTime(t, e.db, 25*time.Hour)
	sweep()
	if err := e.svc.DeleteAgent(e.ctx, web, removed); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.CreateAgentLogin(e.ctx, web, again, core.AgentLoginRequest{}); err != nil {
		t.Fatal(err)
	}
	e.usedBefore(agent.Family, 40*day, daySec)
	storetest.PassTime(t, e.db, time.Minute)
	sweep()
	got := list(web)
	why := map[string]problem.Code{}
	for _, a := range got {
		why[a.Name] = a.Reason
		if a.At.IsZero() {
			t.Errorf("without a time: %+v", a)
		}
	}
	if len(got) != 2 || why[unused.Agent.Name] != problem.AuthorizationInactive || why["a-day"] != problem.AuthorizationExpired {
		t.Fatalf("ended: %+v", got)
	}
	_, _, dev := e.device(allScope)
	if n := len(list(dev)); n != 2 {
		t.Errorf("a device of theirs hears of %d", n)
	}
	app := web
	app.App, app.WebSession = "app_x", ""
	other := e.web(e.addUser("other", "member"))
	for who, p := range map[string]core.Principal{"the agent": agent, "an app": app, "another person": other} {
		if a := list(p); len(a) != 0 {
			t.Errorf("%s hears %+v", who, a)
		}
	}
	// Only the person says that they saw it, and it stays said.
	for who, p := range map[string]core.Principal{"the agent": agent, "an app": app} {
		if err := e.svc.EndSeen(e.ctx, p, string(aDay)); code(err) != problem.InsufficientScope {
			t.Errorf("%s dismisses: %v", who, err)
		}
	}
	if err := e.svc.EndSeen(e.ctx, other, string(aDay)); err != nil {
		t.Fatal(err)
	}
	if n := len(list(web)); n != 2 {
		t.Fatalf("another person dismissed it: %d left", n)
	}
	if err := e.svc.EndSeen(e.ctx, web, string(aDay)); err != nil {
		t.Fatal(err)
	}
	if got := list(web); len(got) != 1 || got[0].Name != unused.Agent.Name {
		t.Fatalf("after one was seen: %+v", got)
	}
}
