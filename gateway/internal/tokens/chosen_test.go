package tokens_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// A person takes the end off that they chose for an agent's login. It then lasts as one made without an end, on both of its
// resources and with what it lent for as long. What it lent for less still ends when it was to.
func TestAPersonTakesAChosenEndOff(t *testing.T) {
	e := setup(t)
	web := e.web(e.owner)
	l, k := e.ownAgent(48 * time.Hour)
	api, mcp := e.mustRefreshAt(k, l.RefreshTokens["/v1"]), e.mustRefreshAt(k, l.RefreshTokens["/mcp"])
	p := e.mustVerify(api.AccessToken, k)
	if end := e.endOf(p.ID); end == nil || !end.Chosen || end.UnlessUsed || !in(*end, 48*time.Hour) {
		t.Fatalf("a login for two days: %+v", end)
	}
	end, err := e.svc.KeepAccess(e.ctx, web, string(p.ID), core.KeepWithoutChosenEnd)
	if err != nil || end.Chosen || end.Kept || !end.UnlessUsed || !in(end, 31*day) {
		t.Fatalf("without the end: %+v, %v", end, err)
	}
	if now := e.endOf(p.ID); now == nil || now.Chosen || !in(*now, 31*day) {
		t.Fatalf("the list says %+v", now)
	}
	storetest.PassTime(t, e.db, 10*day)
	for resource, rt := range map[string]string{"/v1": api.RefreshToken, "/mcp": mcp.RefreshToken} {
		tok := e.mustRefreshAt(k, rt)
		if _, err := e.verify(tok.AccessToken, k, resource); err != nil {
			t.Errorf("%s after the old end: %v", resource, err)
		}
	}
	if _, err := e.svc.KeepAccess(e.ctx, web, string(p.ID), core.KeepWithoutChosenEnd); code(err) != problem.NotFound {
		t.Errorf("a second time there is nothing to take off: %v", err)
	}
	if n := countEvents(e, "access.kept"); n != 1 || e.audit.Entries()[len(e.audit.Entries())-1].Fields["asked"] != "without_chosen_end" {
		t.Errorf("%d entries in the audit log, the last %+v", n, e.audit.Entries()[len(e.audit.Entries())-1])
	}
	storetest.PassTime(t, e.db, 32*day)
	if end := e.endOf(p.ID); end != nil {
		t.Errorf("after 32 days without use it still lives: %+v", end)
	}
}

// Taking the end off goes past no limit of whoever runs kelso, and an agent that is kept stays kept.
func TestWithoutAChosenEndTheLimitsHold(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(48 * time.Hour)
	p := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	limits := tokens.AccessLimits{IdleDefault: 30 * dayS, AgeMax: 60 * dayS}
	e.ask(limits)
	e.apply(limits)
	for _, how := range []core.Keep{core.KeepUntilEnded, core.KeepWithoutChosenEnd} {
		if _, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), how); err != nil {
			t.Fatal(err)
		}
	}
	if end := e.endOf(p.ID); end == nil || !end.Kept || end.Chosen || end.UnlessUsed || !in(*end, 60*day) {
		t.Fatalf("under a greatest age of 60 days: %+v", end)
	}
}

// An agent that its person keeps takes that over to a login that loses its end, as a new one without an end does: the lists show one
// end for each agent.
func TestAKeptAgentKeepsTheLoginThatLosesItsEnd(t *testing.T) {
	e := setup(t)
	web := e.web(e.owner)
	a, k := e.agent(web, "quarterly")
	if _, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{UntilEnded: true}); err != nil {
		t.Fatal(err)
	}
	l, err := e.svc.CreateAgentLogin(e.ctx, web, a.ID, core.AgentLoginRequest{TTL: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	if _, err := e.svc.KeepAccess(e.ctx, web, string(a.ID), core.KeepWithoutChosenEnd); err != nil {
		t.Fatal(err)
	}
	storetest.PassTime(t, e.db, 40*day)
	if _, err := e.verify(tok.AccessToken, k, "/v1"); err != nil {
		t.Errorf("after 40 days without use: %v", err)
	}
}

// Only the person takes an end off, and only off an agent's login that has one: the agent itself would never end.
func TestWhoMayTakeAChosenEndOff(t *testing.T) {
	e := setup(t)
	_, _, dev := e.device(allScope)
	l, k := e.ownAgent(48 * time.Hour)
	own := e.mustVerify(e.mustRefreshAt(k, l.RefreshTokens["/v1"]).AccessToken, k)
	storetest.EndFamilyAt(t, e.db, string(dev.Family), 5*day)
	without, _ := e.agent(e.web(e.owner), "no-end")
	if _, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), without.ID, core.AgentLoginRequest{}); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		by     core.Principal
		holder core.PrincipalID
		want   problem.Code
	}{
		"the agent itself":      {own, own.ID, problem.InsufficientScope},
		"a device":              {dev, own.ID, problem.InsufficientScope},
		"another person":        {e.web(e.addUser("bob")), own.ID, problem.NotFound},
		"an agent without one":  {e.web(e.owner), core.PrincipalID(without.ID), problem.NotFound},
		"a device's own access": {e.web(e.owner), dev.ID, problem.NotFound},
	} {
		if _, err := e.svc.KeepAccess(e.ctx, c.by, string(c.holder), core.KeepWithoutChosenEnd); code(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	if end := e.endOf(own.ID); end == nil || !end.Chosen || !in(*end, 48*time.Hour) {
		t.Errorf("a refused wish moved the end: %+v", end)
	}
	if end := e.endOf(dev.ID); end == nil || end.Chosen || !in(*end, 5*day) {
		t.Errorf("the device's end: %+v", end)
	}
	if n := countEvents(e, "access.kept"); n != 0 {
		t.Errorf("%d entries in the audit log", n)
	}
}

// What the agent lent ends with the agent's own end if it was lent for as long, and else at its own.
func TestWhatWasLentWithoutAChosenEnd(t *testing.T) {
	e := setup(t)
	l, k := e.ownAgent(48 * time.Hour)
	tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
	p := e.mustVerify(tok.AccessToken, k)
	long, lk := e.agent(p, "as-long")
	short, sk := e.agent(p, "short")
	lent := e.mustExchange(tok.AccessToken, long, lk, exch{scope: "ops:read"})
	brief := e.mustExchange(tok.AccessToken, short, sk, exch{scope: "ops:read", constraints: `{"ttl":"24h"}`})
	if _, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), core.KeepWithoutChosenEnd); err != nil {
		t.Fatal(err)
	}
	storetest.PassTime(t, e.db, 3*day)
	if _, err := e.verify(brief.AccessToken, sk, "/v1"); err == nil {
		t.Error("what was lent for a day lives on the third")
	}
	if _, err := e.verify(lent.AccessToken, lk, "/v1"); err != nil {
		t.Errorf("what was lent for as long as the access: %v", err)
	}
}

// endingLocators takes locators with an expiry, as the login with a chosen end has.
type endingLocators struct{ *locators }

func (l endingLocators) AddLocator(ctx context.Context, kind store.LocatorKind, id string, wsp ids.WorkspaceID, exp *time.Time) error {
	if exp == nil {
		return errors.New("the locator of a login with a chosen end ends with it")
	}
	return l.locators.AddLocator(ctx, kind, id, wsp, nil)
}

// The locator of a refresh token ends with the token. If it stayed, the login would end at the old time in every workspace but
// the first. When it can't be changed, nothing is.
func TestTheLocatorsOutliveAChosenEnd(t *testing.T) {
	loc := &locators{rows: map[string]ids.WorkspaceID{}}
	e := setupDeps(t, func(d *tokens.Deps) { d.Locators = endingLocators{loc} })
	a, _ := e.agent(e.web(e.owner), "worker")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), a.ID, core.AgentLoginRequest{TTL: 48 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	loc.fail = true
	if _, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(a.ID), core.KeepWithoutChosenEnd); err == nil {
		t.Fatal("it said that the end is gone")
	}
	if end := e.endOf(core.PrincipalID(a.ID)); end == nil || !end.Chosen {
		t.Fatalf("after a failure: %+v", end)
	}
	loc.kept = nil
	if _, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(a.ID), core.KeepWithoutChosenEnd); err != nil {
		t.Fatal(err)
	}
	slices.Sort(loc.kept)
	if kept := slices.Compact(loc.kept); len(kept) != len(l.RefreshTokens) {
		t.Errorf("kept the locators %v of %d refresh tokens", kept, len(l.RefreshTokens))
	}
}
