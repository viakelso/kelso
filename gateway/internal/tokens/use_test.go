package tokens_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// usedBefore moves an access's last use that far back, recorded with a lag of so many seconds.
func (e *env) usedBefore(access core.FamilyID, ago time.Duration, lag int) {
	e.t.Helper()
	storetest.SetLastUse(e.t, e.db, string(access), ago, lag)
}

func (e *env) lastUse(access core.FamilyID) (ago time.Duration, lag int) {
	e.t.Helper()
	return storetest.LastUse(e.t, e.db, string(access))
}

const (
	day    = 24 * time.Hour
	daySec = 86400
)

// Work counts for the access it was done under: with a token exchanged for /mcp too, and that of an app's or an agent's
// helpers. It counts for nobody when a person's sign-in lent the agent: else the sign-in never ended. The migration says the
// same of the families that were there before it.
func TestWhoseUse(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	want := map[core.FamilyID]core.FamilyID{p.Family: p.Family}
	r, err := e.resourceExchange(dev.AccessToken, dk, dev.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	mcp, err := e.verify(r.AccessToken, dk, "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	want[mcp.Family] = p.Family

	a, ak := e.agent(p, "lent")
	lentTok := e.mustExchange(dev.AccessToken, a, ak, exch{scope: "ops:read"}).AccessToken
	lent := e.mustVerify(lentTok, ak)
	b, bk := e.agent(lent, "lent-helper")
	want[lent.Family] = ""
	want[e.mustVerify(e.mustExchange(lentTok, b, bk, exch{scope: "ops:read"}).AccessToken, bk).Family] = ""

	// An app's access is the same but for its app_id, and the family of its agent the same as a lent one but for its parent.
	_, _, app := e.device(allScope)
	apps := core.FamilyID(storetest.MakeFamilyOfApp(t, e.db, string(app.Family), string(lent.Family)))
	want[app.Family], want[apps] = app.Family, app.Family

	own, ok := e.agent(e.web(e.owner), "own-login")
	l, err := e.svc.CreateAgentLogin(e.ctx, e.web(e.owner), own.ID, core.AgentLoginRequest{TTL: 8 * time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	ownTok, err := e.refreshAt(ok, l.RefreshTokens["/v1"])
	if err != nil {
		t.Fatal(err)
	}
	agent := e.mustVerify(ownTok.AccessToken, ok)
	want[agent.Family] = agent.Family
	h, hk := e.agent(agent, "own-helper")
	e.keyOf[ownTok.AccessToken] = ok
	want[e.mustVerify(e.mustExchange(ownTok.AccessToken, h, hk, exch{scope: "ops:read"}).AccessToken, hk).Family] = agent.Family

	tk := tokenstest.NewES256()
	e.signedIn(e.owner, tk)
	top := e.mustVerify(e.topToken(tk).AccessToken, tk)
	want[top.Family] = "" // it can't be renewed and has an end of its own

	check := func(when string) {
		t.Helper()
		for fam, access := range want {
			got, used, root := storetest.CountsFor(t, e.db, string(fam))
			if got != string(access) || used != (root && access != "") {
				t.Errorf("%s: %s counts for %q, want %q; has a last use: %v", when, fam, got, access, used)
			}
		}
	}
	check("made now")

	storetest.UseFromBefore(t, e.db, map[string]time.Duration{string(mcp.Family): 3 * day, string(lent.Family): day})
	check("made before")
	// The newest renewal under the access, but none of the agent it lent.
	if ago, lag := e.lastUse(p.Family); ago.Round(time.Hour) != 3*day || lag != daySec {
		t.Errorf("last used %s ago, lag %d", ago, lag)
	}
}

// A use is recorded once within its lag. The smaller of the stored lag and that of now decides: else a use would be lost
// that was recorded under a tight limit, before it was loosened. A gateway's own clock, here a century ahead, has no part.
func TestUseIsRecordedOnceWithinItsLag(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	for _, c := range []struct {
		name     string
		ago      time.Duration
		lag      int
		recorded bool
	}{
		{"within the lag", 23 * time.Hour, daySec, false},
		{"after it", 25 * time.Hour, daySec, true},
		{"within that of now, after a tight one", 23 * time.Hour, 2880, true},
		{"after that of now, within a longer one", 25 * time.Hour, 2 * daySec, true},
	} {
		e.usedBefore(p.Access, c.ago, c.lag)
		now := e.mustVerify(dev.AccessToken, dk)
		if now.UseDue != c.recorded {
			t.Errorf("%s: due %v", c.name, now.UseDue)
		}
		if ago, _ := e.lastUse(p.Access); ago < c.ago {
			t.Errorf("%s: a request that did nothing yet was recorded", c.name)
		}
		// Of two requests at once, the second is as sure as the first that a use is due.
		now.UseDue = true
		e.svc.Used(e.ctx, now)
		ago, lag := e.lastUse(p.Access)
		if recorded := ago < time.Hour; recorded != c.recorded || recorded && lag != daySec {
			t.Errorf("%s: last used %s ago with lag %d", c.name, ago, lag)
		}
	}
}

// Renewing and exchanging isn't use: a client does it on a timer.
func TestRenewingIsNoUse(t *testing.T) {
	e := setup(t)
	dev, dk, p := e.device(allScope)
	e.usedBefore(p.Access, 5*day, daySec)
	r, err := e.refreshAt(dk, dev.RefreshToken)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.resourceExchange(r.AccessToken, dk, r.AccessToken, issuer+"/mcp", ""); err != nil {
		t.Fatal(err)
	}
	if ago, _ := e.lastUse(p.Access); ago < 5*day {
		t.Errorf("last used %s ago", ago)
	}
}

// An access that ended records no use, also when the use waited for the end to be committed.
func TestAnEndedAccessRecordsNoUse(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	p.UseDue = true
	e.usedBefore(p.Access, 5*day, daySec)
	release, waited := storetest.HoldFamily(t, e.db, string(p.Access))
	done := make(chan struct{})
	go func() { defer close(done); e.svc.Used(e.ctx, p) }()
	waited()
	release(true)
	<-done
	if ago, _ := e.lastUse(p.Access); ago < 5*day {
		t.Error("recorded after it was revoked")
	}

	_, _, q := e.device(allScope)
	q.UseDue = true
	e.usedBefore(q.Access, 5*day, daySec)
	storetest.EndFamilyAt(t, e.db, string(q.Access), -time.Second)
	e.svc.Used(e.ctx, q)
	if ago, _ := e.lastUse(q.Access); ago < 5*day {
		t.Error("recorded after its chosen end")
	}
}

// A round of an active watch is a use of the access it belongs to, for each access that shares the source. That of a lent
// agent is nobody's, and neither a paused watch nor one that no broker works on is use.
func TestAWatchKeepsItsAccessInUse(t *testing.T) {
	e := setup(t)
	w := string(e.wsp)
	_, _, p := e.device(allScope)
	_, _, same := e.device(allScope)
	_, _, paused := e.device(allScope)
	_, _, idle := e.device(allScope)
	lender, _, lp := e.device(allScope)
	a, ak := e.agent(lp, "lent")
	lent := e.mustVerify(e.mustExchange(lender.AccessToken, a, ak, exch{scope: "ops:read"}).AccessToken, ak)

	storetest.WatchSources(t, e.db, w, string(e.owner))
	watch := func(by core.Principal, source, status string) {
		t.Helper()
		storetest.AddWatch(t, e.db, w, string(e.owner), string(by.Family), source, status == "paused")
	}
	watch(p, "src_a", "active")
	watch(same, "src_a", "active")
	watch(lent, "src_a", "active")
	watch(paused, "src_a", "paused")
	watch(idle, "src_failing", "active")
	watch(idle, "src_over", "active")
	all := []core.Principal{p, same, lp, paused, idle}
	for _, x := range all {
		e.usedBefore(x.Access, 5*day, daySec)
	}
	if err := e.svc.RecordUses(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	for i, used := range []bool{true, true, false, false, false} {
		if ago, _ := e.lastUse(all[i].Access); (ago < time.Hour) != used {
			t.Errorf("access %d: last used %s ago, want used %v", i, ago, used)
		}
	}
}

// A use that couldn't be recorded is recorded by a later round: it may have been the access's last for long, and the access
// would end too early. Nobody else's round takes it, and a row somebody holds doesn't stop those of the watches.
func TestAMissedUseIsRecordedLater(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	_, _, held := e.device(allScope)
	_, _, watching := e.device(allScope)
	storetest.WatchSources(t, e.db, string(e.wsp), string(e.owner))
	for _, x := range []core.Principal{p, held, watching} {
		e.usedBefore(x.Access, 5*day, daySec)
	}
	for _, x := range []core.Principal{held, watching} {
		storetest.AddWatch(t, e.db, string(e.wsp), string(e.owner), string(x.Family), "src_a", false)
	}
	p.UseDue = true
	release, _ := storetest.HoldFamily(t, e.db, string(p.Access))
	releaseHeld, _ := storetest.HoldFamily(t, e.db, string(held.Access))
	e.svc.Used(e.ctx, p)
	if ago, _ := e.lastUse(p.Access); ago < 5*day {
		t.Fatal("recorded while its row was held")
	}
	if err := e.svc.RecordUses(e.ctx, e.wsp); err == nil {
		t.Error("a round that couldn't record a missed use succeeded, so nothing repeats it")
	}
	if ago, _ := e.lastUse(watching.Access); ago > time.Hour {
		t.Errorf("the round of a watch was not recorded beside a held one: %s ago", ago)
	}
	release(false)
	releaseHeld(false)
	if err := e.svc.RecordUses(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	for _, x := range []core.Principal{p, held} {
		if ago, _ := e.lastUse(x.Access); ago > time.Hour {
			t.Errorf("last used %s ago", ago)
		}
	}
	// Once recorded it is done with: another round must not make it use again.
	e.usedBefore(p.Access, 5*day, daySec)
	if err := e.svc.RecordUses(e.ctx, e.wsp); err != nil {
		t.Fatal(err)
	}
	if ago, _ := e.lastUse(p.Access); ago < 5*day {
		t.Error("a missed use was recorded twice")
	}
}
