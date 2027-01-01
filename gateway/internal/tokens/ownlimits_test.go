package tokens_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// own changes the workspace's own limits from whatever they are.
func (e *env) own(want tokens.WorkspaceLimits) tokens.OwnChange {
	e.t.Helper()
	cur, err := e.limiter().OwnLimits(e.ctx, e.wsp)
	if err != nil {
		e.t.Fatal(err)
	}
	c, err := e.limiter().SetOwnLimits(e.ctx, e.web(e.owner), cur.Own, want, true)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) endsIn(access core.FamilyID, want time.Duration) {
	e.t.Helper()
	if in := time.Until(storetest.AccessEnd(e.t, e.db, string(access))); (in - want).Abs() > time.Minute {
		e.t.Errorf("ends in %s, want %s", in, want)
	}
}

// A workspace's stricter limit ends no access without a word: each that it would end sooner has the week of the notice, never more
// than it had, and is told at once. Then it is over, also one that its person keeps.
func TestAWorkspacesLimitGivesTheNotice(t *testing.T) {
	for name, c := range map[string]struct {
		want       tokens.WorkspaceLimits
		unlessUsed bool
		code       problem.Code
	}{
		"without use": {tokens.WorkspaceLimits{IdleMax: 10 * dayS}, true, problem.AuthorizationInactive},
		"in all":      {tokens.WorkspaceLimits{AgeMax: 10 * dayS}, false, problem.AuthorizationExpired},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			kept, keptKey, p := e.device(allScope)
			_, _, nearly := e.device(allScope)
			_, _, fresh := e.device(allScope)
			storetest.KeepAccess(t, e.db, string(p.Family))
			for f, ago := range map[core.FamilyID]time.Duration{p.Family: 20 * day, nearly.Family: 28 * day} {
				e.usedBefore(f, ago, 1)
				storetest.AgeFamily(t, e.db, string(f), ago)
			}
			look, err := e.limiter().PreviewOwnLimits(e.ctx, e.web(e.owner), c.want)
			if err != nil || look.Loosens || len(look.Reached.Own) != 2 || len(look.Reached.Others) != 0 {
				t.Fatalf("previewed: %+v %v", look, err)
			}
			if end := e.endOf(p.ID); end.At != nil {
				t.Fatalf("a look changed something: %+v", end)
			}
			e.own(c.want)
			e.endsIn(p.Family, 7*day)
			e.endsIn(nearly.Family, 2*day) // what it had
			in := 10 * day
			if c.unlessUsed {
				in += day // the lag of its use, recorded under the limit from before
			}
			e.endsIn(fresh.Family, in)
			if end := e.endOf(p.ID); !end.Soon || end.LimitedBy != core.LimitedByWorkspace || end.UnlessUsed != c.unlessUsed || !end.Kept ||
				c.unlessUsed && end.IdleLimit != 10*day {
				t.Errorf("told: %+v", end)
			}
			if end := e.endOf(fresh.ID); end.Soon {
				t.Errorf("one that isn't near is told: %+v", end)
			}
			// A second change, also a stricter one, gives no second week.
			storetest.PassTime(t, e.db, 3*day)
			stricter := c.want
			if c.unlessUsed {
				stricter.IdleMax = 2 * dayS
			} else {
				stricter.AgeMax = 2 * dayS
			}
			e.own(stricter)
			e.endsIn(p.Family, 4*day)
			storetest.PassTime(t, e.db, 5*day)
			if _, err := e.verify(kept.AccessToken, keptKey, "/v1"); code(err) != c.code {
				t.Errorf("after the week: %v, want %s", err, c.code)
			}
		})
	}
}

// A use in the week keeps an access under a limit without use, and it isn't told of any more. It doesn't move the longest time in all.
func TestAUseInTheWeekOfTheNotice(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	e.usedBefore(p.Family, 20*day, 1)
	e.own(tokens.WorkspaceLimits{IdleMax: 10 * dayS})
	if end, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), core.KeepNow); err != nil || end.Soon {
		t.Errorf("kept: %+v %v", end, err)
	}
	e.endsIn(p.Family, 10*day+8*time.Hour) // with the lag of a use under this limit
	storetest.AgeFamily(t, e.db, string(p.Family), 20*day)
	e.own(tokens.WorkspaceLimits{IdleMax: 10 * dayS, AgeMax: 15 * dayS})
	if end, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), core.KeepNow); err != nil || !end.Soon || end.UnlessUsed {
		t.Errorf("the longest time after a use: %+v %v", end, err)
	}
	e.endsIn(p.Family, 7*day)
}

// The shortest limit holds, and an access names whose it is. The host's stricter one doesn't wait for the week.
func TestWhoseLimitEndsAnAccess(t *testing.T) {
	e := setup(t)
	login, k := e.ownAgent(48 * time.Hour)
	agent := e.mustVerify(e.mustRefreshAt(k, login.RefreshTokens["/v1"]).AccessToken, k)
	_, _, p := e.device(allScope)
	by := func(holder core.PrincipalID, want core.LimitedBy, in time.Duration, f core.FamilyID) {
		t.Helper()
		if end := e.endOf(holder); end == nil || end.LimitedBy != want {
			t.Errorf("%+v, want by %q", end, want)
		}
		e.endsIn(f, in)
	}
	lag := day // a use of now is recorded as up to a day later under 30 days
	by(p.ID, core.LimitedByOperator, 30*day+lag, p.Family)
	e.usedBefore(p.Family, 0, 1)
	e.own(tokens.WorkspaceLimits{IdleMax: 60 * dayS, AgeMax: 90 * dayS})
	by(p.ID, core.LimitedByOperator, 30*day, p.Family)
	e.own(tokens.WorkspaceLimits{IdleMax: 20 * dayS})
	by(p.ID, core.LimitedByWorkspace, 20*day, p.Family)
	by(agent.ID, core.LimitedByPerson, 48*time.Hour, agent.Family)
	e.own(tokens.WorkspaceLimits{IdleMax: 20 * dayS, AgeMax: 12 * dayS})
	by(p.ID, core.LimitedByWorkspace, 12*day, p.Family)
	strict := tokens.AccessLimits{IdleDefault: 30 * dayS, AgeMax: 9 * dayS}
	e.ask(strict)
	e.apply(strict)
	by(p.ID, core.LimitedByOperator, 9*day, p.Family)
	storetest.AgeFamily(t, e.db, string(p.Family), 8*day)
	by(p.ID, core.LimitedByOperator, day, p.Family)
}

// Refused: no limit at all, one that is longer than the host's, a looser one without a step-up, and one judged against limits that
// somebody changed since. Nothing is stored then.
func TestAWorkspacesLimitIsRefused(t *testing.T) {
	e := setup(t)
	host := tokens.AccessLimits{IdleDefault: 30 * dayS, IdleMax: 60 * dayS}
	e.ask(host)
	was := tokens.WorkspaceLimits{IdleMax: 20 * dayS}
	e.own(was)
	for name, c := range map[string]struct {
		was, want tokens.WorkspaceLimits
		stepped   bool
		code      problem.Code
	}{
		"under a day":            {was, tokens.WorkspaceLimits{IdleMax: dayS - 1}, true, problem.InvalidInput},
		"longer than the host's": {was, tokens.WorkspaceLimits{IdleMax: 61 * dayS}, true, problem.InvalidInput},
		"longer":                 {was, tokens.WorkspaceLimits{IdleMax: 21 * dayS}, false, problem.StepUpRequired},
		"none":                   {was, tokens.WorkspaceLimits{}, false, problem.StepUpRequired},
		"one of each":            {was, tokens.WorkspaceLimits{AgeMax: 90 * dayS}, false, problem.StepUpRequired},
		"changed since":          {tokens.WorkspaceLimits{}, tokens.WorkspaceLimits{IdleMax: 10 * dayS}, true, problem.Conflict},
	} {
		if _, err := e.limiter().SetOwnLimits(e.ctx, e.web(e.owner), c.was, c.want, c.stepped); code(err) != c.code {
			t.Errorf("%s: %v, want %s", name, err, c.code)
		}
		if s, err := e.limiter().OwnLimits(e.ctx, e.wsp); err != nil || s.Own != was {
			t.Errorf("%s: %+v %v", name, s, err)
		}
	}
	if _, err := e.limiter().SetOwnLimits(e.ctx, e.web(e.owner), was, tokens.WorkspaceLimits{IdleMax: 19 * dayS, AgeMax: 90 * dayS}, false); err != nil {
		t.Errorf("a stricter one without a step-up: %v", err)
	}
}

// A longer limit brings back nothing that had ended under the shorter one, also if nobody has marked it yet.
func TestALongerLimitOfTheWorkspaceBringsNothingBack(t *testing.T) {
	e := setup(t)
	old, k, p := e.device(allScope)
	e.own(tokens.WorkspaceLimits{IdleMax: 2 * dayS})
	e.usedBefore(p.Family, 0, 1)
	storetest.PassTime(t, e.db, 8*day)
	e.own(tokens.WorkspaceLimits{})
	if _, err := e.verify(old.AccessToken, k, "/v1"); code(err) != problem.AuthorizationInactive {
		t.Errorf("came back: %v", err)
	}
}

// Whoever changes the limits sees their own accesses by name, and of the others only how many each member gave.
func TestAChangeCountsWhatOthersGave(t *testing.T) {
	e := setup(t)
	bob := e.addUser("bob")
	_, _, mine := e.device(allScope)
	e.usedBefore(mine.Family, 20*day, 1)
	for range 2 {
		k := tokenstest.NewEd25519()
		p := e.mustVerify(e.login(bob, k, "ops:read").AccessToken, k)
		e.usedBefore(p.Family, 20*day, 1)
	}
	c, err := e.limiter().PreviewOwnLimits(e.ctx, e.web(e.owner), tokens.WorkspaceLimits{IdleMax: 10 * dayS})
	if err != nil || len(c.Reached.Own) != 1 || c.Reached.Own[0].Holder != string(mine.ID) || c.Reached.Own[0].Name == "" ||
		len(c.Reached.Others) != 1 || c.Reached.Others[bob] != 2 || c.Reached.WorkspaceAgents != 0 {
		t.Errorf("reached: %+v %v", c.Reached, err)
	}
	// An agent of the workspace is no member's, and is counted apart.
	_, login, wk := e.workspaceAgent(true)
	e.usedBefore(e.mustVerify(login.AccessToken, wk).Family, 20*day, 1)
	c, err = e.limiter().PreviewOwnLimits(e.ctx, e.web(e.owner), tokens.WorkspaceLimits{IdleMax: 10 * dayS})
	if err != nil || len(c.Reached.Others) != 1 || c.Reached.Others[bob] != 2 || c.Reached.WorkspaceAgents != 1 {
		t.Errorf("with an agent of the workspace: %+v %v", c.Reached, err)
	}
}

// An access that had less than a week left is told at once too, not only in the last quarter of the new limit, until its person uses it.
func TestAShortRestIsToldAtOnce(t *testing.T) {
	e := setup(t)
	e.own(tokens.WorkspaceLimits{IdleMax: 2 * dayS})
	_, _, p := e.device(allScope) // after the limit, so that it has no week of its own
	e.usedBefore(p.Family, 36*time.Hour, 1)
	e.own(tokens.WorkspaceLimits{IdleMax: dayS})
	e.endsIn(p.Family, 12*time.Hour)
	if end := e.endOf(p.ID); !end.Soon {
		t.Errorf("not told: %+v", end)
	}
	storetest.PassTime(t, e.db, time.Hour)
	if end, err := e.svc.KeepAccess(e.ctx, e.web(e.owner), string(p.ID), core.KeepNow); err != nil || end.Soon {
		t.Errorf("used since: %+v %v", end, err)
	}
}

// A stricter time without use after a delivered notice is news, though the end is the same: the first message told the person to use
// the access less often than they now have to. The same limit isn't told twice, and there is no second week.
func TestAnotherLimitIsToldAgain(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	e.usedBefore(p.Family, 20*day, 1)
	near := func(told bool, idle time.Duration) []core.NearEnd {
		t.Helper()
		got, err := e.svc.NearEnds(e.ctx, e.wsp, e.owner)
		if err != nil || len(got) != 1 || got[0].Told != told || got[0].End.IdleLimit != idle {
			t.Fatalf("near ends: %+v %v", got, err)
		}
		return got
	}
	tell := func(idle time.Duration) {
		t.Helper()
		if err := e.svc.ToldEnds(e.ctx, e.wsp, e.owner, near(false, idle)); err != nil {
			t.Fatal(err)
		}
		near(true, idle)
	}
	e.own(tokens.WorkspaceLimits{IdleMax: 10 * dayS})
	tell(10 * day)
	storetest.PassTime(t, e.db, 3*day)
	near(true, 10*day)
	e.own(tokens.WorkspaceLimits{IdleMax: 2 * dayS})
	e.endsIn(p.Family, 4*day)
	tell(2 * day)
	e.own(tokens.WorkspaceLimits{IdleMax: 2 * dayS, AgeMax: 90 * dayS})
	near(true, 2*day)
}

// "Unless you use it" is wrong once the workspace's longest time in all ends the access at the same time.
func TestAFixedEndInPlaceOfALimitWithoutUseIsTold(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	storetest.AgeFamily(t, e.db, string(p.Family), 20*day)
	e.usedBefore(p.Family, 20*day, 1)
	near := func(told, unlessUsed bool) []core.NearEnd {
		t.Helper()
		got, err := e.svc.NearEnds(e.ctx, e.wsp, e.owner)
		if err != nil || len(got) != 1 || got[0].Told != told || got[0].End.UnlessUsed != unlessUsed {
			t.Fatalf("near ends: %+v %v", got, err)
		}
		return got
	}
	for _, c := range []struct {
		limits     tokens.WorkspaceLimits
		unlessUsed bool
	}{{tokens.WorkspaceLimits{IdleMax: 10 * dayS}, true}, {tokens.WorkspaceLimits{IdleMax: 10 * dayS, AgeMax: 2 * dayS}, false}} {
		e.own(c.limits)
		e.endsIn(p.Family, 7*day)
		if err := e.svc.ToldEnds(e.ctx, e.wsp, e.owner, near(false, c.unlessUsed)); err != nil {
			t.Fatal(err)
		}
		near(true, c.unlessUsed)
	}
}

// A limit that comes back after another one is told as a notice of its own, with the end of the first week.
func TestALimitThatComesBackIsToldAgain(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	e.usedBefore(p.Family, 20*day, 1)
	for i, days := range []int32{10, 12, 10} {
		e.own(tokens.WorkspaceLimits{IdleMax: days * dayS})
		e.endsIn(p.Family, time.Duration(7-i)*day)
		got, err := e.svc.NearEnds(e.ctx, e.wsp, e.owner)
		if err != nil || len(got) != 1 || got[0].Told || got[0].Notice != i {
			t.Fatalf("notice %d: %+v %v", i, got, err)
		}
		if err := e.svc.ToldEnds(e.ctx, e.wsp, e.owner, got); err != nil {
			t.Fatal(err)
		}
		storetest.PassTime(t, e.db, day)
	}
}

// Members connect the same app. Each counts for themselves, and the admin's own is named only when it is reached itself.
func TestAChangeCountsAnAppOfSeveralMembers(t *testing.T) {
	e := setup(t)
	bob, eve := e.addUser("bob"), e.addUser("eve")
	_, _, mine := e.device(allScope)
	e.usedBefore(mine.Family, 0, 1)
	storetest.MakeFamilyOfApp(t, e.db, string(mine.Family), string(mine.Family))
	for _, user := range []core.UserID{bob, eve} {
		k := tokenstest.NewEd25519()
		p := e.mustVerify(e.login(user, k, "ops:read").AccessToken, k)
		storetest.MakeFamilyOfApp(t, e.db, string(p.Family), string(p.Family))
		e.usedBefore(p.Family, 20*day, 1)
	}
	look := func(own int) {
		t.Helper()
		c, err := e.limiter().PreviewOwnLimits(e.ctx, e.web(e.owner), tokens.WorkspaceLimits{IdleMax: 10 * dayS})
		if err != nil || len(c.Reached.Own) != own || len(c.Reached.Others) != 2 || c.Reached.Others[bob] != 1 || c.Reached.Others[eve] != 1 {
			t.Errorf("reached, %d of the admin's: %+v %v", own, c.Reached, err)
		}
	}
	look(0)
	e.usedBefore(mine.Family, 20*day, 1)
	look(1)
}

// Once the host allows less than a limit of the workspace, that limit is no obstacle to changing the other one.
func TestALimitBeyondTheHostsLeavesTheOtherFree(t *testing.T) {
	e := setup(t)
	was := tokens.WorkspaceLimits{IdleMax: 60 * dayS}
	e.own(was)
	host := tokens.AccessLimits{IdleDefault: 10 * dayS, IdleMax: 20 * dayS}
	e.ask(host)
	e.apply(host)
	want := tokens.WorkspaceLimits{IdleMax: 60 * dayS, AgeMax: 90 * dayS}
	e.own(want)
	if _, err := e.limiter().SetOwnLimits(e.ctx, e.web(e.owner), want, tokens.WorkspaceLimits{IdleMax: 50 * dayS, AgeMax: 90 * dayS}, true); code(err) != problem.InvalidInput {
		t.Errorf("another one beyond the host's: %v", err)
	}
}
