package tokens_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Somebody whose kelso was off for five weeks authorizes nothing again: the pause isn't time without use, for the gateway that starts
// after it or for one whose machine slept. What the access had left before it has it still, and no more, however many gateways
// start. The time of the last use that is shown stays the true one.
func TestTimeInWhichKelsoWasOffIsNoTimeWithoutUse(t *testing.T) {
	const pause = 35 * day
	for name, back := range map[string]func(e *env){
		"two gateways start": func(e *env) { e.ask(tokens.DefaultAccessLimits); e.ask(tokens.DefaultAccessLimits) },
		"the machine slept":  func(e *env) { e.sweep(); e.sweep() },
		"nobody counted it":  func(*env) {},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			_, _, p := e.device(allScope)
			over, overKey, op := e.device(allScope)
			e.usedBefore(p.Family, 10*day, daySec)
			e.usedBefore(op.Family, 40*day, daySec)
			storetest.SwitchedOff(t, e.db, pause)
			back(e)
			if end := e.endOf(p.ID); end == nil || !end.UnlessUsed || !in(*end, 21*day) {
				t.Fatalf("10 of 30 days were gone before the pause: %+v", end)
			}
			if ago, _ := e.lastUse(p.Family); ago < pause+10*day-time.Hour {
				t.Errorf("the last use is said to be %s ago", ago)
			}
			if _, err := e.verify(over.AccessToken, overKey, "/v1"); code(err) != problem.AuthorizationInactive {
				t.Errorf("over before the pause: %v", err)
			}
			e.sweep() // a gateway that runs on has counted it by the time of a second pause
			storetest.SwitchedOff(t, e.db, pause)
			back(e)
			if end := e.endOf(p.ID); end == nil || !in(*end, 21*day) {
				t.Fatalf("after a second pause: %+v", end)
			}
			e.sweep()
			storetest.PassTime(t, e.db, 22*day)
			if end := e.endOf(p.ID); end != nil {
				t.Errorf("after 32 days without use while kelso ran: %+v", end)
			}
		})
	}
}

// After a pause the next use is recorded, and the time without use begins with it.
func TestAUseAfterAPauseStartsAnew(t *testing.T) {
	e := setup(t)
	dev, k, p := e.device(allScope)
	storetest.SwitchedOff(t, e.db, 35*day)
	e.ask(tokens.DefaultAccessLimits)
	if _, err := e.verify(dev.AccessToken, k, "/v1"); err != nil {
		t.Fatal(err)
	}
	if end := e.endOf(p.ID); end == nil || !in(*end, 31*day) {
		t.Fatalf("used after the pause: %+v", end)
	}
}

// Nothing but the time without use is moved by a pause: not a chosen end, nor the greatest age. A night is no pause.
func TestWhatAPauseDoesNotMove(t *testing.T) {
	t.Run("a chosen end", func(t *testing.T) {
		e := setup(t)
		l, k := e.ownAgent(48 * time.Hour)
		tok := e.mustRefreshAt(k, l.RefreshTokens["/v1"])
		storetest.SwitchedOff(t, e.db, 3*day)
		e.ask(tokens.DefaultAccessLimits)
		if _, err := e.verify(tok.AccessToken, k, "/v1"); code(err) != problem.AuthorizationExpired {
			t.Errorf("a login for two days after three: %v", err)
		}
	})
	t.Run("the greatest age", func(t *testing.T) {
		e := setup(t)
		limits := tokens.AccessLimits{IdleDefault: 30 * dayS, AgeMax: 60 * dayS}
		e.ask(limits)
		dev, k, p := e.device(allScope)
		storetest.SwitchedOff(t, e.db, 61*day)
		storetest.AgeFamily(t, e.db, string(p.Family), 61*day)
		e.ask(limits)
		if _, err := e.verify(dev.AccessToken, k, "/v1"); code(err) != problem.AuthorizationExpired {
			t.Errorf("61 days old under a greatest age of 60: %v", err)
		}
	})
	t.Run("a night", func(t *testing.T) {
		e := setup(t)
		_, _, p := e.device(allScope)
		e.usedBefore(p.Family, 10*day, daySec)
		storetest.SwitchedOff(t, e.db, 12*time.Hour)
		e.ask(tokens.DefaultAccessLimits)
		if ago, lag := e.lastUse(p.Family); lag != daySec {
			t.Errorf("off for a night: last used %s ago, with a lag of %d s", ago, lag)
		}
	})
}

// The host is told, and ends, what a stricter limit ends by the time in which kelso ran, also when it asks before any gateway starts.
func TestTheHostJudgesWithoutThePause(t *testing.T) {
	e := setup(t)
	_, _, p := e.device(allScope)
	strict := tokens.AccessLimits{IdleDefault: 20 * dayS}
	e.ask(strict)
	e.usedBefore(p.Family, 10*day, daySec)
	storetest.SwitchedOff(t, e.db, 35*day)
	if s, err := e.limiter().Show(e.ctx, e.wsp); err != nil || s.Ends != 0 || !s.Waits() {
		t.Errorf("shown: %+v, %v", s, err)
	}
	if s := e.apply(strict); s.Ends != 0 || e.familyOf(p.Family).RevokedAt != nil {
		t.Errorf("applied: %+v", s)
	}
}

// A last use from a time when the database's clock was wrong is judged like any other: the access is over, and a request says so
// instead of failing.
func TestAPauseOfACentury(t *testing.T) {
	e := setup(t)
	dev, k, p := e.device(allScope)
	limits := tokens.AccessLimits{IdleDefault: 18250 * dayS}
	e.ask(limits)
	e.usedBefore(p.Family, 100*365*day, daySec)
	storetest.Alive(t, e.db, 100*365*day)
	e.ask(limits)
	if _, err := e.verify(dev.AccessToken, k, "/v1"); code(err) != problem.AuthorizationInactive {
		t.Errorf("a request: %v", err)
	}
}

// When a machine wakes, a request or a renewal may come before any round. It isn't refused: a client that hears that its access is
// over throws its tokens away. What comes then is a use, and the round after it adds no pause to that.
func TestWhoComesFirstAfterASleep(t *testing.T) {
	e := setup(t)
	dev, k, p := e.device(allScope)
	other, ok, op := e.device(allScope)
	over, overKey, vp := e.device(allScope)
	e.usedBefore(vp.Family, 40*day, daySec)
	storetest.SwitchedOff(t, e.db, 35*day)
	if _, err := e.refreshAt(k, dev.RefreshToken); err != nil {
		t.Errorf("a renewal: %v", err)
	}
	both := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := e.verify(other.AccessToken, ok, "/v1")
			both <- err
		}()
	}
	for range 2 {
		if err := <-both; err != nil {
			t.Errorf("a request: %v", err)
		}
	}
	if _, err := e.refreshAt(overKey, over.RefreshToken); err == nil {
		t.Error("one that was over before the pause is renewed")
	}
	if _, err := e.verify(over.AccessToken, overKey, "/v1"); code(err) != problem.AuthorizationInactive {
		t.Errorf("one that was over before the pause: %v", err)
	}
	e.sweep()
	if end := e.endOf(op.ID); end == nil || !in(*end, 31*day) {
		t.Errorf("used after the pause: %+v", end)
	}
	if end := e.endOf(p.ID); end == nil || !in(*end, 31*day) {
		t.Errorf("only renewed after the pause: %+v", end)
	}
}

// A machine that starts with an old clock doesn't count the time in which kelso ran as a pause: the stored time never goes back.
func TestTheStoredTimeNeverGoesBack(t *testing.T) {
	e := setup(t)
	storetest.Alive(t, e.db, -10*day) // as a start finds it whose clock is ten days behind
	e.ask(tokens.DefaultAccessLimits)
	e.sweep()
	if ago := storetest.AliveAgo(t, e.db); ago > -9*day {
		t.Errorf("the stored time went from 10 days ahead to %s ago", ago)
	}
}

func (e *env) sweep() {
	e.t.Helper()
	if _, err := e.svc.SweepSignedOut(e.ctx, e.wsp); err != nil {
		e.t.Fatal(err)
	}
}
