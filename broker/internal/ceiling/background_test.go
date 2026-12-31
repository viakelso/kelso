package ceiling_test

import (
	"fmt"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// background makes background calls until one is refused, and returns how many ran and the wait of the refusal.
func background(t *testing.T, g *ceiling.Groups, con string, m *manifest.Manifest, now time.Time) (int, time.Duration) {
	t.Helper()
	for n := range 1000 {
		if err := g.Background(con, m, "core", 1, now); err != nil {
			if grant.RefusalCode(err) != grant.RefusalRateLimited || ceiling.RetryAfter(err) <= 0 {
				t.Fatalf("background call %d: %v, wait %v", n, err, ceiling.RetryAfter(err))
			}
			return n, ceiling.RetryAfter(err)
		}
	}
	t.Fatal("background calls are never refused")
	return 0, 0
}

// Background calls take half of a group's rate at most, however long they go on, and calls still have the other half.
func TestBackgroundTakesHalf(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest()
	if n, wait := background(t, g, "con_a", m, t0); n != 5 || wait != 2*time.Second {
		t.Fatalf("%d of a burst of 10, then a wait of %v", n, wait)
	}
	for i := range 5 {
		if err := g.Call("con_a", m, "core", t0); err != nil {
			t.Fatalf("call %d after them: %v", i, err)
		}
	}
	g, back, calls := ceiling.NewGroups(), 0, 0
	for s := range 1000 {
		now := t0.Add(time.Duration(s) * time.Second)
		n, _ := background(t, g, "con_a", m, now)
		back += n
		if s%2 == 1 {
			if err := g.Call("con_a", m, "core", now); err != nil {
				t.Fatalf("second %d: a call at half the rate: %v", s, err)
			}
			calls++
		}
	}
	if back < 495 || back > 505 || calls != 500 {
		t.Fatalf("%d background calls and %d calls in 1000 s at one a second", back, calls)
	}
}

// Calls at the full rate leave background work nothing: it never makes one wait.
func TestBackgroundYieldsToCalls(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest()
	for range 10 {
		_ = g.Call("con_a", m, "core", t0)
	}
	for s := 1; s < 100; s++ {
		now := t0.Add(time.Duration(s) * time.Second)
		if n, _ := background(t, g, "con_a", m, now); n != 0 {
			t.Fatalf("second %d: %d background calls beside calls at the full rate", s, n)
		}
		if err := g.Call("con_a", m, "core", now); err != nil {
			t.Fatalf("second %d: %v", s, err)
		}
	}
}

// A poll that found no room gets it before background work does, so its source isn't pushed to its cap.
func TestBackgroundYieldsToPolls(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest()
	background(t, g, "con_a", m, t0)
	ok, wait := g.Poll("con_a", m, "core", 4, false, t0)
	if ok || wait != 4*time.Second {
		t.Fatalf("a poll after background work: %v %v", ok, wait)
	}
	for s := 1; s < 4; s++ {
		if n, _ := background(t, g, "con_a", m, t0.Add(time.Duration(s)*time.Second)); n != 0 {
			t.Fatalf("second %d: background work took what a poll waits for", s)
		}
	}
	if ok, _ := g.Poll("con_a", m, "core", 4, false, t0.Add(4*time.Second)); !ok {
		t.Fatal("the poll had to wait longer than it was told")
	}
	// A poll that never comes back holds background work up only for a while.
	if ok, _ := g.Poll("con_a", m, "core", 5, false, t0.Add(4*time.Second)); ok {
		t.Fatal("a poll below the reserve")
	}
	if n, _ := background(t, g, "con_a", m, t0.Add(time.Minute)); n != 5 {
		t.Fatalf("%d background calls after the poll's claim lapsed", n)
	}
}

// Connections that share a budget share its half, and one that joins brings what it took.
func TestBackgroundIsSharedToo(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest()
	background(t, g, "con_a", m, t0)
	g.Share("con_a", "app")
	g.Share("con_b", "app")
	if n, _ := background(t, g, "con_b", m, t0); n != 0 {
		t.Fatalf("con_b got %d of the half con_a used", n)
	}
	g = ceiling.NewGroups()
	g.Share("con_a", "app")
	if err := g.Call("con_a", m, "core", t0); err != nil { // the shared budget exists
		t.Fatal(err)
	}
	background(t, g, "con_b", m, t0)
	g.Share("con_b", "app")
	now := t0.Add(6 * time.Second) // full again but for the half that was used
	if n, _ := background(t, g, "con_a", m, now); n != 3 {
		t.Fatalf("%d background calls 6 s after con_b used the half", n)
	}
}

// Without a declared group a background call is charged nothing, as any call is (the manifest lint refuses such an op).
func TestBackgroundWithoutAGroup(t *testing.T) {
	if err := ceiling.NewGroups().Background("con_a", groupManifest(), "other", 1, t0); err != nil {
		t.Fatal(err)
	}
}

// In a group with a burst of 1, a poll that found no room is served before background work too, and background work still
// gets its turn after it.
func TestBackgroundYieldsToPollsWithABurstOfOne(t *testing.T) {
	g, m := ceiling.NewGroups(), &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 1, Burst: 1}}}
	if n, _ := background(t, g, "con_a", m, t0); n != 1 {
		t.Fatalf("%d background calls from a full bucket", n)
	}
	ok, wait := g.Poll("con_a", m, "core", 1, false, t0)
	if ok || wait != time.Second {
		t.Fatalf("a poll of an empty bucket: %v %v", ok, wait)
	}
	now := t0.Add(2 * time.Second) // full, and background work's own half allows one
	if n, _ := background(t, g, "con_a", m, now); n != 0 {
		t.Fatal("background work went before a poll that waits")
	}
	if ok, _ := g.Poll("con_a", m, "core", 1, false, now); !ok {
		t.Fatal("the poll had to wait longer than it was told")
	}
	if n, _ := background(t, g, "con_a", m, now.Add(time.Second)); n != 1 {
		t.Fatalf("%d background calls after the poll", n)
	}
}

// A small poll that is served leaves what a larger one waits for: the larger one gets its room when it was told to.
func TestBackgroundLeavesTheLargerPollItsRoom(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest() // one a second, a burst of 10
	if n, _ := background(t, g, "con_a", m, t0); n != 5 {
		t.Fatalf("%d background calls from a full bucket", n)
	}
	if ok, wait := g.Poll("con_a", m, "core", 4, false, t0); ok || wait != 4*time.Second {
		t.Fatalf("the large poll: %v %v", ok, wait)
	}
	if ok, _ := g.Poll("con_a", m, "core", 1, false, t0.Add(time.Second)); !ok {
		t.Fatal("the small poll found no room")
	}
	for s := 2; s < 5; s++ {
		if n, _ := background(t, g, "con_a", m, t0.Add(time.Duration(s)*time.Second)); n != 0 {
			t.Fatalf("second %d: background work took what the large poll waits for", s)
		}
	}
	if ok, wait := g.Poll("con_a", m, "core", 4, false, t0.Add(5*time.Second)); !ok {
		t.Fatalf("the large poll has to wait %v more", wait)
	}
	if n, _ := background(t, g, "con_a", m, t0.Add(6*time.Second)); n != 1 {
		t.Fatalf("%d background calls once the large poll was served", n)
	}
}

// With a burst of 1, a call that is served, also one that didn't wait, doesn't end the turn of another one that waits.
func TestBackgroundComesAfterEveryWaitingCall(t *testing.T) {
	r := brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 4}
	m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 1, Burst: 1}}}
	for _, limit := range []string{"connection", "group"} {
		t.Run(limit, func(t *testing.T) {
			clock := testkit.NewClock(t0)
			l, g := ceiling.NewLimiter(clock.Now, 32), ceiling.NewGroups()
			call := func(name string) (err error) {
				if limit == "group" {
					_, err = g.CallWithin("a", m, "core", 1, name, clock.Now(), 0)
					return err
				}
				release, _, err := l.AcquireWithin("a", r, name, 0)
				if err == nil {
					release()
				}
				return err
			}
			back := func() error {
				if limit == "group" {
					return g.Background("a", m, "core", 1, clock.Now())
				}
				release, _, err := l.AcquireBackground("a", r)
				if err == nil {
					release()
				}
				return err
			}
			if call("first") != nil || call("waits") == nil {
				t.Fatal("want one call served and one that waits")
			}
			clock.Advance(time.Second)
			if err := call("fresh"); err != nil {
				t.Fatal(err)
			}
			clock.Advance(time.Second)
			if back() == nil {
				t.Fatal("background work went before a call that waits")
			}
			if err := call("waits"); err != nil {
				t.Fatal(err)
			}
			clock.Advance(time.Second)
			if err := back(); err != nil {
				t.Fatalf("no call waits any more: %v", err)
			}
		})
	}
}

// A refused poll keeps the only slot free for as long before its time as the longest background request of late took. One
// that its rate group refused never ran and doesn't count.
func TestBackgroundEndsBeforeAWaitingPollIsDue(t *testing.T) {
	clock := testkit.NewClock(t0)
	l, r := ceiling.NewLimiter(clock.Now, 32), brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 1}
	back := func() (release, refund func()) {
		t.Helper()
		release, refund, err := l.AcquireBackground("a", r)
		if err != nil {
			t.Fatal(err)
		}
		return release, refund
	}
	release, _ := back()
	clock.Advance(20 * time.Second)
	if _, err := l.AcquirePoll("a", "src", r); err == nil {
		t.Fatal("two requests at once")
	}
	l.PollDue("a", "src", clock.Now().Add(time.Minute))
	release()
	release, refund := back()
	refund()
	release()
	clock.Advance(39 * time.Second)
	release, refund = back() // 21 s before the poll
	refund()
	release()
	clock.Advance(time.Second)
	if _, _, err := l.AcquireBackground("a", r); ceiling.RetryAfter(err) != 20*time.Second {
		t.Fatalf("20 s before the poll: %v, wait %v", err, ceiling.RetryAfter(err))
	}
	clock.Advance(20 * time.Second)
	release, err := l.AcquirePoll("a", "src", r)
	if err != nil {
		t.Fatal(err)
	}
	release()
	back()
}

// A slow background request among many fast ones still says how long the next may take, for ten minutes.
func TestBackgroundRemembersTheSlowOne(t *testing.T) {
	clock := testkit.NewClock(t0)
	l, r := ceiling.NewLimiter(clock.Now, 32), brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 1}
	read := func(d time.Duration) {
		t.Helper()
		release, _, err := l.AcquireBackground("a", r)
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(d)
		release()
	}
	// room reports whether a background request may begin at a time before a refused poll is due.
	room := func(before time.Duration) bool {
		l.PollDue("a", "src", clock.Now().Add(before))
		defer l.PollDue("a", "src", time.Time{})
		release, refund, err := l.AcquireBackground("a", r)
		if err != nil {
			return false
		}
		refund()
		release()
		return true
	}
	read(20 * time.Second)
	for range 500 {
		read(time.Second)
	}
	if room(19*time.Second) || !room(21*time.Second) {
		t.Error("the slow request is forgotten after 500 fast ones")
	}
	for range 101 {
		read(time.Second)
	}
	if !room(6 * time.Second) {
		t.Error("the slow request still counts after ten minutes")
	}
}

// After a very long background request there is always a poll due before another such one would end. The others get through
// again after ten minutes, although none has ended since.
func TestBackgroundRunsAgainAfterAVeryLongOne(t *testing.T) {
	clock := testkit.NewClock(t0)
	l, r := ceiling.NewLimiter(clock.Now, 32), brokerlocal.Rate{RPS: 10, Burst: 20, Concurrency: 1}
	release, _, err := l.AcquireBackground("a", r)
	if err != nil {
		t.Fatal(err)
	}
	clock.Advance(2 * time.Minute)
	release()
	for waited := time.Duration(0); waited <= 11*time.Minute; waited += 30 * time.Second {
		l.PollDue("a", "src", clock.Now().Add(time.Minute))
		if _, _, err := l.AcquireBackground("a", r); (err == nil) != (waited > 10*time.Minute) {
			t.Fatalf("after %s: %v", waited, err)
		} else if err == nil {
			return
		}
		clock.Advance(30 * time.Second)
	}
}

// Calls that overlap every few seconds leave background work the time between them: a call refused several times waits once,
// and calls that give up one after another don't keep it out for good.
func TestBackgroundRunsBetweenOverlappingCalls(t *testing.T) {
	const step = 250 * time.Millisecond
	t.Run("one slot, calls that ask again", func(t *testing.T) {
		clock := testkit.NewClock(t0)
		l, r := ceiling.NewLimiter(clock.Now, 32), brokerlocal.Rate{RPS: 5, Burst: 20, Concurrency: 1}
		reads := 0
		for round := range 24 { // two calls of half a second together, every 5 s
			release, _, err := l.AcquireWithin("a", r, fmt.Sprint("first", round), 0)
			if err != nil {
				t.Fatal(err)
			}
			for tick := range 20 {
				switch {
				case tick < 2:
					if _, _, err := l.AcquireWithin("a", r, fmt.Sprint("second", round), 0); err == nil {
						t.Fatal("two requests at once")
					}
				case tick == 2:
					release()
					if release, _, err = l.AcquireWithin("a", r, fmt.Sprint("second", round), 0); err != nil {
						t.Fatal(err)
					}
				case tick == 4:
					release()
				}
				if rel, _, err := l.AcquireBackground("a", r); err == nil {
					rel()
					reads++
				}
				clock.Advance(step)
			}
		}
		if reads < 24*8 { // half of 5 a second, in the 4 s that are free
			t.Fatalf("%d reads in 2 minutes with the slot free 80 %% of the time", reads)
		}
	})
	t.Run("a burst of 1, calls that give up", func(t *testing.T) {
		clock := testkit.NewClock(t0)
		l, r := ceiling.NewLimiter(clock.Now, 32), brokerlocal.Rate{RPS: 1, Burst: 1, Concurrency: 4}
		reads := 0
		for tick := range 480 { // two calls every 5 s
			if tick%20 == 0 {
				for i := range 2 {
					if release, _, err := l.AcquireWithin("a", r, fmt.Sprint(tick, i), 0); err == nil {
						release()
					}
				}
			}
			if rel, _, err := l.AcquireBackground("a", r); err == nil {
				rel()
				reads++
			}
			clock.Advance(step)
		}
		if reads < 20 {
			t.Fatalf("%d reads in 2 minutes with 4 of 5 requests unused", reads)
		}
	})
}

// Connections of one place whose app isn't known have one half together for background work, and what a known app takes
// there counts against it. Their calls and polls keep a budget each.
func TestBackgroundOfAnUnknownApp(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest()
	for _, con := range []string{"con_a", "con_b", "con_known"} {
		g.Place(con, "workspace")
	}
	g.Share("con_known", "app")
	for range 2 {
		if err := g.Background("con_known", m, "core", 1, t0); err != nil {
			t.Fatal(err)
		}
	}
	if n, _ := background(t, g, "con_a", m, t0); n != 3 {
		t.Fatalf("con_a got %d of the half with 3 left", n)
	}
	if n, wait := background(t, g, "con_b", m, t0); n != 0 || wait != 2*time.Second {
		t.Fatalf("con_b got %d of the half con_a used, then a wait of %v", n, wait)
	}
	if n, _ := background(t, g, "con_known", m, t0); n != 3 {
		t.Fatalf("a known app got %d of its own half with 3 left", n)
	}
	for i := range 10 {
		if err := g.Call("con_b", m, "core", t0); err != nil {
			t.Fatalf("call %d of con_b: %v", i, err)
		}
	}
	g.Place("con_b", "")
	if n, _ := background(t, g, "con_b", m, t0.Add(10*time.Second)); n != 5 {
		t.Fatalf("con_b got %d in a place of its own", n)
	}
}

// A request that costs more than one counts with its cost in the budget that connections share, or they would together ask
// the service for more than it allows: as a call, as a call taken back, and as background work, also of apps nobody knows.
func TestSharedBudgetCountsTheCost(t *testing.T) {
	shared := func() (*ceiling.Groups, *manifest.Manifest) {
		g := ceiling.NewGroups()
		g.Share("con_a", "app")
		g.Share("con_b", "app")
		return g, groupManifest()
	}
	// wants checks how long background work of con that costs 3 has to wait: it leaves 5 of 10, and has 5 of its own.
	wants := func(t *testing.T, g *ceiling.Groups, m *manifest.Manifest, con string, now time.Time, want time.Duration) {
		t.Helper()
		if err := g.Background(con, m, "core", 3, now); ceiling.RetryAfter(err) != want {
			t.Errorf("waits %v (%v), want %v", ceiling.RetryAfter(err), err, want)
		}
	}
	t.Run("call", func(t *testing.T) {
		g, m := shared()
		if _, err := g.CallWithin("con_a", m, "core", 3, "call", t0, 0); err != nil {
			t.Fatal(err)
		}
		wants(t, g, m, "con_b", t0, time.Second)
	})
	for name, back := range map[string]bool{"held call": false, "call taken back": true} {
		t.Run(name, func(t *testing.T) {
			g, m := shared()
			if _, err := g.CallWithin("con_a", m, "core", 8, "first", t0, 0); err != nil {
				t.Fatal(err)
			}
			h, err := g.CallWithin("con_a", m, "core", 4, "second", t0, 10*time.Second)
			if err != nil || h.Wait != 2*time.Second {
				t.Fatalf("held %v, %v", h.Wait, err)
			}
			want := 2 * time.Second
			if back {
				h.Cancel()
				want = 0
			}
			wants(t, g, m, "con_b", t0.Add(6*time.Second), want)
		})
	}
	t.Run("background", func(t *testing.T) {
		g, m := shared()
		wants(t, g, m, "con_a", t0, 0)
		wants(t, g, m, "con_b", t0, 2*time.Second)
	})
	t.Run("background of unknown apps", func(t *testing.T) {
		g, m := ceiling.NewGroups(), groupManifest()
		g.Place("con_a", "workspace")
		g.Place("con_b", "workspace")
		wants(t, g, m, "con_a", t0, 0)
		wants(t, g, m, "con_b", t0, 2*time.Second)
	})
}

// Background work leaves calls and polls their reserve only if it takes its whole cost, from its connection's budget and
// from a shared one, and asks for room for all of it.
func TestBackgroundTakesItsWholeCost(t *testing.T) {
	for name, shared := range map[string]bool{"own": false, "shared": true} {
		t.Run(name, func(t *testing.T) {
			g, m := ceiling.NewGroups(), groupManifest()
			other := "con_a"
			if shared {
				other = "con_b"
				g.Share("con_a", "app")
				g.Share("con_b", "app")
			}
			if err := g.Background("con_a", m, "core", 3, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := g.CallWithin("con_a", m, "core", 3, "call", t0, 0); err != nil {
				t.Fatal(err)
			}
			if w := ceiling.RetryAfter(g.Background(other, m, "core", 1, t0)); w != 2*time.Second {
				t.Errorf("waits %v, want 2s", w)
			}
		})
	}
	t.Run("room", func(t *testing.T) {
		g, m := ceiling.NewGroups(), groupManifest()
		if _, err := g.CallWithin("con_a", m, "core", 3, "call", t0, 0); err != nil {
			t.Fatal(err)
		}
		if w := ceiling.RetryAfter(g.Background("con_a", m, "core", 3, t0)); w != time.Second {
			t.Errorf("waits %v, want 1s", w)
		}
	})
}

// An urgent poll that waits doesn't wait longer for a call that came after it, whatever the call costs, and doesn't run early
// when that call is taken back.
func TestUrgentPollIgnoresTheCostOfALaterCall(t *testing.T) {
	for name, cancel := range map[string]bool{"the call waits": false, "the call is taken back": true} {
		t.Run(name, func(t *testing.T) {
			g, m := ceiling.NewGroups(), groupManifest()
			if _, err := g.CallWithin("con_a", m, "core", 10, "call", t0, 0); err != nil {
				t.Fatal(err)
			}
			if ok, w := g.Poll("con_a", m, "core", 2, true, t0); ok || w != 2*time.Second {
				t.Fatal(ok, w)
			}
			later, err := g.CallWithin("con_a", m, "core", 4, "later", t0, time.Minute)
			if err != nil || later.Wait != 6*time.Second {
				t.Fatal(later.Wait, err)
			}
			if cancel {
				later.Cancel()
				if ok, _ := g.Poll("con_a", m, "core", 2, true, t0); ok {
					t.Error("the poll ran before its requests were there")
				}
			} else if ok, w := g.Poll("con_a", m, "core", 2, true, t0.Add(2*time.Second)); !ok {
				t.Errorf("the poll waits %v more", w)
			}
		})
	}
}

// A call that is taken back returns to the shared budget what it took from it, not its whole cost: it may have found less.
func TestSharedBudgetGetsBackWhatWasTaken(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest()
	g.Share("con_a", "app")
	g.Share("con_b", "app")
	if _, err := g.CallWithin("con_a", m, "core", 8, "first", t0, 0); err != nil {
		t.Fatal(err)
	}
	second, err := g.CallWithin("con_a", m, "core", 4, "second", t0, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	second.Cancel() // it had found 2
	if w := ceiling.RetryAfter(g.Background("con_b", m, "core", 1, t0)); w != 4*time.Second {
		t.Errorf("waits %v, want 4s", w)
	}
}
