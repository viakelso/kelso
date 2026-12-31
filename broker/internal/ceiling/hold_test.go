package ceiling_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// 06 Held requests: a request the gateway lets the broker hold takes its rate token ahead of its time when it would
// have one within its hold, in arrival order, and waits for it; one whose wait is longer than its hold is refused
// as before and takes nothing; Cancel gives a held token back. Concurrency is never held.
func TestLimiterHoldsWithinItsBudget(t *testing.T) {
	clock := testkit.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	l := ceiling.NewLimiter(clock.Now, 32)
	r := brokerlocal.Rate{RPS: 4, Burst: 1, Concurrency: 3}
	rel1, h, err := l.AcquireWithin("a", r, "call", time.Second)
	if err != nil || h.Held() {
		t.Fatalf("the burst: %v, held %v", err, h.Wait)
	}
	defer rel1()
	// No token now: held for the next one, a quarter of a second away.
	rel2, h2, err := l.AcquireWithin("a", r, "call", time.Second)
	if err != nil || h2.Wait != 250*time.Millisecond || h2.Reason != "rate" {
		t.Fatalf("held: %v, wait %v %q", err, h2.Wait, h2.Reason)
	}
	defer rel2()
	// The next waits behind it, and a request that may not be held is refused with that wait, taking nothing.
	if _, err := l.Acquire("a", r); grant.RefusalCode(err) != grant.RefusalRateLimited || ceiling.RetryAfter(err) != 500*time.Millisecond {
		t.Fatalf("behind a held request: %v, wait %v", err, ceiling.RetryAfter(err))
	}
	// A wait longer than the hold is refused and takes nothing.
	if _, _, err := l.AcquireWithin("a", r, "call", 400*time.Millisecond); ceiling.RetryAfter(err) != 500*time.Millisecond {
		t.Fatalf("over the hold: %v, wait %v", err, ceiling.RetryAfter(err))
	}
	// A held request that doesn't run gives its token back: the next is due when the cancelled one was.
	h2.Cancel()
	rel2()
	rel3, h3, err := l.AcquireWithin("a", r, "call", time.Second)
	if err != nil || h3.Wait != 250*time.Millisecond {
		t.Fatalf("after a cancel: %v, wait %v", err, h3.Wait)
	}
	defer rel3()
	// The connection's slots are taken (two in flight, one held): concurrency refuses at once, whatever the hold.
	rel4, _, err := l.AcquireWithin("a", r, "call", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rel4()
	if _, h, err := l.AcquireWithin("a", r, "call", time.Minute); ceiling.Reason(err) != "concurrency" || h.Held() {
		t.Fatalf("concurrency: %v", err)
	}
	// A rate of 0 never refills: nothing is held for it.
	if _, _, err := l.AcquireWithin("b", brokerlocal.Rate{RPS: 0, Burst: 0, Concurrency: 1}, "call", time.Minute); ceiling.Reason(err) != "rate" {
		t.Fatalf("a rate of 0: %v", err)
	}
}

// A held call takes its group's request ahead of time, in arrival order, so the calls and polls after it wait
// behind it (a busy group can't starve it); it keeps an urgent poll's claim; and its Cancel gives the request back.
func TestGroupsHoldACallWithinItsBudget(t *testing.T) {
	g := ceiling.NewGroups()
	m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"imap": {RPS: 2, Burst: 4}}} // reserve 2 of 4
	for i := range 4 {
		if err := g.Call("con_a", m, "imap", t0); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	h1, err := g.CallWithin("con_a", m, "imap", 1, "call", t0, 5*time.Second)
	if err != nil || h1.Wait != 500*time.Millisecond || h1.Reason != ceiling.ReasonRateGroup {
		t.Fatalf("held: %v, wait %v %q", err, h1.Wait, h1.Reason)
	}
	h2, err := g.CallWithin("con_a", m, "imap", 1, "call", t0, 5*time.Second)
	if err != nil || h2.Wait != time.Second {
		t.Fatalf("held second: %v, wait %v", err, h2.Wait)
	}
	// Over its hold: refused with the wait, nothing taken.
	if _, err := g.CallWithin("con_a", m, "imap", 1, "call", t0, time.Second); ceiling.RetryAfter(err) != 1500*time.Millisecond {
		t.Fatalf("over the hold: %v, wait %v", err, ceiling.RetryAfter(err))
	}
	// Once both held calls are due, a poll still finds the calls' reserve gone: polls come after the held calls.
	if ok, _ := g.Poll("con_a", m, "imap", 1, false, t0.Add(time.Second)); ok {
		t.Fatal("a poll went ahead of the held calls")
	}
	// A cancelled hold gives its request back.
	h2.Cancel()
	if err := g.Call("con_a", m, "imap", t0.Add(time.Second)); err != nil {
		t.Fatalf("after a cancel: %v", err)
	}

	// An urgent poll's claim is kept: held calls after it are due after it (the claim and one more, two more), and
	// the poll is admitted when the bucket holds its claim, as without them.
	g = ceiling.NewGroups()
	for range 4 {
		_ = g.Call("con_a", m, "imap", t0)
	}
	if ok, wait := g.Poll("con_a", m, "imap", 2, true, t0); ok || wait != time.Second {
		t.Fatalf("an urgent poll on an empty bucket: admitted %v, wait %v", ok, wait)
	}
	for i, want := range []time.Duration{1500 * time.Millisecond, 2 * time.Second} {
		h, err := g.CallWithin("con_a", m, "imap", 1, "call", t0, 5*time.Second)
		if err != nil || h.Wait != want {
			t.Fatalf("held call %d behind a claim of 2: %v, wait %v, want %v", i, err, h.Wait, want)
		}
	}
	if ok, wait := g.Poll("con_a", m, "imap", 2, true, t0.Add(500*time.Millisecond)); ok || wait != 500*time.Millisecond {
		t.Fatalf("the urgent poll half way: admitted %v, wait %v", ok, wait)
	}
	if ok, _ := g.Poll("con_a", m, "imap", 2, true, t0.Add(time.Second)); !ok {
		t.Fatal("held calls behind its claim delayed the urgent poll")
	}
	// Everything taken is paid for: at 2 s (4 requests of refill) the bucket is empty, no more.
	if err := g.Call("con_a", m, "imap", t0.Add(2*time.Second)); ceiling.RetryAfter(err) != 500*time.Millisecond {
		t.Fatalf("after the poll and the held calls: %v, wait %v", err, ceiling.RetryAfter(err))
	}
}

// A request that the service weighs takes its whole cost: it waits until all of it is there, and a cancelled hold gives all
// of it back.
func TestGroupsCallTakesItsCost(t *testing.T) {
	g := ceiling.NewGroups()
	m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"mail": {RPS: 10, Burst: 100}}}
	take := func(cost int, hold time.Duration) (ceiling.Hold, error) {
		return g.CallWithin("con_a", m, "mail", cost, "call", t0, hold)
	}
	if _, err := take(60, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := take(60, 0); ceiling.RetryAfter(err) != 2*time.Second {
		t.Fatalf("60 of the 40 left: %v, wait %v", err, ceiling.RetryAfter(err))
	}
	h, err := take(60, 5*time.Second)
	if err != nil || h.Wait != 2*time.Second {
		t.Fatalf("held: %v, wait %v", err, h.Wait)
	}
	h.Cancel()
	if _, err := take(40, 0); err != nil {
		t.Fatalf("after a cancel the 40 are there again: %v", err)
	}
	if _, err := take(1, 0); err == nil {
		t.Fatal("the bucket is empty")
	}
	// Background work pays the same way from its half.
	if err := g.Background("con_b", m, "mail", 40, t0); err != nil {
		t.Fatal(err)
	}
	if err := g.Background("con_b", m, "mail", 40, t0); ceiling.RetryAfter(err) != 6*time.Second { // 30 short at half of 10
		t.Fatalf("past its half: %v, wait %v", err, ceiling.RetryAfter(err))
	}
}
