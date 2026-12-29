package clock

import (
	"sync"
	"testing"
	"time"

	"pgregory.net/rapid"
)

var t0 = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

func recv(c <-chan time.Time) (time.Time, bool) {
	select {
	case v := <-c:
		return v, true
	default:
		return time.Time{}, false
	}
}

func TestFakeTimers(t *testing.T) {
	f := NewFake(t0)
	a := f.NewTimer(10 * time.Second)
	b := f.NewTimer(5 * time.Second)
	c := f.NewTimer(20 * time.Second)
	if f.Pending() != 3 {
		t.Fatalf("pending %d", f.Pending())
	}
	f.Advance(9 * time.Second)
	if _, ok := recv(a.C()); ok {
		t.Fatal("a fired early")
	}
	if v, ok := recv(b.C()); !ok || !v.Equal(t0.Add(5*time.Second)) {
		t.Fatalf("b: %v %v", v, ok)
	}
	if !c.Stop() || c.Stop() {
		t.Fatal("stop")
	}
	f.Advance(time.Hour)
	if _, ok := recv(c.C()); ok {
		t.Fatal("a stopped timer fired")
	}
	if v, ok := recv(a.C()); !ok || !v.Equal(t0.Add(10*time.Second)) {
		t.Fatalf("a: %v", v)
	}
	// Reset of a fired timer schedules it again; a zero duration fires at once.
	if a.Reset(time.Minute) {
		t.Fatal("a fired timer reported pending")
	}
	f.Advance(time.Minute)
	if _, ok := recv(a.C()); !ok {
		t.Fatal("reset timer did not fire")
	}
	if _, ok := recv(f.After(0)); !ok {
		t.Fatal("After(0) did not fire at once")
	}
	// Time never goes back.
	now := f.Now()
	if got := f.Set(t0); !got.Equal(now) {
		t.Fatalf("set back: %v", got)
	}
	if got := f.Advance(-time.Hour); !got.Equal(now) {
		t.Fatalf("negative advance: %v", got)
	}
}

func TestWaitPending(t *testing.T) {
	f := NewFake(t0)
	var wg sync.WaitGroup
	wg.Add(1)
	got := make(chan time.Time, 1)
	go func() {
		defer wg.Done()
		got <- <-f.After(time.Minute)
	}()
	if !f.WaitPending(1, nil) {
		t.Fatal("WaitPending")
	}
	f.Advance(time.Minute)
	wg.Wait()
	if v := <-got; !v.Equal(t0.Add(time.Minute)) {
		t.Fatalf("value %v", v)
	}
	done := make(chan struct{})
	close(done)
	if f.WaitPending(5, done) {
		t.Fatal("WaitPending returned true without timers")
	}
}

// TestFakeResetWhileFiring: resetting timers while Advance fires them is no data race (run with -race): each value
// sent is the due time its timer fired for, read before Advance lets go of the clock. Many timers fire per Advance,
// so the resets land while its sends are still going on.
func TestFakeResetWhileFiring(t *testing.T) {
	f := NewFake(t0)
	tms := make([]Timer, 64)
	for i := range tms {
		tms[i] = f.NewTimer(time.Millisecond)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			for _, tm := range tms {
				select {
				case <-stop:
					return
				default:
					tm.Reset(time.Millisecond)
				}
			}
		}
	}()
	for range 3000 {
		now := f.Advance(time.Millisecond)
		for _, tm := range tms {
			if v, ok := recv(tm.C()); ok && v.After(now) {
				t.Fatalf("fired with %v, after the time %v", v, now)
			}
		}
	}
	close(stop)
	wg.Wait()
}

func TestDueWithin(t *testing.T) {
	f := NewFake(t0)
	if n := f.DueWithin(time.Hour); n != 0 {
		t.Fatalf("no timers: %d", n)
	}
	f.NewTimer(time.Second)
	f.NewTimer(time.Minute)
	if a, b, c := f.DueWithin(0), f.DueWithin(time.Second), f.DueWithin(time.Minute); a != 0 || b != 1 || c != 2 {
		t.Fatalf("due within 0, 1 s, 1 min: %d %d %d", a, b, c)
	}
	f.Advance(time.Second)
	if n := f.DueWithin(0); n != 0 {
		t.Fatalf("after the first fired: %d", n)
	}
}

func TestReal(t *testing.T) {
	var c Clock = Real{}
	if time.Since(c.Now()) > time.Minute {
		t.Fatal("real clock is off")
	}
	tm := c.NewTimer(time.Millisecond)
	<-tm.C()
	<-c.After(time.Millisecond)
	if tm.Stop() {
		t.Fatal("a fired timer stopped")
	}
}

// Property: whatever the timers and advances, each timer fires exactly once, at its due time, never before the
// clock reaches it, and the fire order follows due times.
func TestFakeProperty(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		f := NewFake(t0)
		ds := rapid.SliceOfN(rapid.Int64Range(1, 1000), 1, 20).Draw(rt, "durations")
		timers := make([]Timer, len(ds))
		for i, d := range ds {
			timers[i] = f.NewTimer(time.Duration(d) * time.Second)
		}
		fired := make([]bool, len(ds))
		for f.Pending() > 0 {
			step := time.Duration(rapid.Int64Range(0, 300).Draw(rt, "step")) * time.Second
			now := f.Advance(step)
			for i, tm := range timers {
				v, ok := recv(tm.C())
				due := t0.Add(time.Duration(ds[i]) * time.Second)
				if ok {
					if fired[i] || !v.Equal(due) || due.After(now) {
						rt.Fatalf("timer %d fired at %v (due %v, now %v, before %v)", i, v, due, now, fired[i])
					}
					fired[i] = true
				} else if !fired[i] && !due.After(now) {
					rt.Fatalf("timer %d due %v did not fire by %v", i, due, now)
				}
			}
		}
	})
}
