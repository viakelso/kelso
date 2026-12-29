// Package clock is a time source that tests can drive: the broker's watch scheduler,
// stream host and batch emitter, and the fakes' change scripts, take a Clock so that an idle hour of polling runs
// in microseconds. Real is the wall clock; Fake moves only when the test advances it, and fires the timers that
// come due in time order. Standard library only, so the broker and the fakes can import it.
package clock

import (
	"sort"
	"sync"
	"time"
)

// Clock is a source of the current time and of timers.
type Clock interface {
	Now() time.Time
	// NewTimer returns a timer that fires once, d from now (d ≤ 0 fires at once).
	NewTimer(d time.Duration) Timer
	// After is NewTimer(d).C().
	After(d time.Duration) <-chan time.Time
}

// Timer is a one-shot timer, like time.Timer.
type Timer interface {
	C() <-chan time.Time
	// Stop prevents the timer from firing; it reports whether it was pending.
	Stop() bool
	// Reset makes a stopped or fired timer fire d from now; it reports whether it was pending.
	Reset(d time.Duration) bool
}

// Real is the wall clock.
type Real struct{}

var _ Clock = Real{}

// Now returns time.Now().
func (Real) Now() time.Time { return time.Now() }

// NewTimer returns a time.Timer.
func (Real) NewTimer(d time.Duration) Timer { return realTimer{time.NewTimer(d)} }

// After is time.After.
func (Real) After(d time.Duration) <-chan time.Time { return time.After(d) }

type realTimer struct{ t *time.Timer }

func (r realTimer) C() <-chan time.Time        { return r.t.C }
func (r realTimer) Stop() bool                 { return r.t.Stop() }
func (r realTimer) Reset(d time.Duration) bool { return r.t.Reset(d) }

// Fake is a clock that moves only on Advance or Set. Its timers have a buffered channel of one, like time.Timer
// since Go 1.23, so a timer whose value is never read doesn't block Advance. It is safe for concurrent use.
type Fake struct {
	mu      sync.Mutex
	now     time.Time
	timers  []*fakeTimer
	seq     uint64
	changed chan struct{} // closed and replaced whenever the set of pending timers grows
}

var _ Clock = (*Fake)(nil)

// NewFake returns a fake clock at t.
func NewFake(t time.Time) *Fake { return &Fake{now: t, changed: make(chan struct{})} }

// Now returns the fake time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

// NewTimer returns a timer that fires when the fake time reaches now+d.
func (f *Fake) NewTimer(d time.Duration) Timer {
	t := &fakeTimer{f: f, c: make(chan time.Time, 1)}
	t.Reset(d)
	return t
}

// After is NewTimer(d).C().
func (f *Fake) After(d time.Duration) <-chan time.Time { return f.NewTimer(d).C() }

// Advance moves the time forward by d (d < 0 is treated as 0), firing every timer that comes due, in due order
// (ties in creation order), each with its own due time as the value. It returns the new time.
func (f *Fake) Advance(d time.Duration) time.Time {
	if d < 0 {
		d = 0
	}
	f.mu.Lock()
	return f.moveLocked(f.now.Add(d))
}

// Set moves the time to t if t is later (the time never goes back), firing due timers like Advance.
func (f *Fake) Set(t time.Time) time.Time {
	f.mu.Lock()
	if !t.After(f.now) {
		t = f.now
	}
	return f.moveLocked(t)
}

// moveLocked fires the timers due by to, then sets the time; it unlocks f.
func (f *Fake) moveLocked(to time.Time) time.Time {
	sort.SliceStable(f.timers, func(i, j int) bool {
		a, b := f.timers[i], f.timers[j]
		if !a.due.Equal(b.due) {
			return a.due.Before(b.due)
		}
		return a.seq < b.seq
	})
	// Each fired timer's due time is read here, under f.mu: once it is released, a Reset may rearm the timer.
	type firing struct {
		c   chan time.Time
		due time.Time
	}
	var fire []firing
	n := 0
	for _, t := range f.timers {
		if !t.due.After(to) {
			fire = append(fire, firing{t.c, t.due})
			t.pending = false
			continue
		}
		f.timers[n] = t
		n++
	}
	clear(f.timers[n:])
	f.timers = f.timers[:n]
	f.now = to
	f.mu.Unlock()
	for _, x := range fire {
		select {
		case x.c <- x.due:
		default: // the previous value is still unread: drop this one, like time.Timer
		}
	}
	return to
}

// Pending returns the number of timers waiting to fire.
func (f *Fake) Pending() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.timers)
}

// DueWithin returns the number of pending timers that fire if the time moves forward by d. Tests use it to advance
// only once the code under test armed the timer they mean to fire.
func (f *Fake) DueWithin(d time.Duration) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	by := f.now.Add(d)
	n := 0
	for _, t := range f.timers {
		if !t.due.After(by) {
			n++
		}
	}
	return n
}

// WaitPending blocks until at least n timers are pending or done is closed; it reports whether they are. Tests use
// it to advance only after the code under test is waiting.
func (f *Fake) WaitPending(n int, done <-chan struct{}) bool {
	for {
		f.mu.Lock()
		if len(f.timers) >= n {
			f.mu.Unlock()
			return true
		}
		ch := f.changed
		f.mu.Unlock()
		select {
		case <-ch:
		case <-done:
			return false
		}
	}
}

type fakeTimer struct {
	f       *Fake
	c       chan time.Time
	due     time.Time
	seq     uint64
	pending bool
}

func (t *fakeTimer) C() <-chan time.Time { return t.c }

func (t *fakeTimer) Stop() bool {
	f := t.f
	f.mu.Lock()
	defer f.mu.Unlock()
	return t.removeLocked()
}

func (t *fakeTimer) removeLocked() bool {
	if !t.pending {
		return false
	}
	t.pending = false
	for i, x := range t.f.timers {
		if x == t {
			t.f.timers = append(t.f.timers[:i], t.f.timers[i+1:]...)
			break
		}
	}
	return true
}

func (t *fakeTimer) Reset(d time.Duration) bool {
	f := t.f
	f.mu.Lock()
	was := t.removeLocked()
	// Like time.Timer since Go 1.23: a reset drops a value that was sent and not received.
	select {
	case <-t.c:
	default:
	}
	f.seq++
	t.due, t.seq, t.pending = f.now.Add(d), f.seq, true
	if d <= 0 {
		t.pending = false
		due := t.due
		f.mu.Unlock()
		t.c <- due // the buffer was just drained
		return was
	}
	f.timers = append(f.timers, t)
	close(f.changed)
	f.changed = make(chan struct{})
	f.mu.Unlock()
	return was
}
