package testkit

import (
	"sync"
	"time"
)

// Epoch is the default time of a fixed clock: 2026-01-15T09:30:00Z, the time of the fakes' fixtures.
var Epoch = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

// Clock is a fixed clock that moves only when the test says so. It satisfies the gateway's core.Clock and any
// interface with Now() time.Time.
type Clock struct {
	mu  sync.Mutex
	now time.Time
}

// NewClock returns a clock at t, or at Epoch when t is zero.
func NewClock(t time.Time) *Clock {
	if t.IsZero() {
		t = Epoch
	}
	return &Clock{now: t}
}

// Now returns the clock's time.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

// Advance moves the clock forward by d and returns the new time.
func (c *Clock) Advance(d time.Duration) time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	return c.now
}

// Set sets the clock.
func (c *Clock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}
