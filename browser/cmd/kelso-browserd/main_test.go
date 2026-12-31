package main

import "testing"

// A worker never starts with limits that one HTTP/2 connection can't keep: the promise that unread data can't stop control
// would then not hold.
func TestLimits(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		l  limits
		ok bool
	}{
		{limits{streams, window, window}, true},
		{limits{126, 16 * mib, 16 * mib}, true},
		{limits{127, 16 * mib, 16 * mib}, false}, // each within its bounds, but more than 2^31 - 1 together
		{limits{256, 16 * mib, 16 * mib}, false},
		{limits{0, mib, mib}, false},
		{limits{257, 64 << 10, 64 << 10}, false},
		{limits{1, 32 << 10, mib}, false},
		{limits{1, mib, 32 << 20}, false},
	} {
		if err := c.l.check(); (err == nil) != c.ok {
			t.Errorf("%+v: %v", c.l, err)
		}
	}
}
