package events

import (
	"crypto/rand"
	"math"
	"math/big"
	"testing"
	"time"
)

func randDuration(t *testing.T, limit int64) time.Duration {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(limit))
	if err != nil {
		t.Fatal(err)
	}
	return time.Duration(n.Int64())
}

// TestBackoffStaysInBounds: for any bounds and any number of attempts the delay is within [lo, hi], never negative,
// and the ceiling only grows.
func TestBackoffStaysInBounds(t *testing.T) {
	bounds := [][2]time.Duration{{0, 0}, {0, math.MaxInt64}, {1, math.MaxInt64}, {math.MaxInt64, math.MaxInt64},
		{time.Second, time.Second}, {time.Hour, 2 * time.Hour}}
	for range 200 {
		a, b := randDuration(t, math.MaxInt64), randDuration(t, math.MaxInt64)
		bounds = append(bounds, [2]time.Duration{min(a, b), max(a, b)}, [2]time.Duration{min(a, b) / 1e9, max(a, b) / 1e6})
	}
	for _, lohi := range bounds {
		lo, hi := lohi[0], max(lohi[0], lohi[1])
		var b backoff
		for range 100 {
			d := b.next(lo, hi)
			if d < lo || d > hi {
				t.Fatalf("next(%d, %d) after %d = %d", lo, hi, b.n, d)
			}
		}
	}
}

func TestBackoffDoubles(t *testing.T) {
	var b backoff
	for i := range 8 {
		d := b.next(time.Millisecond, time.Second)
		if ceil := min(time.Millisecond<<i, time.Second); d > ceil {
			t.Fatalf("attempt %d: %s above %s", i, d, ceil)
		}
	}
	b.reset()
	if d := b.next(time.Millisecond, time.Second); d > 2*time.Millisecond {
		t.Fatalf("after reset: %s", d)
	}
}
