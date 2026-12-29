package cputime

import (
	"testing"
	"time"
)

// Sleeping takes no CPU; spinning does.
func TestSince(t *testing.T) {
	start := Now(t)
	time.Sleep(200 * time.Millisecond)
	if d := Since(t, start); d >= 150*time.Millisecond {
		t.Fatalf("a sleep counted %v of CPU", d)
	}
	start = Now(t)
	for x := 0; Since(t, start) < 20*time.Millisecond; x++ {
		_ = x
	}
	if d := Since(t, start); d < 20*time.Millisecond {
		t.Fatalf("spinning counted %v", d)
	}
}
