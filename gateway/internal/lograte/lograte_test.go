package lograte_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/lograte"
)

func TestGate(t *testing.T) {
	var g lograte.Gate
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		after time.Duration
		want  bool
	}{{0, true}, {time.Second, false}, {59 * time.Second, false}, {time.Minute, true}, {61 * time.Second, false}, {5 * time.Minute, true}} {
		if got := g.Allow(t0.Add(c.after), time.Minute); got != c.want {
			t.Errorf("after %s: %v", c.after, got)
		}
	}
}
