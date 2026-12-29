package team_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/team"
)

func TestDurationWords(t *testing.T) {
	for d, want := range map[time.Duration]string{
		30 * 24 * time.Hour: "30 days", 24 * time.Hour: "1 day", 36 * time.Hour: "36 hours", time.Hour: "1 hour",
		90 * time.Minute: "90 minutes", time.Minute: "1 minute", 61 * time.Second: "61 seconds", 0: "0 seconds",
	} {
		if got := team.DurationWords(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}
