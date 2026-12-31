package config

import (
	"path/filepath"
	"testing"
	"time"
)

// A gateway that doesn't answer is asked again after an hour, not after a day and not by each command: a notice for an access
// that ends within hours still comes.
func TestAFailedLookIsRepeatedWithinTheHour(t *testing.T) {
	s, now := Store{Dir: filepath.Join(t.TempDir(), "profile")}, time.Now()
	due := func(after time.Duration, want bool) {
		t.Helper()
		if got, err := s.NoticeDue(now.Add(after)); err != nil || got != want {
			t.Fatalf("a look after %s: %v %v", after, got, err)
		}
	}
	due(0, true)
	due(59*time.Minute, false)
	due(61*time.Minute, true)
	if _, err := s.NoticesToShow(now.Add(61*time.Minute), nil, nil); err != nil { // the answer: nothing ends soon
		t.Fatal(err)
	}
	due(65*time.Minute, false)
	due(67*time.Minute, true)
}
