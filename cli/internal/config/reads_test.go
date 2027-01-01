package config

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

// A lock is held as long as its command runs, however old its file is: a second command that took it over would leave
// items out of the first one's output.
func TestAnOldLockStaysHeld(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	unlock, err := s.LockRead(context.Background(), "abcdefgh")
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-24 * time.Hour)
	if err := os.Chtimes(s.path(readLock("abcdefgh")), old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LockRead(context.Background(), "abcdefgh"); !errors.Is(err, ErrReadBusy) {
		t.Errorf("a second command: %v", err)
	}
	unlock()
	again, err := s.LockRead(context.Background(), "abcdefgh")
	if err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
	again()
}

// The sweep takes what killed commands left behind, once it is old, and nothing else.
func TestSweepTakesLeftovers(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	now := time.Now()
	for name, age := range map[string]time.Duration{
		"read-aaaaaaaa.json": maxReadAge + time.Hour, "read-aaaaaaaa.lock": 0, // a read past its age goes with its lock
		"read-bbbbbbbb.json": 0, "read-bbbbbbbb.lock": maxReadAge + time.Hour,
		".read-cccccccc.json.123": maxReadAge + time.Hour, ".read-dddddddd.json.123": 0,
		"read-eeeeeeee.lock": maxReadAge + time.Hour, "read-ffffffff.lock": 0,
		".config.toml.123": maxReadAge + time.Hour, "read-notes.json": maxReadAge + time.Hour,
	} {
		at := now.Add(-age)
		if err := errors.Join(os.WriteFile(s.path(name), []byte("{}"), 0o600), os.Chtimes(s.path(name), at, at)); err != nil {
			t.Fatal(err)
		}
	}
	s.SweepReads(now)
	entries, err := os.ReadDir(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if want := []string{".config.toml.123", ".read-dddddddd.json.123", "read-bbbbbbbb.json", "read-bbbbbbbb.lock",
		"read-ffffffff.lock", "read-notes.json"}; !slices.Equal(left, want) {
		t.Errorf("left %v, want %v", left, want)
	}
}
