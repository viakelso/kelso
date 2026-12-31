package config

import (
	"context"
	"path/filepath"
	"sync"
	"sync/atomic"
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

// An agent runs many commands at the same time. One of them looks and one tells; the others don't ask the gateway again and don't
// repeat the notice.
func TestCommandsAtTheSameTimeTellOnce(t *testing.T) {
	now := time.Now()
	for name, due := range map[string]func(Store) (bool, error){
		"look":     func(s Store) (bool, error) { return s.NoticeDue(now) },
		"own look": func(s Store) (bool, error) { return s.OwnEndDue(now) },
		"own end":  func(s Store) (bool, error) { return s.OwnEndToTell(now) },
		"ends": func(s Store) (bool, error) {
			shown, err := s.NoticesToShow(now, []string{"agt_a"}, nil)
			return shown["agt_a"], err
		},
	} {
		dir := filepath.Join(t.TempDir(), "profile") // of its own: after the notice there is nothing to look at any more
		var n atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for range 32 {
			wg.Go(func() {
				<-start
				if ok, _ := due(Store{Dir: dir}); ok { // an error is a command that says nothing
					n.Add(1)
				}
			})
		}
		close(start)
		wg.Wait()
		if n.Load() != 1 {
			t.Errorf("%s: %d of 32 commands", name, n.Load())
		}
	}
}

// A command doesn't wait for a notice: while another holds the lock it neither looks nor tells, and it changes nothing.
func TestANoticeGivesUpWithoutTheLock(t *testing.T) {
	s, now := Store{Dir: filepath.Join(t.TempDir(), "profile")}, time.Now()
	unlock, err := Lock(context.Background(), s.path(noticeLock))
	if err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	if due, err := s.OwnEndDue(now); due || err == nil {
		t.Errorf("a look without the lock: %v %v", due, err)
	}
	if due, err := s.OwnEndToTell(now); due || err == nil {
		t.Errorf("a notice without the lock: %v %v", due, err)
	}
	if took := time.Since(began); took > 5*time.Second {
		t.Errorf("the command waited %s", took)
	}
	unlock()
	if due, err := s.OwnEndDue(now); err != nil || !due {
		t.Errorf("afterwards: %v %v", due, err)
	}
}
