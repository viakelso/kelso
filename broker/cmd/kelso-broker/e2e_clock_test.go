//go:build kelso_e2e

package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// testClock serves {"now": ...} like the dev stack control's /clock.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) set(t time.Time) { c.mu.Lock(); c.now = t; c.mu.Unlock() }

func (c *testClock) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	_ = json.NewEncoder(w).Encode(map[string]time.Time{"now": c.now})
}

func TestE2EWatchClockFollowsAndNeverGoesBack(t *testing.T) {
	start := time.Date(2026, 1, 15, 9, 0, 0, 0, time.UTC)
	c := &testClock{now: start}
	srv := httptest.NewServer(c)
	defer srv.Close()
	t.Setenv(e2eWatchClockEnv, srv.URL+"/clock")
	var stderr bytes.Buffer
	e := &env{stderr: &stderr}
	if err := e2eWatchClock(e); err != nil {
		t.Fatal(err)
	}
	if e.opts.watchClock == nil || !e.opts.watchClock.Now().Equal(start) {
		t.Fatalf("watch clock: want %v, got %v", start, e.opts.watchClock)
	}
	if !strings.Contains(stderr.String(), "never run this binary in production") {
		t.Errorf("no warning on stderr: %q", stderr.String())
	}
	waitNow := func(want time.Time) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !e.opts.watchClock.Now().Equal(want) {
			if time.Now().After(deadline) {
				t.Fatalf("watch clock: want %v, got %v", want, e.opts.watchClock.Now())
			}
			time.Sleep(e2eClockPoll)
		}
	}
	later := start.Add(time.Hour)
	c.set(later)
	waitNow(later)
	c.set(start) // back: ignored
	time.Sleep(10 * e2eClockPoll)
	if got := e.opts.watchClock.Now(); !got.Equal(later) {
		t.Errorf("watch clock went back to %v", got)
	}
}

func TestE2EWatchClockOff(t *testing.T) {
	t.Setenv(e2eWatchClockEnv, "")
	e := &env{stderr: &bytes.Buffer{}}
	if err := e2eWatchClock(e); err != nil || e.opts.watchClock != nil {
		t.Fatalf("unset: want no clock and no error, got %v, %v", e.opts.watchClock, err)
	}
}

func TestE2EWatchClockRefusesAnythingButLoopbackHTTP(t *testing.T) {
	for _, u := range []string{"https://127.0.0.1:1/clock", "http://user@127.0.0.1:1/clock",
		"http://192.0.2.1:1/clock", "http://example.com/clock", "::bad"} {
		t.Setenv(e2eWatchClockEnv, u)
		e := &env{stderr: &bytes.Buffer{}}
		if err := e2eWatchClock(e); err == nil {
			t.Errorf("%s: accepted", u)
		}
	}
}
