package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/deadline"
)

// The process stands still over its deadline, as it does when the machine sleeps. What came in meanwhile stays here,
// and an answer that was waiting revives nothing.
func TestNothingPassesAfterAPause(t *testing.T) {
	until := deadline.Now() + 2*time.Second
	p := begin(t, until)
	if err := p.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	waitStopped(t, p.cmd.Process.Pid)
	if deadline.Now() >= until {
		t.Fatal("the machine is too slow for this test: the deadline passed while it was set up")
	}
	_, _ = io.WriteString(p.browser, "late")
	_ = deadline.Send(p.in, until+time.Minute)
	time.Sleep(until - deadline.Now() + 100*time.Millisecond)
	if err := p.cmd.Process.Signal(syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	p.wait(t)
}

// waitStopped returns when every thread stands still. Until then one can still take in what the test sends.
func waitStopped(t *testing.T, pid int) {
	t.Helper()
	for range 3000 {
		threads, err := filepath.Glob(fmt.Sprintf("/proc/%d/task/*/stat", pid))
		if err != nil || len(threads) == 0 {
			t.Fatalf("no threads: %v", err)
		}
		running := false
		for _, f := range threads {
			b, _ := os.ReadFile(f)
			_, state, _ := strings.Cut(string(b), ") ")
			running = running || !strings.HasPrefix(state, "T")
		}
		if !running {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the process doesn't stop")
}
