package app

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

func browserChildPID(t *testing.T, path string) int {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); {
		b, err := os.ReadFile(path)
		if err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && pid > 0 {
				return pid
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("child did not record its pid")
	return 0
}
func browserChildRunning(pid int) bool {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return false
	}
	_, state, _ := strings.Cut(string(b), ") ")
	return !strings.HasPrefix(state, "Z") && !strings.HasPrefix(state, "X")
}

// A non-exec descendant must end with cancellation, even when it has closed the command's output pipes.
func TestBrowserCancellationStopsGrandchild(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	path := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard, Environ: os.Environ}}
	done := make(chan error, 1)
	go func() {
		done <- inv.runWithBrowser(ctx, []string{"sh", "-c", `sh -c 'trap "" TERM; echo $$ > "$1"; exec sleep 60' sh "$1" </dev/null >/dev/null 2>&1 & wait`, "sh", path}, h.g.Browser.URL)
	}()
	pid := browserChildPID(t, path)
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Error("cancelled command reported success")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("command did not end")
	}
	for end := time.Now().Add(time.Second); browserChildRunning(pid) && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond)
	}
	if browserChildRunning(pid) {
		t.Fatal("grandchild survived cancellation")
	}
}

// Normal command completion leaves deliberate background work alone, while the wrapper closes the browser separately.
func TestBrowserNormalExitLeavesDeliberateBackgroundProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pid")
	inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard, Environ: os.Environ}}
	if err := inv.runWithBrowser(t.Context(), []string{"sh", "-c", `sleep 60 </dev/null >/dev/null 2>&1 & echo $! > "$1"`, "sh", path}, "wss://kelso.example/"); err != nil {
		t.Fatal(err)
	}
	pid := browserChildPID(t, path)
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	if !browserChildRunning(pid) {
		t.Fatal("normal exit killed intentional background work")
	}
}

// A deliberate descendant that inherited output pipes cannot hold the browser open after its launcher has ended.
func TestBrowserInheritedOutputDoesNotHoldSessionOpen(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	path := filepath.Join(t.TempDir(), "pid")
	done := make(chan result, 1)
	go func() {
		done <- h.run("browser", "open", "shop", "--purpose", "look", "--", "sh", "-c", `sleep 60 & echo $! > "$1"`, "sh", path)
	}()
	pid := browserChildPID(t, path)
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	select {
	case r := <-done:
		if r.code != 0 {
			t.Errorf("exit %d: %s", r.code, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("inherited output held up the wrapper")
	}
	if len(h.g.Browser.Closed) != 1 {
		t.Fatal("inherited output held up browser close")
	}
	if !browserChildRunning(pid) {
		t.Fatal("normal exit killed intentional background work")
	}
}

// Terminal input stays in the foreground group; only nonterminal commands get an isolated group for cancellation.
func TestBrowserProcessPreservesForegroundInput(t *testing.T) {
	for _, terminal := range []bool{false, true} {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", `read line; printf '%s\n' "$line"; ps -o pgid= -p $$`)
		cmd.Stdin = strings.NewReader("typed\n")
		browserProcess(cmd, terminal)
		out, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		line, group, _ := strings.Cut(string(out), "\n")
		if line != "typed" {
			t.Fatal("command lost its input")
		}
		pgid, err := strconv.Atoi(strings.TrimSpace(group))
		if err != nil {
			t.Fatal(err)
		}
		want := cmd.Process.Pid
		if terminal {
			want = syscall.Getpgrp()
		}
		if pgid != want {
			t.Fatalf("terminal %v: group %d, want %d", terminal, pgid, want)
		}
	}
}
