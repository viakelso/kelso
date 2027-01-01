package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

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
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	h.stdout = out
	path := filepath.Join(t.TempDir(), "pid")
	done := make(chan result, 1)
	go func() {
		done <- h.run("browser", "open", "shop", "--purpose", "look", "--", "sh", "-c", `sleep 60 & echo $! > "$1"`, "sh", path)
	}()
	pid := browserChildPID(t, path)
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	select {
	case r := <-done:
		if r.code != 0 || strings.Contains(r.err, "diagnostics may be incomplete") {
			t.Errorf("silent inherited pipe changed the command result: exit %d: %s", r.code, r.err)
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

// A controlling terminal keeps the foreground group; without one, the command gets its own group for cancellation.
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

// A slow pipe reader receives every byte; the final diagnostic write waits for cleanup, never the other way round.
func TestBrowserSlowOutputStaysWholeAfterSessionCloses(t *testing.T) {
	const size = 3 << 20
	for _, stream := range []string{"stdout", "stderr"} {
		t.Run(stream, func(t *testing.T) {
			pipe, out, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer pipe.Close()
			defer out.Close()
			closed := make(chan struct{})
			var received int
			slow := writer(func(p []byte) (int, error) {
				for _, b := range p {
					if b != 0 {
						return 0, fmt.Errorf("changed binary output")
					}
				}
				received += len(p)
				if stream == "stderr" && received == size {
					select {
					case <-closed:
					case <-time.After(5 * time.Second):
						return 0, fmt.Errorf("final diagnostics held up browser close")
					}
				}
				time.Sleep(time.Millisecond)
				return len(p), nil
			})
			inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: out, Stderr: io.Discard, Environ: os.Environ}}
			drained := make(chan error, 1)
			if stream == "stdout" {
				go func() { _, err := io.Copy(slow, pipe); drained <- err }()
			} else {
				inv.env.Stdout = io.Discard
				inv.env.Stderr = slow
			}
			script := fmt.Sprintf("head -c %d /dev/zero", size)
			if stream == "stderr" {
				script += " >&2"
			}
			if err := inv.runWithBrowser(t.Context(), []string{"sh", "-c", script}, "wss://kelso.example/private", func() { close(closed) }); err != nil {
				t.Fatal(err)
			}
			if stream == "stdout" {
				_ = out.Close()
				if err := <-drained; err != nil {
					t.Fatal(err)
				}
			}
			if received != size {
				t.Fatalf("received %d bytes, want %d", received, size)
			}
		})
	}
}

// Diagnostics must arrive during execution, and a blocked destination must backpressure the child instead of buffering it.
func TestBrowserDiagnosticsStreamWithPipeBackpressure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "wrote")
	first, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	var received int
	sink := writer(func(p []byte) (int, error) {
		once.Do(func() {
			if !strings.HasPrefix(string(p), "progress\n") {
				t.Error("the live progress line was not delivered")
			}
			close(first)
		})
		<-release
		received += len(p)
		return len(p), nil
	})
	inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: sink, Environ: os.Environ}}
	done := make(chan error, 1)
	go func() {
		done <- inv.runWithBrowser(t.Context(), []string{"sh", "-c", `printf 'progress\n' >&2; head -c 16777216 /dev/zero >&2; printf done > "$1"`, "sh", path}, "wss://kelso.example/private")
	}()
	select {
	case <-first:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("no diagnostics while the command ran")
	}
	_, err := os.Stat(path)
	close(release)
	if err == nil {
		t.Error("the child wrote all diagnostics before its reader accepted any")
	} else if !errors.Is(err, os.ErrNotExist) {
		t.Error(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if received != 16777225 {
		t.Fatalf("received %d bytes", received)
	}
}

// A TERM handler in a surviving descendant has time to save its state even when its immediate parent exits first.
func TestBrowserGrandchildGetsGraceAfterLeaderExits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "saved")
	ready := filepath.Join(t.TempDir(), "ready")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	out, err := os.OpenFile(os.DevNull, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: out, Stderr: io.Discard, Environ: os.Environ}}
	closed := make(chan struct{})
	done := make(chan error, 1)

	script := filepath.Join(t.TempDir(), "child.sh")
	if err := os.WriteFile(script, []byte("trap 'sleep .3; printf saved > \"$1\"; exit' TERM\necho $$ > \"$2\"\nwhile :; do sleep .05; done\n"), 0600); err != nil {
		t.Fatal(err)
	}
	go func() {
		done <- inv.runWithBrowser(ctx, []string{"sh", "-c", `sh "$1" "$2" "$3" & wait`, "sh", script, path, ready}, "wss://kelso.example/", func() { close(closed) })
	}()
	pid := browserChildPID(t, ready)
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	cancel()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("descendant cleanup postponed browser close")
	}
	if err := <-done; err == nil {
		t.Fatal("cancelled command succeeded")
	}
	if b, err := os.ReadFile(path); err != nil || string(b) != "saved" {
		t.Fatalf("descendant did not finish its TERM handler: %q, %v", b, err)
	}
}

// Piped input with a controlling terminal must stay in the shell's foreground group, where Ctrl-Z reaches it too.
func TestBrowserPipeInputKeepsControllingTerminalGroup(t *testing.T) {
	if os.Getenv("KELSO_TEST_BROWSER_TTY") == "1" {
		if !browserHasTerminal() {
			t.Fatal("controlling terminal was lost")
		}
		inv := &invocation{env: Env{Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr, Environ: os.Environ}}
		command := fmt.Sprintf(`set -e; read line; test "$line" = piped; test "$(ps -o pgid= -p $$ | tr -d ' ')" = %d; test -t 1`, syscall.Getpgrp())
		if err := inv.runWithBrowser(t.Context(), []string{"sh", "-c", command}, "wss://kelso.example/"); err != nil {
			t.Fatal(err)
		}
		return
	}
	pt, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer pt.Close()
	if err := unix.IoctlSetPointerInt(int(pt.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	number, err := unix.IoctlGetInt(int(pt.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", number), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer tty.Close()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestBrowserPipeInputKeepsControllingTerminalGroup$") //nolint:gosec // current test binary
	cmd.Env = append(os.Environ(), "KELSO_TEST_BROWSER_TTY=1")
	cmd.Stdin = strings.NewReader("piped\n")
	cmd.Stdout = tty
	cmd.Stderr = tty
	cmd.ExtraFiles = []*os.File{tty}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	if err := cmd.Run(); err != nil {
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
}

// A failed diagnostic sink must break the child's pipe, so it cannot fill an unread pipe and hold cleanup forever.
func TestBrowserDiagnosticFailureBreaksChildPipe(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: writer(func([]byte) (int, error) { return 0, errors.New("output closed") }), Environ: os.Environ}}
	closed := false
	err := inv.runWithBrowser(ctx, []string{"sh", "-c", `head -c 16777216 /dev/zero >&2`}, "wss://kelso.example/private", func() { closed = true })
	if err == nil || ctx.Err() != nil || !closed {
		t.Fatalf("diagnostic failure: %v, timeout %v, closed %v", err, ctx.Err(), closed)
	}
}
