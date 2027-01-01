package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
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
		if r.code == 0 || !strings.Contains(r.err, "diagnostics may be incomplete") {
			t.Errorf("inherited diagnostic pipe needs an explicit incomplete-output failure: exit %d: %s", r.code, r.err)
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

// Closing the browser must not wait for a slow diagnostic reader, and normal output must arrive in full.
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
			var got bytes.Buffer
			entered, read := make(chan struct{}), make(chan struct{})
			var once sync.Once
			slow := writer(func(p []byte) (int, error) { once.Do(func() { close(entered) }); <-read; return got.Write(p) })
			inv := &invocation{env: Env{Stdin: strings.NewReader(""), Stdout: out, Stderr: io.Discard, Environ: os.Environ}}
			// stdout is an actual descriptor, so its pipe reader must run while the child writes more than the kernel buffer.
			drained := make(chan error, 1)
			if stream == "stdout" {
				go func() { _, err := io.Copy(&got, pipe); drained <- err }()
			} else {
				inv.env.Stdout = io.Discard
				inv.env.Stderr = slow
			}
			closed := make(chan struct{})
			done := make(chan error, 1)
			script := fmt.Sprintf("head -c %d /dev/zero", size)
			if stream == "stderr" {
				script += " >&2"
			}
			go func() {
				done <- inv.runWithBrowser(t.Context(), []string{"sh", "-c", script}, "wss://kelso.example/private", func() { close(closed) })
			}()
			if stream == "stderr" {
				select {
				case <-closed:
				case <-time.After(5 * time.Second):
					close(read)
					t.Fatal("slow diagnostics held the browser open")
				}
				<-entered
				time.Sleep(time.Second)
				close(read)
			}
			select {
			case <-closed:
			case <-time.After(5 * time.Second):
				t.Fatal("command or browser cleanup did not end")
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if stream == "stdout" {
				_ = out.Close()
				if err := <-drained; err != nil {
					t.Fatal(err)
				}
			}
			if got.Len() != size {
				t.Fatalf("delivered %d bytes, want %d", got.Len(), size)
			}
		})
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
