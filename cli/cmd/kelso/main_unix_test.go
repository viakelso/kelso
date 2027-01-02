//go:build unix

package main

import (
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// signalled names the environment variable that makes the test binary a program that gets signals (TestSignalled).
const signalled = "KELSO_SIGNAL_TEST"

// TestSignalled is no test but the program that the test below runs.
func TestSignalled(t *testing.T) {
	if os.Getenv(signalled) == "" {
		t.Skip("only as another test's program")
	}
	ctx, stop := interruptible()
	defer stop()
	for range 2 { // as from a shell and from the system
		_ = syscall.Kill(os.Getpid(), syscall.SIGHUP)
		time.Sleep(200 * time.Millisecond)
	}
	if ctx.Err() != nil {
		_, _ = os.Stdout.WriteString("stopped in order\n")
	} else {
		_, _ = os.Stdout.WriteString("went on\n")
	}
	os.Exit(0)
}

// A terminal that closes must not end the program at once: a browser would stay open, and the relay's port would be free
// while the command still uses it. Under nohup the program goes on.
func TestClosedTerminal(t *testing.T) {
	for script, want := range map[string]string{
		`exec "$0" -test.run='^TestSignalled$'`:              "stopped in order",
		`trap "" HUP; exec "$0" -test.run='^TestSignalled$'`: "went on",
	} {
		cmd := exec.CommandContext(t.Context(), "sh", "-c", script, os.Args[0]) //nolint:gosec // G204: the scripts above, with this test binary
		cmd.Env = append(os.Environ(), signalled+"=1")
		out, err := cmd.Output()
		if err != nil || strings.TrimSpace(string(out)) != want {
			t.Errorf("%s: %q, %v; want %q", script, out, err, want)
		}
	}
}
