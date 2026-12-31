package e2e

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// runAtTerminal runs the installer as `curl … | sh` does: the script is its standard input, and its prompts read a
// terminal of its own, where typed is typed.
func runAtTerminal(t *testing.T, env []string, typed string, args ...string) (string, error) {
	t.Helper()
	ptmx, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ptmx.Close() }()
	fd := int(ptmx.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	tty, err := os.OpenFile("/dev/pts/"+strconv.Itoa(n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tty.Close() }()
	if _, err := io.WriteString(ptmx, typed); err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(installScript)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("sh", append([]string{"-s", "--"}, args...)...) //nolint:gosec // G204: this repository's installer
	cmd.Env, cmd.Stdin = env, bytes.NewReader(script)
	cmd.ExtraFiles = []*os.File{tty}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 3}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestInstallerAsksAboutChanges: only a yes typed at the terminal lets new connections change things. An empty, an
// unclear and no answer (end of input) keep them read-only, and so does an unattended install, which isn't asked.
func TestInstallerAsksAboutChanges(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	const origin = "https://localhost:9443"
	const question = "May connections you add in the browser also change"
	setup := func(t *testing.T) (env, args []string, log string) {
		home := t.TempDir()
		log = filepath.Join(home, "docker.log")
		env = append(installEnv(t, home, r, map[string]string{"docker": fakeDocker, "curl": "#!/bin/sh\nexit 0\n"}),
			"FAKE_DOCKER_LOG="+log, "FAKE_GID="+fakeGID, "FAKE_ORIGIN="+origin, "FAKE_JOINCMD=kelso-broker join --gateway "+origin+
				" --token kjt_abc.def --gateway-identity "+fakeGID+" --trust-bundle-hash sha256:0123abcd")
		return env, []string{"--mode", "compose", "--dir", filepath.Join(home, "kelso"), "--origin", origin}, log
	}
	check := func(t *testing.T, out string, err error, log string, allowed bool) {
		t.Helper()
		if err != nil {
			t.Fatalf("installer: %v\n%s", err, out)
		}
		calls, _ := os.ReadFile(log)
		joins, flags := strings.Count(string(calls), " broker join "), strings.Count(string(calls), " --allow-changes")
		// Both runs of the join carry it: the first one completes the join when the broker was approved before.
		if joins != 2 || allowed && flags != 2 || !allowed && flags != 0 {
			t.Fatalf("%d of %d joins allow changes:\n%s", flags, joins, calls)
		}
		if strings.Contains(out, "They may also change things.") != allowed || strings.Contains(out, "They can only read.") == allowed {
			t.Fatalf("the installer doesn't say what holds:\n%s", out)
		}
	}
	// The second line answers the prompt for the first connection.
	for name, tc := range map[string]struct {
		typed   string
		allowed bool
	}{
		"yes": {"yes\n\n", true}, "empty": {"\n\n", false}, "no": {"no\n\n", false}, "unclear": {"maybe\n\n", false},
		"end of input": {"\x04\n", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			env, args, log := setup(t)
			out, err := runAtTerminal(t, env, tc.typed, args...)
			if !strings.Contains(out, question) {
				t.Fatalf("not asked:\n%s", out)
			}
			// The person goes to the browser with the enrol code: a question after it would wait unseen.
			if code := strings.Index(out, "Enrol code ("); code < strings.Index(out, question) {
				t.Fatalf("not asked before the enrol code (at %d):\n%s", code, out)
			}
			check(t, out, err, log, tc.allowed)
		})
	}
	t.Run("unattended", func(t *testing.T) {
		t.Parallel()
		env, args, log := setup(t)
		out, err := runInstaller(t, env, "\n", append(args, "--answers-from-stdin")...)
		if strings.Contains(out, question) {
			t.Fatalf("an unattended install asked:\n%s", out)
		}
		check(t, out, err, log, false)
	})
}
