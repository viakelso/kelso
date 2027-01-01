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
	if _, err := io.WriteString(ptmx, typed+"\x04"); err != nil {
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
		return env, []string{"--mode", "compose", "--interactive", "--dir", filepath.Join(home, "kelso"), "--origin", origin}, log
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
	for name, tc := range map[string]struct {
		typed   string
		allowed bool
	}{
		"yes": {"yes\n", true}, "empty": {"\n", false}, "no": {"no\n", false}, "unclear": {"maybe\n", false},
		"end of input": {"\x04", false},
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

// TestInstallerAsksWhoOpensKelso: a new install at a terminal asks who will open kelso. Passkeys belong to the address,
// so an answer that can't serve others is asked again; every empty answer is "only this computer", which also listens
// on this computer alone.
func TestInstallerAsksWhoOpensKelso(t *testing.T) {
	t.Parallel()
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	const question = "Who will open kelso"
	const local, team = "https://localhost:8443", "https://kelso.example.org:8443"
	for name, tc := range map[string]struct {
		typed, origin, bind, says string
		args                      []string
	}{
		"empty":            {typed: "\n\n", origin: local, bind: "127.0.0.1"},
		"this":             {typed: "this\n\n", origin: local, bind: "127.0.0.1"},
		"end of input":     {typed: "\x04\x04", origin: local, bind: "127.0.0.1"},
		"unclear":          {typed: "me\n\n\n", origin: local, bind: "127.0.0.1", says: "Answer this or others."},
		"others":           {typed: "others\n" + team + "\n\n", origin: team, bind: "0.0.0.0"},
		"a short name":     {typed: "others\nkelso\n" + team + "\n\n", origin: team, bind: "0.0.0.0", says: "full DNS name"},
		"a name alone":     {typed: "others\nkelso.example.org:8443\n\n", origin: team, bind: "0.0.0.0"},
		"others, no name":  {typed: "others\n\n\n", origin: local, bind: "127.0.0.1", says: "Only this computer can open kelso."},
		"localhost":        {typed: "others\nhttps://localhost\n" + team + "\n\n", origin: team, bind: "0.0.0.0", says: "localhost is this computer alone."},
		"an IP address":    {typed: "others\nhttps://192.0.2.7\n" + team + "\n\n", origin: team, bind: "0.0.0.0", says: "not an IP address"},
		"an IPv6 address":  {typed: "others\nhttps://[2001:db8::7]\n" + team + "\n\n", origin: team, bind: "0.0.0.0", says: "not an IP address"},
		"no address":       {typed: "others\nhttp://kelso.example.org\n" + team + "\n\n", origin: team, bind: "0.0.0.0", says: "That is no address for this"},
		"the flag answers": {typed: "\n", origin: team, bind: "0.0.0.0", args: []string{"--origin", team}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			home := t.TempDir()
			dir := filepath.Join(home, "kelso")
			env := append(installEnv(t, home, r, map[string]string{"docker": fakeDocker, "curl": "#!/bin/sh\nexit 0\n"}),
				"FAKE_DOCKER_LOG="+filepath.Join(home, "docker.log"), "FAKE_GID="+fakeGID, "FAKE_ORIGIN="+tc.origin,
				"FAKE_JOINCMD=kelso-broker join --gateway "+tc.origin+" --token kjt_abc.def --gateway-identity "+fakeGID+
					" --trust-bundle-hash sha256:0123abcd")
			args := append([]string{"--mode", "compose", "--dir", dir, "--interactive"}, tc.args...)
			out, err := runAtTerminal(t, env, tc.typed, args...)
			if err != nil || !strings.Contains(out, "\nDone\nOpen kelso:\n\n    "+tc.origin+"\n") || !strings.Contains(out, tc.says) {
				t.Fatalf("installer: %v\n%s", err, out)
			}
			if strings.Contains(out, question) != (tc.args == nil) {
				t.Errorf("asked, or not asked, against the flag:\n%s", out)
			}
			if strings.Contains(out, "Only this computer can open this address.") != (tc.origin == local) {
				t.Errorf("the end doesn't say who can open the address:\n%s", out)
			}
			got, err := os.ReadFile(filepath.Join(dir, ".env"))
			if err != nil || !strings.Contains(string(got), "KELSO_ORIGIN="+tc.origin+"\n") || !strings.Contains(string(got), "KELSO_BIND="+tc.bind+"\n") {
				t.Errorf(".env: %v\n%s", err, got)
			}
			// The next run keeps the address and asks nothing.
			out, err = runAtTerminal(t, env, "\n", args[:4]...)
			if err != nil || strings.Contains(out, question) || !strings.Contains(out, "\nDone\nOpen kelso:\n\n    "+tc.origin+"\n") {
				t.Errorf("re-run: %v\n%s", err, out)
			}
		})
	}
}

// TestInstallerDefaultOnlyAsksForTrust: a default terminal install asks one CA question, and declining it leaves
// trust untouched while setup continues with confirmed connections and manual import commands.
func TestInstallerDefaultOnlyAsksForTrust(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end: needs the built binaries")
	}
	r := newRelease(t)
	home := t.TempDir()
	log := filepath.Join(home, "docker.log")
	env := append(installEnv(t, home, r, map[string]string{"docker": fakeDocker, "curl": "#!/bin/sh\nexit 0\n"}),
		"FAKE_DOCKER_LOG="+log, "FAKE_GID="+fakeGID, "FAKE_ORIGIN=https://localhost:8443", "FAKE_JOINCMD=admin", "SUDO_USER=")
	out, err := runAtTerminal(t, env, "no\n", "--mode", "compose", "--dir", filepath.Join(home, "kelso"))
	if err != nil || strings.Count(out, "Allow these certificate-trust commands?") != 1 || !strings.Contains(out, "No certificate trust changed") || !strings.Contains(out, "Done") {
		t.Fatalf("default terminal setup: %v\n%s", err, out)
	}
	if strings.Contains(out, "Who will open kelso") || strings.Contains(out, "May connections you add") {
		t.Fatalf("default setup asks for configuration:\n%s", out)
	}
	for _, path := range []string{filepath.Join(home, ".pki", "nssdb"), filepath.Join(home, "kelso", "ca", "trusted")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("declined trust created %s: %v", path, err)
		}
	}
}
