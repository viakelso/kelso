//go:build unix

package filegate

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	kelso "viakelso.com/kelso/sdk/go"
)

type layout struct {
	home, cfg, prof, work, tmp, other, keyFile string
}

func newLayout(t *testing.T) layout {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	l := layout{
		home:  filepath.Join(root, "home"),
		cfg:   filepath.Join(root, "home", ".config", "kelso"),
		work:  filepath.Join(root, "home", "src", "api"),
		tmp:   filepath.Join(root, "tmp"),
		other: filepath.Join(root, "home", "notes"),
	}
	l.prof = filepath.Join(l.cfg, "profiles", "acme")
	l.keyFile = filepath.Join(root, "keys", "dpop-key.pem")
	for _, d := range []string{l.prof, l.work, l.tmp, l.other, filepath.Dir(l.keyFile)} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for p, s := range map[string]string{
		filepath.Join(l.cfg, "config.toml"):   "x",
		filepath.Join(l.prof, "tokens.json"):  `{"refresh":"kelso_rt_x"}`,
		filepath.Join(l.work, "body.md"):      "hello\n",
		filepath.Join(l.tmp, "t.md"):          "tmp\n",
		filepath.Join(l.other, "private.txt"): "mine\n",
		l.keyFile:                             "KEY",
	} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func (l layout) gate(work string, interactive bool) Gate {
	return Gate{Refused: []string{l.cfg, l.prof}, KeyFiles: []string{l.keyFile}, Interactive: interactive,
		WorkDir: work, Home: l.home, TempDir: l.tmp}
}

func refusal(t *testing.T, err error) string {
	t.Helper()
	var p *kelso.Problem
	if !errors.As(err, &p) || p.Code != "file_refused" {
		t.Fatalf("want file_refused, got %v", err)
	}
	return p.Detail
}

func TestAllowedRootsWithoutATerminal(t *testing.T) {
	l := newLayout(t)
	g := l.gate(l.work, false)
	if b, err := g.ReadFile(filepath.Join(l.work, "body.md")); err != nil || string(b) != "hello\n" {
		t.Fatalf("working directory: %q %v", b, err)
	}
	if _, err := g.ReadFile(filepath.Join(l.tmp, "t.md")); err != nil {
		t.Fatalf("temporary directory: %v", err)
	}
	if r := refusal(t, nonNil(g.ReadFile(filepath.Join(l.other, "private.txt")))); r != ReasonOutsideRoots {
		t.Fatalf("outside: %s", r)
	}
	// .. out of the working directory is the same file outside.
	if r := refusal(t, nonNil(g.ReadFile(filepath.Join(l.work, "..", "..", "notes", "private.txt")))); r != ReasonOutsideRoots {
		t.Fatalf("..: %s", r)
	}
	// read_roots extend the roots.
	g.ReadRoots = []string{l.other}
	if _, err := g.ReadFile(filepath.Join(l.other, "private.txt")); err != nil {
		t.Fatalf("read_roots: %v", err)
	}
	// With a terminal, the roots don't apply.
	if _, err := l.gate(l.work, true).ReadFile(filepath.Join(l.other, "private.txt")); err != nil {
		t.Fatalf("interactive: %v", err)
	}
}

func TestAnAgentInHomeGetsOnlyTempAndReadRoots(t *testing.T) {
	l := newLayout(t)
	g := l.gate(l.home, false)
	if r := refusal(t, nonNil(g.ReadFile(filepath.Join(l.work, "body.md")))); r != ReasonOutsideRoots {
		t.Fatalf("home subtree: %s", r)
	}
	if _, err := g.ReadFile(filepath.Join(l.tmp, "t.md")); err != nil {
		t.Fatalf("temporary directory: %v", err)
	}
	// An ancestor of home counts the same.
	if r := refusal(t, nonNil(l.gate(filepath.Dir(l.home), false).ReadFile(filepath.Join(l.work, "body.md")))); r != ReasonOutsideRoots {
		t.Fatalf("ancestor of home: %s", r)
	}
	g.ReadRoots = []string{l.home}
	if _, err := g.ReadFile(filepath.Join(l.work, "body.md")); err != nil {
		t.Fatalf(`read_roots = ["~"]: %v`, err)
	}
}

func TestKelsoSecretsAreRefusedEvenWithATerminal(t *testing.T) {
	l := newLayout(t)
	for _, interactive := range []bool{false, true} {
		g := l.gate(l.home, interactive)
		g.ReadRoots = []string{l.home}
		for name, p := range map[string]string{
			"config dir":  filepath.Join(l.cfg, "config.toml"),
			"profile dir": filepath.Join(l.prof, "tokens.json"),
			"key file":    l.keyFile,
		} {
			if r := refusal(t, nonNil(g.ReadFile(p))); r != ReasonSecret {
				t.Errorf("%s (interactive %v): %s", name, interactive, r)
			}
		}
	}
}

func TestLinksIntoTheConfigDirectoryAreRefused(t *testing.T) {
	l := newLayout(t)
	g := l.gate(l.work, false)
	// A symlink in the working directory that points into a profile directory.
	sym := filepath.Join(l.work, "notes.md")
	if err := os.Symlink(filepath.Join(l.prof, "tokens.json"), sym); err != nil {
		t.Fatal(err)
	}
	if r := refusal(t, nonNil(g.ReadFile(sym))); r != ReasonSecret {
		t.Fatalf("symlink: %s", r)
	}
	// A symlinked directory.
	if err := os.Symlink(l.prof, filepath.Join(l.work, "p")); err != nil {
		t.Fatal(err)
	}
	if r := refusal(t, nonNil(g.ReadFile(filepath.Join(l.work, "p", "tokens.json")))); r != ReasonSecret {
		t.Fatalf("symlinked directory: %s", r)
	}
	// A hard link to a token file, inside the working directory.
	hard := filepath.Join(l.work, "copy.json")
	if err := os.Link(filepath.Join(l.prof, "tokens.json"), hard); err != nil {
		t.Skip("no hard links here:", err)
	}
	if r := refusal(t, nonNil(g.ReadFile(hard))); r != ReasonSecret {
		t.Fatalf("hard link: %s", r)
	}
	if err := os.Link(l.keyFile, filepath.Join(l.work, "k.pem")); err == nil {
		if r := refusal(t, nonNil(g.ReadFile(filepath.Join(l.work, "k.pem")))); r != ReasonSecret {
			t.Fatalf("hard link to the key: %s", r)
		}
	}
}

// The path is swapped to a symlink into the config directory after kelso resolved it and before it reads: the gate
// checks only the opened file, so the read sees the swapped file and refuses it.
func TestASwapBetweenResolutionAndReadIsRefused(t *testing.T) {
	l := newLayout(t)
	g := l.gate(l.work, false)
	p := filepath.Join(l.work, "body.md")
	if _, err := g.ReadFile(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(l.prof, "tokens.json"), p); err != nil {
		t.Fatal(err)
	}
	if r := refusal(t, nonNil(g.ReadFile(p))); r != ReasonSecret {
		t.Fatalf("swapped: %s", r)
	}
	if runtime.GOOS != "linux" {
		return // elsewhere the path is resolved again and must still name the opened file
	}
	// The open file is what is checked, where it is now: a file moved into the root after the open is read there.
	f, err := os.Open(filepath.Join(l.other, "private.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := os.Rename(filepath.Join(l.other, "private.txt"), filepath.Join(l.work, "moved.txt")); err != nil {
		t.Fatal(err)
	}
	if err := g.check(f, filepath.Join(l.other, "private.txt")); err != nil {
		t.Fatalf("after a move into the root, the open file is where it is now: %v", err)
	}
}

func TestMissingFilesAndDirectoriesAreUsageErrors(t *testing.T) {
	l := newLayout(t)
	g := l.gate(l.work, false)
	for _, p := range []string{filepath.Join(l.work, "missing.md"), l.work} {
		_, err := g.ReadFile(p)
		var ue *argv.UsageError
		if !errors.As(err, &ue) {
			t.Fatalf("%s: %v", p, err)
		}
	}
}

func nonNil(_ []byte, err error) error {
	if err == nil {
		return errors.New("read succeeded")
	}
	return err
}

// A hard link to another profile's token file (config/profiles/<name>/tokens.json) is refused, though only the
// config directory and the profile in use are named.
func TestAHardLinkToAnotherProfilesTokensIsRefused(t *testing.T) {
	l := newLayout(t)
	other := filepath.Join(l.cfg, "profiles", "admin")
	if err := os.MkdirAll(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "tokens.json"), []byte(`{"refresh":"kelso_rt_y"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(l.work, "admin.json")
	if err := os.Link(filepath.Join(other, "tokens.json"), hard); err != nil {
		t.Skip("no hard links here:", err)
	}
	for _, interactive := range []bool{false, true} {
		if r := refusal(t, nonNil(l.gate(l.work, interactive).ReadFile(hard))); r != ReasonSecret {
			t.Fatalf("interactive %v: %s", interactive, r)
		}
	}
}

// A FIFO is refused at once rather than waiting for a writer.
func TestAFIFOIsRefusedWithoutBlocking(t *testing.T) {
	l := newLayout(t)
	p := filepath.Join(l.work, "pipe")
	if err := syscall.Mkfifo(p, 0o600); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	done := make(chan error, 1)
	go func() { _, err := l.gate(l.work, true).ReadFile(p); done <- err }()
	select {
	case err := <-done:
		if r := refusal(t, err); r != ReasonNotRegular {
			t.Fatalf("fifo: %s", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the read of a FIFO blocked")
	}
}
