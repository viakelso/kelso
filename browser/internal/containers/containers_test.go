package containers

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/browser/internal/backend"
	"viakelso.com/kelso/browser/internal/deadline"
)

// fakeDocker puts a docker command first in the path that runs script. Real ones are in trial_test.go.
func fakeDocker(t *testing.T, script string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte("#!/bin/sh\ncd "+dir+"\n"+script), 0o700); err != nil { //nolint:gosec // a command
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return dir
}

// Before version 28, Docker knows no isolated networks, and a browser could reach the machine.
func TestRefusesOldDocker(t *testing.T) {
	dir := fakeDocker(t, `echo "$1" >>calls; echo 27.5.1`)
	_, err := Open(t.Context(), Config{Name: "h", Image: "i", Dir: t.TempDir(), Memory: 1, View: netip.MustParseAddrPort("192.0.2.1:8443")})
	if err == nil || !strings.Contains(err.Error(), "Docker 28") {
		t.Errorf("%v", err)
	}
	if calls, _ := os.ReadFile(filepath.Join(dir, "calls")); string(calls) != "version\n" {
		t.Errorf("it went on: %s", calls)
	}
}

// Whether Chromium's sandbox is on is never a guess, and without it the browser gets no wider seccomp profile.
func TestSandboxIsSaid(t *testing.T) {
	for _, c := range []struct {
		says            string
		required        bool
		on, fails, lack bool // lack: it fails with ErrNoSandbox
	}{
		{says: "yes", on: true},
		{says: "yes", required: true, on: true},
		{says: "no"},
		{says: "no", required: true, fails: true, lack: true},
		{says: "", fails: true},
		{says: "", required: true, fails: true},
	} {
		fakeDocker(t, `case "$1" in version) echo 29.0.0;; run) echo "`+c.says+`";; esac`)
		cfg := Config{Name: "h", Image: "i", Dir: t.TempDir(), Memory: 1, View: netip.MustParseAddrPort("192.0.2.1:8443"), RequireSandbox: c.required}
		b, err := Open(t.Context(), cfg)
		if (err != nil) != c.fails || errors.Is(err, backend.ErrNoSandbox) != c.lack {
			t.Errorf("%+v: %v", c, err)
		}
		if err != nil {
			continue
		}
		if wider := strings.Contains(strings.Join(b.browserLimits(b.sandbox), " "), "seccomp="); b.Sandbox() != c.on || wider != c.on {
			t.Errorf("%+v: says %v, wider profile %v", c, b.Sandbox(), wider)
		}
	}
}

// The gateway starts the next session once this one is reported as gone, so silence from Docker must not count as that.
func TestNotGoneUntilDockerSaysSo(t *testing.T) {
	dir := fakeDocker(t, `[ -e up ] || { echo "no answer" >&2; exit 1; }`)
	b := &Backend{cfg: Config{Name: "h", Dir: t.TempDir()}, busy: map[string]bool{"p": true}}
	lease, err := deadline.Start(deadline.Now() + time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	s := &session{b: b, name: "s", dir: filepath.Join(b.cfg.Dir, "s"), lease: lease, stop: make(chan struct{}), done: make(chan struct{})}
	go s.keep("p", false)
	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()
	if err := s.Stop(ctx); err == nil {
		t.Error("reported as gone although Docker didn't answer")
	}
	if err := b.DeleteProfile(t.Context(), "p"); !errors.Is(err, backend.ErrBusy) {
		t.Errorf("the profile is free: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "up"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Stop(t.Context()); err != nil {
		t.Error(err)
	}
	if err := b.take("p"); err != nil {
		t.Errorf("the profile stays in use after the end: %v", err)
	}
}
