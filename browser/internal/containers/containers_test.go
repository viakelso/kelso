package containers

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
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

// An image without the changed keyboard loses letters silently, so only its own word counts.
func TestAnyCharacterIsTheImagesWord(t *testing.T) {
	for says, want := range map[string]bool{"yes": true, "": false, "<no value>": false} {
		fakeDocker(t, `case "$1" in version) echo 29.0.0;; run) echo yes;; image) echo "`+says+`";; esac`)
		b, err := Open(t.Context(), Config{Name: "h", Image: "i", Dir: t.TempDir(), Memory: 1, View: netip.MustParseAddrPort("192.0.2.1:8443")})
		if err != nil || b.AnyCharacter() != want {
			t.Errorf("%q: %v, want %v", says, err, want)
		}
	}
}

// The sandbox is given up only if Chromium starts without it and then again not with it: the first start may be the slow one
// after a boot. What Chromium said about it is in the log.
func TestSandboxGetsASecondTry(t *testing.T) {
	for _, c := range []struct {
		name, chromium string
		on, fails      bool
		log            string
	}{
		{name: "the first start fails", on: true, chromium: `[ -e tried ] || { touch tried; echo "too slow" >&2; exit 1; }`},
		{name: "it never works", chromium: `case "$*" in *--no-sandbox*) ;; *) echo "No usable sandbox" >&2; exit 1;; esac`, log: "No usable sandbox"},
		{name: "nothing works", fails: true, chromium: `echo "no such library" >&2; exit 1`, log: "no such library"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := fakeDocker(t, `case "$1" in version) echo 29.0.0;; run) for last; do :; done; exec bash -c "$last";; esac`)
			t.Setenv("TMPDIR", t.TempDir())
			if err := os.WriteFile(filepath.Join(dir, "chromium"), []byte("#!/bin/sh\ncd "+dir+"\n"+c.chromium+"\necho '<html></html>'\n"), 0o700); err != nil { //nolint:gosec // a command
				t.Fatal(err)
			}
			var log strings.Builder
			b, err := Open(t.Context(), Config{Name: "h", Image: "i", Dir: t.TempDir(), Memory: 1, View: netip.MustParseAddrPort("192.0.2.1:8443"), Log: &log})
			if (err != nil) != c.fails || err == nil && b.Sandbox() != c.on {
				t.Errorf("%v, %+v", err, b)
			}
			if c.log == "" && log.Len() > 0 || !strings.Contains(log.String(), c.log) {
				t.Errorf("in the log: %q", log.String())
			}
		})
	}
}

// All that the browser's container may do beyond Docker's default profile. A wider rule opens more of the host's kernel to
// whoever breaks into Chromium.
func TestSeccompProfileAddsThreeRules(t *testing.T) {
	const added = `[
		{"names": ["clone"], "action": "SCMP_ACT_ALLOW", "includes": {"arches": ["amd64", "arm64"]},
			"args": [{"index": 0, "value": 235012096, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]},
		{"names": ["unshare"], "action": "SCMP_ACT_ALLOW", "args": [{"index": 0, "value": 268435456, "op": "SCMP_CMP_EQ"}]},
		{"names": ["chroot"], "action": "SCMP_ACT_ALLOW"}
	]`
	finished, err := seccompProfile()
	if err != nil {
		t.Fatal(err)
	}
	var got, want map[string]any
	var more []any
	if err := errors.Join(json.Unmarshal(finished, &got), json.Unmarshal(dockerDefault, &want), json.Unmarshal([]byte(added), &more)); err != nil {
		t.Fatal(err)
	}
	rules, _ := got["syscalls"].([]any)
	base, _ := want["syscalls"].([]any)
	if len(base) == 0 || len(rules) < len(base) {
		t.Fatalf("%d rules, Docker has %d", len(rules), len(base))
	}
	for _, r := range rules[len(base):] {
		delete(r.(map[string]any), "comment")
	}
	want["syscalls"] = append(base, more...)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the profile isn't Docker's and the three rules; beyond Docker's it has %v", rules[len(base):])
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

// In a container of its own, kelso-browserd's folder of sockets is a volume, and Docker would look for a bind mount's
// source on its own machine: the browser would get an empty folder there, and kelso-browserd no socket.
func TestSocketsMount(t *testing.T) {
	for volume, want := range map[string]string{
		"":         "type=bind,src=/run/k/h/abc,dst=/run/kelso",
		"sockets1": "type=volume,src=sockets1,dst=/run/kelso,volume-subpath=h/abc,volume-nocopy",
	} {
		b := &Backend{cfg: Config{Name: "h", Dir: "/run/k", SocketVolume: volume}}
		if got := (&session{b: b, dir: filepath.Join(b.sockets(), "abc")}).sockets(); got != want {
			t.Errorf("%q: %s", volume, got)
		}
	}
}
