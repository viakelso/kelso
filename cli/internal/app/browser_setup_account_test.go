package app

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// Setup hands off to an ordinary signed-in page, carrying its worker selection but no browser capability.
func TestBrowserSetupOpensItsProfilePage(t *testing.T) {
	for _, noBrowser := range []bool{false, true} {
		t.Run(map[bool]string{false: "open", true: "print"}[noBrowser], func(t *testing.T) {
			h, _, src := setupHarness(t)
			h.tty = true
			args := []string{"browser", "setup", "--source", src, "--yes"}
			if noBrowser {
				args = append(args, "--no-browser")
			}
			r := h.run(args...)
			if r.code != 0 {
				t.Fatalf("%d %s", r.code, r.err)
			}
			next := h.g.URL() + "/connections/website?worker=brh_den"
			if !strings.Contains(r.err, next) {
				t.Fatalf("no next page: %s", r.err)
			}
			if slices.Contains(r.opened, next) == noBrowser {
				t.Fatalf("opened %v", r.opened)
			}
			u, err := url.Parse(next)
			if err != nil || u.Fragment != "" || len(u.Query()) != 1 {
				t.Fatalf("not an ordinary page: %v", u)
			}
		})
	}
}

// onLinuxHere lets setup run on any system: what it does to the machine goes to the fake one.
func onLinuxHere(t *testing.T) {
	was := goos
	goos = "linux"
	t.Cleanup(func() { goos = was })
}

// freshSetup is a CLI that never signed in, at a terminal of a machine with Docker.
func freshSetup(t *testing.T) (*harness, *fakeMachine) {
	onLinuxHere(t)
	h := newHarness(t)
	home := t.TempDir()
	h.envs = map[string]string{"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"), "KELSO_CONFIG_DIR": ""}
	h.fakeClock()
	m := newMachine()
	h.machine = m
	h.g.BrowserHostConnection = func(string) int64 { m.mu.Lock(); defer m.mu.Unlock(); return m.accepted }
	h.tty = true
	followLogin := follow(t, h)
	h.browse = func(u string) {
		if strings.Contains(u, "/oauth2/authorize?") {
			followLogin(u)
		}
	}
	return h, m
}

// pasteBack is a browser on another machine: the person pastes the line that the gateway's page shows.
func pasteBack(t *testing.T, h *harness) {
	pr, pw := io.Pipe()
	h.stdin = pr
	h.browse = func(u string) {
		if !strings.Contains(u, "/oauth2/authorize?") {
			return
		}
		c := *h.g.Client()
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		resp, err := c.Get(u)
		if err != nil {
			t.Errorf("browser: %v", err)
			return
		}
		_ = resp.Body.Close()
		back, _ := url.Parse(resp.Header.Get("Location"))
		if back.Path != "/cli/code" {
			t.Errorf("came back to %s", back.Redacted())
		}
		q := back.Query()
		go func() { _, _ = io.WriteString(pw, q.Get("code")+"."+q.Get("state")+"\n") }()
	}
}

// The command on the Website page is all that a new machine needs: it signs the machine in with the ordinary device scopes,
// then the person at the top level. The gateway gives the top level to no other key than a signed-in device's.
func TestBrowserSetupCarriesTheFirstLogin(t *testing.T) {
	for _, ssh := range []bool{false, true} {
		t.Run(map[bool]string{false: "browser here", true: "over ssh"}[ssh], func(t *testing.T) {
			h, _ := freshSetup(t)
			if ssh {
				h.envs["SSH_CONNECTION"] = "192.0.2.1 50000 192.0.2.2 22"
				pasteBack(t, h)
			}
			r := h.runTTYIn("", "browser", "setup", "--source", checkout(t), "--yes", "--gateway", h.g.URL())
			if r.code != 0 {
				t.Fatalf("%d %s", r.code, r.err)
			}
			if len(h.g.DeviceScopes) != 1 || h.g.DeviceScopes[0] != defaultScope {
				t.Errorf("device sign-ins: %q", h.g.DeviceScopes)
			}
			if len(h.g.Authorizations) != 1 || len(h.g.BrowserHostTokens) != 1 || len(h.g.RemoteSignIns) != map[bool]int{true: 1}[ssh] {
				t.Errorf("top-level sign-ins %d, pasted %d, tokens %d", len(h.g.Authorizations), len(h.g.RemoteSignIns), len(h.g.BrowserHostTokens))
			}
			if !strings.Contains(r.err, "Setup asks for two confirmations") {
				t.Errorf("it doesn't say what comes: %s", r.err)
			}
			// Again on the same machine: it is a device now, and replacing that would sign its agents out.
			if r := h.runTTYIn("", "browser", "setup", "--source", checkout(t), "--yes", "--gateway", h.g.URL()); len(h.g.Authorizations) != 2 || len(h.g.DeviceScopes) != 1 {
				t.Errorf("again: top-level sign-ins %d, device sign-ins %d, %s", len(h.g.Authorizations), len(h.g.DeviceScopes), r.err)
			}
		})
	}
}

// Without a browser here too, and what it says to run again is setup, the command that the person started.
func TestBrowserSetupWithoutABrowserSignsInFirst(t *testing.T) {
	h, m := freshSetup(t)
	r := h.runTTYIn("", "browser", "setup", "--source", checkout(t), "--yes", "--no-browser", "--gateway", h.g.URL())
	if r.code == 0 || len(h.g.DeviceScopes) != 1 || len(h.g.RemoteSignIns) != 1 || len(r.opened) != 0 {
		t.Errorf("%d, device sign-ins %d, remote %d, opened %v: %s", r.code, len(h.g.DeviceScopes), len(h.g.RemoteSignIns), r.opened, r.err)
	}
	if !strings.Contains(r.err, "run `kelso browser setup --no-browser` again") || strings.Contains(r.err, "kelso login --admin") {
		t.Errorf("it names another command: %s", r.err)
	}
	if len(m.changes()) != 0 {
		t.Errorf("changed before the sign-in: %v", m.changes())
	}
}

// A machine whose sign-in has ended signs in again, also when the command doesn't name the gateway.
func TestBrowserSetupSignsInAgainWhenSignedOut(t *testing.T) {
	onLinuxHere(t)
	for _, named := range []bool{false, true} {
		h := newHarness(t)
		h.login()
		if r := h.run("logout"); r.code != 0 {
			t.Fatalf("logout: %s", r.err)
		}
		m := newMachine()
		h.machine = m
		h.g.BrowserHostConnection = func(string) int64 { m.mu.Lock(); defer m.mu.Unlock(); return m.accepted }
		h.tty = true
		followLogin := follow(t, h)
		h.browse = func(u string) {
			if strings.Contains(u, "/oauth2/authorize?") {
				followLogin(u)
			}
		}
		args := []string{"browser", "setup", "--source", checkout(t), "--yes"}
		if named {
			args = append(args, "--gateway", h.g.URL())
		}
		if r := h.runTTYIn("", args...); r.code != 0 || len(h.g.DeviceScopes) != 2 {
			t.Errorf("gateway named %v: %d, device sign-ins %d, %s", named, r.code, len(h.g.DeviceScopes), r.err)
		}
	}
}

// A machine that is signed in to another gateway is told that, and not that it isn't signed in.
func TestBrowserSetupNamesTheOtherGatewayFirst(t *testing.T) {
	onLinuxHere(t)
	h := newHarness(t)
	h.login()
	h.machine = newMachine()
	h.tty = true
	r := h.runTTYIn("", "browser", "setup", "--source", checkout(t), "--yes", "--gateway", "https://other.example")
	if r.code == 0 || !strings.Contains(r.err, "signed in to another gateway") {
		t.Errorf("%d %s", r.code, r.err)
	}
	if strings.Contains(r.err, "isn't signed in to kelso") {
		t.Errorf("it says both: %s", r.err)
	}
}

// Even --yes preserves a person's sign-in until saving is confirmed; only the separate flag interrupts it.
func TestBrowserSetupWaitsForSignInBeforeStopping(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "wait", true: "interrupt"}[interrupt], func(t *testing.T) {
			h, m, src := setupHarness(t)
			enrolledHere(h, m, gen.BrowserHostStatusActive, true)
			reads := 0
			h.g.BrowserHostSignIns = func(string) int64 {
				reads++
				m.mu.Lock()
				defer m.mu.Unlock()
				if slices.ContainsFunc(m.calls, func(args []string) bool { return args[0] == "stop" && args[len(args)-1] == "kelso-browserd-den" }) && !interrupt && reads <= 3 {
					t.Error("worker stopped before saving")
				}
				if reads <= 3 {
					return 1
				}
				return 0
			}
			args := []string{"browser", "setup", "--source", src, "--yes"}
			if interrupt {
				args = append(args, "--interrupt-sign-in")
			}
			r := h.run(args...)
			if r.code != 0 {
				t.Fatalf("%d %s", r.code, r.err)
			}
			if !interrupt && (!strings.Contains(r.err, "Waiting for a person") || reads < 4) {
				t.Fatalf("did not wait: reads %d, %s", reads, r.err)
			}
			if !strings.Contains(r.err, "Updating ends active browsers") {
				t.Fatal("update warning missing")
			}
		})
	}
}

// Cancelling the wait leaves the enrolled worker and its active browser running.
func TestBrowserSetupCancellationLeavesASignInRunning(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	h.g.BrowserHostSignIns = func(string) int64 { return 1 }
	h.sleep = func(context.Context, time.Duration) error { return context.Canceled }
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code == 0 || !strings.Contains(r.err, "Waiting for a person") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if call, _ := m.call(t, func(args []string) bool {
		return (args[0] == "stop" || args[0] == "rm") && args[len(args)-1] == "kelso-browserd-den"
	}); call != nil {
		t.Fatal("cancelled update stopped the worker")
	}
}

// A person can begin between observations; the final look waits again before Docker receives its stop.
func TestBrowserSetupRechecksSignInDirectlyBeforeStop(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	reads := 0
	h.g.BrowserHostSignIns = func(string) int64 {
		reads++
		if reads == 2 || reads == 3 {
			return 1
		}
		return 0
	}
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if reads < 4 || !strings.Contains(r.err, "A page opened during the update may need to be opened again") {
		t.Fatalf("final look or warning missing: %d %s", reads, r.err)
	}
	stop, _ := m.call(t, func(args []string) bool { return args[0] == "stop" && args[len(args)-1] == "kelso-browserd-den" })
	if stop == nil || value(stop, "--time") != "60" {
		t.Fatalf("not a graceful stop: %v", stop)
	}
}

// An omitted observation is unknown, never evidence that nobody is signing in.
func TestBrowserSetupKeepsWorkerWhenSignInCountIsMissing(t *testing.T) {
	for _, interrupt := range []bool{false, true} {
		t.Run(map[bool]string{false: "unknown", true: "explicit override"}[interrupt], func(t *testing.T) {
			h, m, src := setupHarness(t)
			enrolledHere(h, m, gen.BrowserHostStatusActive, true)
			h.g.OmitBrowserHostSignIns = true
			args := []string{"browser", "setup", "--source", src, "--yes"}
			if interrupt {
				args = append(args, "--interrupt-sign-in")
			}
			result := h.run(args...)
			stop, _ := m.call(t, func(args []string) bool {
				return (args[0] == "stop" || args[0] == "rm") && args[len(args)-1] == "kelso-browserd-den"
			})
			if interrupt {
				if result.code != 0 || stop == nil {
					t.Fatalf("explicit override: %d %s", result.code, result.err)
				}
			} else if result.code == 0 || stop != nil || !strings.Contains(result.err, "update the gateway first") || !strings.Contains(result.err, "--interrupt-sign-in") {
				t.Fatalf("missing count stopped the worker: %d %s, %v", result.code, result.err, stop)
			}
		})
	}
}

// A successful Docker stop is not proof of a clean worker exit or a saved profile.
func TestBrowserSetupWarnsAfterAnUncleanWorkerStop(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	m.exitCode = "137"
	result := h.run("browser", "setup", "--source", src, "--yes")
	if result.code != 0 || !strings.Contains(result.err, "some profiles may not have been saved, so check their profile pages") {
		t.Fatalf("unclean stop was not named: %d %s", result.code, result.err)
	}
}
