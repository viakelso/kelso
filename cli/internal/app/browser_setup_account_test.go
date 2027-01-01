package app

import (
	"context"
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

// A fresh installation can carry its public gateway details through setup without a separate login command.
func TestBrowserSetupCarriesTheFirstLogin(t *testing.T) {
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
		if !strings.Contains(u, "/connections/website?") {
			followLogin(u)
		}
	}
	r := h.runTTYIn("", "browser", "setup", "--source", checkout(t), "--yes", "--gateway", h.g.URL())
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if len(h.g.Authorizations) != 1 || len(h.g.BrowserHostTokens) != 1 {
		t.Fatalf("login %d, tokens %d", len(h.g.Authorizations), len(h.g.BrowserHostTokens))
	}
	if len(h.g.DeviceScopes) != 0 {
		t.Fatal("setup ran a second login flow")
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
