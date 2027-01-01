package app

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
)

const shopSession = "brs_aaaaaaaaaaaaaaaaaaaaaaaaaa"

func shop(state gen.BrowserSessionState) gen.BrowserSession {
	return gen.BrowserSession{Id: shopSession, Profile: "shop", State: state, LengthS: 1800}
}

func browserHarness(t *testing.T, states ...gen.BrowserSession) *harness {
	t.Helper()
	h := newHarness(t)
	h.environ = os.Environ
	h.login()
	h.g.Browser.Answers, h.g.Browser.URL = states, "wss://kelso.example/v1/browser-sessions/x/cdp?token="+canary.New("browser")
	return h
}

// The command gets the address in its environment and nowhere else, and the browser doesn't outlive it. Its exit code is the
// answer: an agent would otherwise take a failed script for a success.
func TestBrowserOpenRunsACommand(t *testing.T) {
	asked := shop(gen.BrowserSessionStateAsked)
	asked.Approval = new("apr_one")
	h := browserHarness(t, asked, asked, shop(gen.BrowserSessionStateWaiting), shop(gen.BrowserSessionStateReady))
	h.g.Browser.NotYet = 1 // it can change between the two requests
	h.environ = func() []string { return append(os.Environ(), "KELSO_BROWSER_URL=an older one") }
	r := h.runIn("typed", "browser", "open", "shop", "--purpose", "check the invoices", "--length", "1h", "--",
		"sh", "-c", `[ "$KELSO_BROWSER_URL" = "$1" ] && [ "$PLAYWRIGHT_MCP_CDP_ENDPOINT" = "$1" ] && echo "same $(cat)"; exit 7`, "sh", h.g.Browser.URL)
	if r.code != 7 || r.out != "same typed\n" {
		t.Errorf("exit %d, %q, %s", r.code, r.out, r.err)
	}
	if strings.Count(r.err, "apr_one") != 1 || !strings.Contains(r.err, "its turn") {
		t.Errorf("it says: %s", r.err)
	}
	b := h.g.Browser
	if len(b.Closed) != 1 || b.Closed[0] != shopSession {
		t.Errorf("closed: %v", b.Closed)
	}
	if a := b.Asked; len(a) != 1 || *a[0].Profile != "shop" || a[0].Purpose != "check the invoices" || *a[0].Length != "1h" || a[0].StartUrl != nil {
		t.Errorf("asked for %+v", a)
	}
}

// Without the profile's name the command's first word is not taken for one.
func TestBrowserOpenWithoutAProfile(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	if r := h.run("browser", "open", "--purpose", "look", "--", "echo", "--purpose", "mine"); r.code != 0 || r.out != "--purpose mine\n" {
		t.Errorf("exit %d, %q, %s", r.code, r.out, r.err)
	}
	if a := h.g.Browser.Asked; len(a) != 1 || a[0].Profile != nil || a[0].Purpose != "look" {
		t.Errorf("asked for %+v", a)
	}
}

// Nobody is asked for a browser that no command could use.
func TestBrowserOpenRefusesBeforeItAsks(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	for name, args := range map[string][]string{
		"no such command":        {"shop", "--purpose", "look", "--", "no-such-command-here"},
		"nothing behind it":      {"shop", "--purpose", "look", "--"},
		"a command without --":   {"shop", "echo", "--purpose", "look"},
		"two profiles":           {"shop", "bank", "--purpose", "look", "--", "echo"},
		"no purpose":             {"shop", "--", "echo"},
		"a timeout that is none": {"shop", "--purpose", "look", "--timeout", "soon", "--", "echo"},
	} {
		if r := h.run(append([]string{"browser", "open"}, args...)...); r.code != clierr.ExitUsage {
			t.Errorf("%s: exit %d, %s", name, r.code, r.err)
		}
	}
	if b := h.g.Browser; len(b.Asked)+b.Addresses+len(b.Closed) != 0 {
		t.Errorf("the gateway was asked: %+v", b)
	}
}

// Without a command the address is the result, and the browser stays until it is closed.
func TestBrowserOpenPrintsTheAddress(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	h.g.Browser.URL = "wss://kelso.example/x"
	r := h.run("browser", "open", "shop", "--purpose", "look")
	if m := r.json(t); r.code != 0 || m["session"] != shopSession || m["profile"] != "shop" || m["url"] != h.g.Browser.URL ||
		!strings.Contains(r.err, "kelso browser close "+shopSession) {
		t.Errorf("exit %d, %s, %s", r.code, r.out, r.err)
	}
	if len(h.g.Browser.Closed) != 0 {
		t.Error("it is closed at once")
	}
	if r := h.run("browser", "close", shopSession); r.code != 0 || len(h.g.Browser.Closed) != 1 {
		t.Errorf("close: exit %d, %s, %v", r.code, r.err, h.g.Browser.Closed)
	}
}

// Nothing runs without a browser. A request that still waits stays, or a person's yes would come to nothing.
func TestBrowserOpenWithoutABrowser(t *testing.T) {
	ended := func(reason string) gen.BrowserSession {
		b := shop(gen.BrowserSessionStateEnded)
		b.EndReason = &reason
		return b
	}
	for name, c := range map[string]struct {
		state gen.BrowserSession
		exit  int
		says  string
	}{
		"nobody has decided":     {shop(gen.BrowserSessionStateAsked), clierr.ExitApprovalPending, "run the same command again"},
		"a person has it":        {shop(gen.BrowserSessionStatePerson), clierr.ExitApprovalPending, "gives it back"},
		"the approval is denied": {ended("approval_denied"), clierr.ExitDenied, "approval denied"},
		"it broke down":          {ended("browser_failed"), clierr.ExitOther, "browser failed"},
	} {
		t.Run(name, func(t *testing.T) {
			h := browserHarness(t, shop(gen.BrowserSessionStateWaiting), c.state)
			h.clock = &fakeClock{now: time.Now()}
			r := h.run("browser", "open", "shop", "--purpose", "look", "--timeout", "10s", "--", "echo", "it ran")
			if r.code != c.exit || r.out != "" || !strings.Contains(r.err, c.says) {
				t.Errorf("exit %d, %q, %s", r.code, r.out, r.err)
			}
			if b := h.g.Browser; b.Addresses+len(b.Closed) != 0 {
				t.Errorf("%d addresses, closed: %v", b.Addresses, b.Closed)
			}
		})
	}
}

// A person who took over keeps the browser when the agent's command ends, and an agent whose session ended hears why.
func TestBrowserOpenAfterTheCommand(t *testing.T) {
	over := shop(gen.BrowserSessionStateEnded)
	over.EndReason = new("time_up")
	for says, state := range map[string]gen.BrowserSession{"a person took over": shop(gen.BrowserSessionStatePerson), "time up": over} {
		h := browserHarness(t, shop(gen.BrowserSessionStateReady), state)
		if r := h.run("browser", "open", "shop", "--purpose", "look", "--", "true"); r.code != 0 || !strings.Contains(r.err, says) {
			t.Errorf("%s: exit %d, %s", says, r.code, r.err)
		}
		if len(h.g.Browser.Closed) != 0 {
			t.Errorf("%s: closed", says)
		}
	}
}

// Ctrl-C stops the command and ends the session as well, or the next agent waits for a browser that nobody uses.
func TestBrowserOpenInterrupted(t *testing.T) {
	h := browserHarness(t, shop(gen.BrowserSessionStateReady))
	ctx, cancel := context.WithCancel(t.Context())
	env, out := h.env(), &started{cancel: cancel}
	code := Run(ctx, Env{Args: []string{"browser", "open", "--purpose", "look", "--", "sh", "-c", "echo up; exec sleep 60"}, Stdout: out, Stderr: out,
		Getenv: func(k string) string { return env[k] }, Environ: os.Environ, HTTPClient: h.httpClient()})
	if code == 0 || len(h.g.Browser.Closed) != 1 {
		t.Errorf("exit %d, closed: %v", code, h.g.Browser.Closed)
	}
}

// started cancels once the command says something.
type started struct{ cancel context.CancelFunc }

func (s *started) Write(p []byte) (int, error) { s.cancel(); return len(p), nil }
