package app

import (
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// An agent gets a login of its own by default. The person confirms it once, with the CLI's ordinary sign-in, also while the CLI holds
// a top-level one.
func TestAgentTokenMakesALoginOfItsOwn(t *testing.T) {
	for _, admin := range []bool{false, true} {
		h := newHarness(t)
		if h.login(); admin {
			h.loginAdmin()
		}
		h.g.StepUpAfter = 3
		out := filepath.Join(t.TempDir(), "agent")
		r := h.run("agent", "token", "triage", "--connections", "github, gmail", "--ops", "github.issue.*", "--out", out)
		if r.code != 0 {
			t.Fatalf("agent token: %d %s", r.code, r.err)
		}
		if !strings.Contains(r.err, h.g.URL()+"/step-up/") || strings.Contains(r.out, "/step-up/") {
			t.Errorf("without a terminal the link belongs on standard error:\n%s", r.err)
		}
		res := r.json(t)
		if _, ends := res["expires_at"]; ends || res["lent"] != false || res["config_dir"] != out {
			t.Errorf("printed %v", res)
		}
		if len(h.g.Exchanges) != 0 || len(h.g.Sessions) != 0 || len(h.g.Policy.Logins) != 1 {
			t.Fatalf("%d exchanges, %d sessions, logins %+v", len(h.g.Exchanges), len(h.g.Sessions), h.g.Policy.Logins)
		}
		b := h.g.Policy.Logins[0].Body
		if !slices.Equal(*b.Connections, []string{"github", "gmail"}) || !slices.Equal(*b.Ops, []string{"github.issue.*"}) || b.Ttl != nil ||
			b.UntilEnded != nil || b.Scopes != nil || b.Resources != nil {
			t.Errorf("asked for %+v", b)
		}
		toks, err := (config.Store{Dir: out}).Tokens().Load(t.Context())
		if err != nil || toks.Refresh == "" || toks.Exchanged[kelso.ResourceMCP] == "" {
			t.Fatalf("agent tokens: %v", err)
		}
		for _, x := range []string{toks.Refresh, toks.Exchanged[kelso.ResourceMCP]} {
			if strings.Contains(r.out+r.err, x) {
				t.Error("it printed a token")
			}
		}
		if r := h.run("logout"); r.code != 0 {
			t.Fatalf("logout: %s", r.err)
		}
		ag := &harness{t: t, g: h.g, dir: out}
		if r := ag.run("connections", "list"); r.code != 0 {
			t.Fatalf("the agent's login: %d %s", r.code, r.err)
		}
	}
}

// With colleagues in the workspace, whoever makes an agent of their own is told that it ends with them, and what doesn't. Alone, nobody is.
func TestAgentTokenNamesWhatOutlastsAPerson(t *testing.T) {
	yes := true
	for _, others := range []*bool{nil, &yes} {
		h := newHarness(t)
		h.login()
		h.g.Team.WithOthers = others
		r := h.run("agent", "token", "triage", "--connections", "github", "--out", filepath.Join(t.TempDir(), "agent"))
		if r.code != 0 || strings.Contains(r.err, "kelso team agent add") != (others != nil) {
			t.Errorf("with others %v: %d %s", others != nil, r.code, r.err)
		}
	}
}

// Each flag asks for what it says, and nothing asks the person when the flags contradict each other.
func TestAgentTokenFlagsOfAnOwnLogin(t *testing.T) {
	h := newHarness(t)
	h.login()
	dir := func() string { return filepath.Join(t.TempDir(), "a") }
	r := h.run("agent", "token", "a", "--connections", "all", "--ttl", "720h", "--resource", "mcp", "--scope", "ops:read", "--out", dir())
	if r.code != 0 || !strings.Contains(r.err, "used or not") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	b := h.g.Policy.Logins[0].Body
	if b.Connections != nil || *b.Ttl != "720h" || len(*b.Resources) != 1 || (*b.Resources)[0] != "mcp" || !slices.Equal(*b.Scopes, []string{"ops:read"}) {
		t.Errorf("asked for %+v", b)
	}
	if exp, _ := r.json(t)["expires_at"].(string); exp == "" {
		t.Error("the chosen end isn't printed")
	}
	if r := h.run("agent", "token", "b", "--connections", "all", "--until-ended", "--out", dir()); r.code != 0 || !*h.g.Policy.Logins[1].Body.UntilEnded ||
		!strings.Contains(r.err, "until you end it, or a longest time") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	asked, agents := len(h.g.StepUpRequests), len(h.g.Policy.Agents)
	for _, flags := range [][]string{{"--ttl", "soon"}, {"--ttl", "-1h"}, {"--ttl", "1h", "--until-ended"}, {"--lent", "--until-ended"}} {
		if r := h.run(append([]string{"agent", "token", "c", "--connections", "all", "--out", dir()}, flags...)...); r.code != 2 {
			t.Errorf("%v: %d %s", flags, r.code, r.err)
		}
	}
	if len(h.g.StepUpRequests) != asked || len(h.g.Policy.Agents) != agents {
		t.Error("a refused command asked for something")
	}
}

// The command waits as long as the confirmation lives. If nobody confirms it, or somebody denies it, or it fails afterwards, no agent
// is left, and the error says what else to do. The same command works then.
func TestAgentTokenThatIsNotConfirmed(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(h *harness)
		says []string
	}{
		"nobody confirms": {func(h *harness) { h.g.StepUpOutcome = "expired"; h.g.StepUpAfter = 20 }, []string{"open the link", "--lent"}},
		"denied":          {func(h *harness) { h.g.StepUpOutcome = "denied" }, []string{"denied"}},
		"fails later":     {func(h *harness) { h.g.Policy.FailLogin = true }, []string{"removed again"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.login()
			clock := h.fakeClock()
			start := clock.Now()
			c.set(h)
			out := filepath.Join(t.TempDir(), "agent")
			r := h.run("agent", "token", "triage", "--connections", "all", "--out", out)
			if r.code == 0 {
				t.Fatal("it went through")
			}
			for _, want := range c.says {
				if !strings.Contains(r.err, want) {
					t.Errorf("%q is missing in\n%s", want, r.err)
				}
			}
			if len(h.g.Policy.Agents) != 0 || len(h.g.Policy.Removed) != 1 || len(h.g.Policy.Logins) != 0 {
				t.Errorf("left: %+v, removed %v, logins %+v", h.g.Policy.Agents, h.g.Policy.Removed, h.g.Policy.Logins)
			}
			if waited := clock.Now().Sub(start); name == "nobody confirms" && waited < 30*time.Second {
				t.Errorf("it gave up after %s", waited)
			}
			h.g.StepUpOutcome, h.g.StepUpAfter, h.g.Policy.FailLogin = "", 0, false
			if r := h.run("agent", "token", "triage", "--connections", "all", "--out", out); r.code != 0 {
				t.Errorf("again: %d %s", r.code, r.err)
			}
		})
	}
}

// Where a workspace confirms through its identity provider, so does this, and the CLI's own sign-in suffices there too.
func TestAgentTokenConfirmedAtTheIdentityProvider(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.UpstreamStepUp = true
	if r := h.run("agent", "token", "triage", "--connections", "all", "--out", filepath.Join(t.TempDir(), "a")); r.code != 0 || len(h.g.Policy.Logins) != 1 {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

// A closed pipe at the end doesn't cost the agent the login that is already saved and works.
func TestAgentTokenKeepsTheAgentWhenItsOutputFails(t *testing.T) {
	for name, flags := range map[string][]string{"a login of its own": nil, "lent": {"--lent"}} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.login()
			out := filepath.Join(t.TempDir(), "agent")
			var saved bool
			h.stdout = writerFunc(func([]byte) (int, error) {
				toks, err := (config.Store{Dir: out}).Tokens().Load(t.Context())
				saved = err == nil && toks.Refresh != ""
				return 0, io.ErrClosedPipe
			})
			r := h.run(append([]string{"agent", "token", "triage", "--connections", "all", "--out", out, "--json"}, flags...)...)
			if r.code != 1 || !strings.Contains(r.err, "is set up and can sign in") {
				t.Errorf("%d %s", r.code, r.err)
			}
			if !saved || len(h.g.Policy.Removed) != 0 || slices.ContainsFunc(h.g.Sessions, func(s gen.WorkSession) bool { return s.ClosedAt != nil }) {
				t.Errorf("saved %v, removed %v, sessions %+v", saved, h.g.Policy.Removed, h.g.Sessions)
			}
			ag := &harness{t: t, g: h.g, dir: out}
			if r := ag.run("connections", "list"); r.code != 0 {
				t.Errorf("the agent's login: %d %s", r.code, r.err)
			}
		})
	}
}

// Without --connections the refusal shows the command that works, to be repeated as it is.
func TestAgentTokenShowsTheWholeCommand(t *testing.T) {
	h := newHarness(t)
	h.login()
	out := filepath.Join(t.TempDir(), "my agent")
	for name, extra := range map[string][]string{"missing": nil, "empty": {"--connections", ""}, "empty, in one word": {"--connections="}} {
		r := h.run(append([]string{"agent", "token", "triage", "--ops", "github.issue.*", "--out", out}, extra...)...)
		want := "kelso agent token --connections all triage --ops 'github.issue.*' --out '" + out + "'"
		if r.code != 2 || !strings.Contains(r.err, want) || len(h.g.Policy.Agents) != 0 {
			t.Errorf("%s: %d %s", name, r.code, r.err)
		}
	}
	if r := h.run("agent", "token", "--connections", "all", "triage", "--ops", "github.issue.*", "--out", out); r.code != 0 {
		t.Errorf("the shown command: %d %s", r.code, r.err)
	}
}
