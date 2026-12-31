package app

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPolicyApplyActivatesAndAWideningVersionNeedsAStepUp(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1

	narrow := writeFile(t, "narrow.yaml", "rules: [deny-something]\n")
	// The file changes while it is being tested: what is stored is still what was tested.
	h.g.Policy.OnTest = func() { _ = os.WriteFile(narrow, []byte("rules: [] # widen\n"), 0o600) }
	r := h.run("policy", "apply", narrow)
	h.g.Policy.OnTest = nil
	if r.code != 0 || r.json(t)["version"] != float64(2) || r.json(t)["active"] != true {
		t.Fatalf("apply: %d %s %s", r.code, r.out, r.err)
	}
	if src := h.g.Policy.Versions[1].Source; src == nil || *src != h.g.Tests[0].Source {
		t.Fatalf("stored %q, tested %q", deref(src), h.g.Tests[0].Source)
	}
	if len(h.g.StepUpRequests) != 0 || len(h.g.Tests) != 1 {
		t.Fatalf("a narrowing apply asked for %d step-ups and ran %d tests", len(h.g.StepUpRequests), len(h.g.Tests))
	}

	wide := writeFile(t, "wide.yaml", "rules: [] # widen\n")
	r = h.run("policy", "push", wide)
	if r.code != 0 || r.json(t)["version"] != float64(3) || r.json(t)["widening"] != true || !strings.Contains(r.err, "kelso policy activate 3") ||
		!strings.Contains(r.err, "it widens the active policy: rule ask-before-reading (ask) is new or less restrictive;") {
		t.Fatalf("push: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("policy", "activate", "3")
	if r.code != 0 || r.json(t)["active"] != true {
		t.Fatalf("activate a widening version: %d %s %s", r.code, r.out, r.err)
	}
	if !strings.Contains(r.err, h.g.URL()+"/step-up/cch_") || len(h.g.StepUpRequests) != 1 {
		t.Fatalf("no step-up link for a widening activation:\n%s", r.err)
	}
	// The step-up is bound to this activation over the version the CLI read.
	sr := h.g.StepUpRequests[0]
	if sr.Route != "/v1/admin/policies/{version}/activate" || sr.ExpectedVersion == nil || *sr.ExpectedVersion != `"v2"` ||
		sr.Params == nil || (*sr.Params)["version"] != "3" {
		t.Fatalf("step-up bound to %+v", sr)
	}
	if got := h.g.Policy.Activations; len(got) != 2 || got[0] != 2 || got[1] != 3 {
		t.Fatalf("activations %v", got)
	}

	if r := h.run("policy", "activate", "3"); r.code != 0 || !strings.Contains(r.err, "already active") {
		t.Fatalf("activate the active version: %d %s", r.code, r.err)
	}
	if r := h.run("policy", "activate", "zero"); r.code != 2 {
		t.Fatalf("activate zero: exit %d", r.code)
	}
	var versions []map[string]any
	r = h.run("policy", "versions")
	if err := json.Unmarshal([]byte(r.out), &versions); err != nil || len(versions) != 3 || versions[0]["source"] != nil {
		t.Fatalf("versions: %v %s", err, r.out)
	}
	h.tty = true
	if r := h.run("policy", "show", "--version", "2"); r.code != 0 || r.out != "rules: [deny-something]\n" || !strings.Contains(r.err, "version 2") ||
		strings.Contains(r.err, "not shown") {
		t.Fatalf("show: %d %q %s", r.code, r.out, r.err)
	}
}

// TestPolicyShowRoundTrips: redirected, `kelso policy show` writes the source byte for byte (tabs, CRLF, invisible
// characters), so show > file > apply stores what is active; on a terminal it cleans and says so.
func TestPolicyShowRoundTrips(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	src := "rules:\r\n\t- id: a\u200dz\r\n    reason: \"x\u202ey\"\n"
	if r := h.run("policy", "push", writeFile(t, "p.yaml", src)); r.code != 0 {
		t.Fatalf("push: %d %s", r.code, r.err)
	}
	if r := h.run("policy", "show", "--version", "2"); r.code != 0 || r.out != src {
		t.Fatalf("show to a file: %d %q, want %q", r.code, r.out, src)
	}
	h.tty = true
	r := h.run("policy", "show", "--version", "2")
	if r.code != 0 || strings.ContainsAny(r.out, "\r\u200d\u202e") || !strings.Contains(r.err, "3 line(s)") {
		t.Fatalf("show on a terminal: %d %q %s", r.code, r.out, r.err)
	}
	if r := h.run("policy", "show", "--version", "2", "--json"); r.code != 0 || r.json(t)["source"] != src {
		t.Fatalf("show --json: %d %s", r.code, r.out)
	}
}

// With --names the source has names, to keep as a file; without it what is stored, ids.
func TestPolicyShowNames(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	id := "con_" + strings.Repeat("a", 26)
	src := "connections: { " + id + ": {} }\n"
	if r := h.run("policy", "push", writeFile(t, "p.yaml", src)); r.code != 0 {
		t.Fatalf("push: %d %s", r.code, r.err)
	}
	h.g.Policy.Names = map[string]string{id: "work-github"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"policy", "show", "--version", "2"}, src},
		{[]string{"policy", "show", "--version", "2", "--names"}, "connections: { work-github: {} }\n"},
	} {
		if r := h.run(c.args...); r.code != 0 || r.out != c.want {
			t.Errorf("%v: %d %q, want %q", c.args, r.code, r.out, c.want)
		}
	}
}

func TestPolicyApplyStopsOnAFailedFixture(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	msg := "expected deny"
	h.g.TestResult.Fixtures = &[]gen.PolicyFixtureResult{{Name: "merge-denied", Passed: false, Message: &msg}}
	r := h.run("policy", "apply", writeFile(t, "p.yaml", "rules: []\n"), "--fixtures", writeFile(t, "f.yaml", "- name: x\n"))
	if r.code != 1 || !strings.Contains(r.err, "merge-denied") || len(h.g.Policy.Versions) > 1 {
		t.Fatalf("apply with a failing fixture: %d %s (versions %d)", r.code, r.err, len(h.g.Policy.Versions))
	}
}

// What is lent to an agent is a part of the CLI's own login, and needs no confirmation.
func TestAgentTokenLendsANarrowedLogin(t *testing.T) {
	h := newHarness(t)
	h.login()
	out := filepath.Join(t.TempDir(), "agent")
	r := h.run("agent", "token", "triage", "--lent", "--connections", "github, gmail", "--ttl", "1h", "--out", out)
	if r.code != 0 {
		t.Fatalf("agent token: %d %s", r.code, r.err)
	}
	res := r.json(t)
	agent, _ := res["agent"].(map[string]any)
	id, _ := agent["id"].(string)
	exp, _ := time.Parse(time.RFC3339, fmt.Sprint(res["expires_at"]))
	if !strings.HasPrefix(id, "agt_") || res["config_dir"] != out || time.Until(exp) > time.Hour || time.Until(exp) < 50*time.Minute {
		t.Fatalf("agent token printed %v", res)
	}
	if len(h.g.Exchanges) != 2 {
		t.Fatalf("exchanges %+v, want one for /v1 and one for /mcp", h.g.Exchanges)
	}
	st := config.Store{Dir: out}
	key, err := config.FileKeystore{S: st}.Load()
	if err != nil {
		t.Fatal(err)
	}
	// Both families join one work session the device created, so the agent's reads raise taint and it may read
	// a subscription's events.
	if len(h.g.Sessions) != 1 || time.Until(h.g.Sessions[0].ExpiresAt) > time.Hour+time.Minute {
		t.Fatalf("work sessions %+v, want one of the agent's ttl", h.g.Sessions)
	}
	for _, x := range h.g.Exchanges {
		if x.Agent != id || x.AgentJKT != key.Thumbprint() || x.Scope != agentScope ||
			x.Constraints != `{"connections":["github","gmail"],"ttl":"1h"}` || x.Session != h.g.Sessions[0].Id {
			t.Fatalf("exchange %+v", x)
		}
	}
	if agent["jkt"] != key.Thumbprint() {
		t.Fatalf("registered key %v, stored key %s", agent["jkt"], key.Thumbprint())
	}
	cfg, err := st.Load()
	if err != nil || cfg.Gateway != h.g.URL() {
		t.Fatalf("agent config %+v %v", cfg, err)
	}
	toks, err := st.Tokens().Load(t.Context())
	if err != nil || toks.Refresh == "" || toks.Exchanged[kelso.ResourceMCP] == "" || toks.Access[kelso.ResourceAPI].Token == "" {
		t.Fatalf("agent tokens %+v %v", toks, err)
	}
	for _, f := range []string{"", config.ConfigFile, config.TokensFile, config.KeyFile} {
		if fi, err := os.Stat(filepath.Join(out, f)); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s: %v %v", f, fi, err)
		}
	}

	// The agent signs in from its directory with its own key.
	ag := &harness{t: t, g: h.g, dir: out}
	if r := ag.run("connections", "list"); r.code != 0 {
		t.Fatalf("the agent's login: %d %s", r.code, r.err)
	}

	if r := h.run("agent", "token", "again", "--lent", "--connections", "github", "--out", out); r.code != 1 || !strings.Contains(r.err, "already holds a login") {
		t.Fatalf("agent token over a login: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "token", "self", "--lent", "--connections", "github", "--out", h.dir); r.code != 2 {
		t.Fatalf("agent token into the CLI's own directory: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "token", "x", "--lent", "--connections", "github", "--out", filepath.Join(t.TempDir(), "y"), "--ttl", "soon"); r.code != 2 {
		t.Fatalf("bad ttl: %d", r.code)
	}
	// The agent's work session lives at most 7 days, so --ttl does too: refused, not silently shortened.
	if r := h.run("agent", "token", "x", "--lent", "--connections", "github", "--out", filepath.Join(t.TempDir(), "y"), "--ttl", "169h"); r.code != 2 ||
		!strings.Contains(r.err, "at most 168h") {
		t.Fatalf("--ttl 169h: %d %s", r.code, r.err)
	}
	if r := h.run("agent", "token", "week", "--lent", "--connections", "github", "--resource", "api", "--out", filepath.Join(t.TempDir(), "week"), "--ttl", "168h"); r.code != 0 ||
		!strings.Contains(r.err, "24h without use") {
		t.Fatalf("--ttl 168h: %d %s", r.code, r.err)
	}
	// Narrow defaults: connections are named (or `all`, by name), and the family ends after 8h without --ttl.
	if r := h.run("agent", "token", "x", "--lent", "--out", filepath.Join(t.TempDir(), "y")); r.code != 2 {
		t.Fatalf("no --connections: %d", r.code)
	}
	if r := h.run("agent", "token", "x", "--lent", "--connections", "all,github", "--out", filepath.Join(t.TempDir(), "y")); r.code != 2 {
		t.Fatalf("--connections all,github: %d", r.code)
	}
	if r := h.run("agent", "token", "every", "--lent", "--connections", "all", "--resource", "api", "--out", filepath.Join(t.TempDir(), "all")); r.code != 0 ||
		h.g.Exchanges[len(h.g.Exchanges)-1].Constraints != `{"ttl":"8h"}` {
		t.Fatalf("--connections all: %d %s %+v", r.code, r.err, h.g.Exchanges[len(h.g.Exchanges)-1])
	}
	// A failure after the registration removes the agent again.
	removed := len(h.g.Policy.Removed)
	if r := h.run("agent", "token", "bad", "--lent", "--connections", "github", "--scope", "admin:policy", "--out", filepath.Join(t.TempDir(), "bad")); r.code == 0 ||
		len(h.g.Policy.Removed) != removed+1 || !strings.Contains(r.err, "removed again") {
		t.Fatalf("a failed exchange: %d %s (removed %v)", r.code, r.err, h.g.Policy.Removed)
	}
	// ... and closes the work session it had created for the agent.
	if last := h.g.Sessions[len(h.g.Sessions)-1]; last.ClosedAt == nil {
		t.Fatalf("the failed exchange left its work session %s open", last.Id)
	}
	for _, ws := range h.g.Sessions[:len(h.g.Sessions)-1] {
		if ws.ClosedAt != nil {
			t.Fatalf("work session %s of a set-up agent was closed", ws.Id)
		}
	}
	if r := h.run("agent", "list"); r.code != 0 || !strings.Contains(r.out, id) {
		t.Fatalf("agent list: %d %s", r.code, r.out)
	}
	if r := h.run("agent", "remove", id); r.code != 0 || h.g.Policy.Removed[len(h.g.Policy.Removed)-1] != id {
		t.Fatalf("agent remove: %d %s", r.code, r.err)
	}
}

// TestPolicyShowNotesLint: `kelso policy show` notes the version's lint findings on stderr (07 Lint), so a policy
// that saves but trusts nobody (trust_collaborators_without_orgs) says so where the operator reads it; the source on
// stdout stays byte for byte.
func TestPolicyShowNotesLint(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	src := "version: 1\ntrust:\n  connectors:\n    github: { collaborators: true }\n"
	if r := h.run("policy", "push", writeFile(t, "p.yaml", src)); r.code != 0 {
		t.Fatalf("push: %d %s", r.code, r.err)
	}
	line := 4
	h.g.Policy.Versions[1].Lint = &[]gen.PolicyLint{{Code: gen.TrustCollaboratorsWithoutOrgs, Line: &line,
		Path: "trust.connectors.github.collaborators", Message: "collaborators trusts nobody here"}}
	for _, tty := range []bool{false, true} {
		h.tty = tty
		r := h.run("policy", "show", "--version", "2")
		if r.code != 0 || r.out != src || !strings.Contains(r.err, "version 2:4: warning: trust.connectors.github.collaborators") ||
			!strings.Contains(r.err, "[trust_collaborators_without_orgs]") {
			t.Fatalf("show (tty %v): %d %q %s", tty, r.code, r.out, r.err)
		}
	}
}
