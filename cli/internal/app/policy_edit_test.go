package app

import (
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// `kelso policy check` prints the first error with its file and line (exit 2), or the lint findings with their fix;
// --strict makes findings fail too.
func TestPolicyCheck(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	pol := writeFile(t, "policy.yaml", "version: 1\n")
	if r := h.run("policy", "check", pol); r.code != 0 || !strings.Contains(r.err, "valid; 0 lint finding(s)") {
		t.Fatalf("valid: %d %s", r.code, r.err)
	}
	if got := h.g.Policy.Checked; len(got) != 1 || got[0] != "version: 1\n" {
		t.Fatalf("sent %q", got)
	}
	line, path := 4, "rules[0].match.principal.app"
	h.g.Policy.Check = gen.PolicyCheck{Valid: true, Lint: []gen.PolicyLint{{Code: "principal_app_name", Path: path, Line: &line,
		Message: "principal.app takes an app id", Fix: &struct {
			Replacement string `json:"replacement"`
			Value       string `json:"value"`
		}{Replacement: "app_aaaaaaaaaaaaaaaaaaaaaaaaaa", Value: "triage-bot"}}}}
	r := h.run("policy", "check", pol)
	if r.code != 0 || !strings.Contains(r.err, pol+":4: warning: "+path+": principal.app takes an app id [principal_app_name]") ||
		!strings.Contains(r.err, `fix: replace "triage-bot" with "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"`) {
		t.Fatalf("lint: %d %s", r.code, r.err)
	}
	if r := h.run("policy", "check", pol, "--strict"); r.code != 1 {
		t.Fatalf("strict: exit %d", r.code)
	}
	errPath := "rules[0].outcome"
	h.g.Policy.Check = gen.PolicyCheck{Valid: false, Error: &gen.PolicyProblem{Path: &errPath, Line: &line, Message: "must be allow, ask, ask_judge or deny"}}
	if r := h.run("policy", "check", pol); r.code != 2 || !strings.Contains(r.err, pol+":4: error: rules[0].outcome: must be allow") {
		t.Fatalf("invalid: %d %s", r.code, r.err)
	}
}

// `kelso policy add-rule` prints the draft (to add to a file, or to the active source), resolves an app's name to its
// id, and refuses flags that don't go together.
func TestPolicyAddRule(t *testing.T) {
	h, _ := eventsHarness(t, true)
	r := h.run("policy", "add-rule", "-c", "github-org", "--kind", "allow_op", "--op", "github.search.code")
	if r.code != 0 || r.out != "rules: []\n# rule allow_op-github.search.code on github-org\n" || !strings.Contains(r.err, "added rule allow_op-github.search.code to the active policy") {
		t.Fatalf("active: %d %q %s", r.code, r.out, r.err)
	}
	pol := writeFile(t, "policy.yaml", "version: 1\n")
	r = h.run("policy", "add-rule", "--file", pol, "-c", "slack", "--kind", "read_only", "--app", "app_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	if r.code != 0 || !strings.HasPrefix(r.out, "version: 1\n") {
		t.Fatalf("file: %d %q %s", r.code, r.out, r.err)
	}
	if d := h.g.Policy.Drafts[1]; d.Source == nil || *d.Source != "version: 1\n" || d.App == nil || *d.App != "app_aaaaaaaaaaaaaaaaaaaaaaaaaa" || d.Op != nil {
		t.Fatalf("sent %+v", d)
	}
	for name, args := range map[string][]string{
		"allow_op without --op":  {"-c", "slack", "--kind", "allow_op"},
		"--op with another kind": {"-c", "slack", "--kind", "read_only", "--op", "slack.x"},
		"unknown kind":           {"-c", "slack", "--kind", "allow_all"},
		"no app by that name":    {"-c", "slack", "--kind", "read_only", "--app", "board"},
	} {
		if r := h.run(append([]string{"policy", "add-rule"}, args...)...); r.code != 2 {
			t.Errorf("%s: exit %d %s", name, r.code, r.err)
		}
	}
	r = h.run("admin", "apps", "add", "--name", "board", "--scopes", "events:read", "--redirect-uris", "https://board.example/cb",
		"--jwks-url", "https://board.example/jwks.json", "--automation", "interactive")
	id, _ := r.json(t)["id"].(string)
	if r.code != 0 || id == "" {
		t.Fatalf("add app: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("policy", "add-rule", "-c", "slack", "--kind", "ask_writes", "--app", "board")
	if r.code != 0 || !strings.Contains(r.out, "ask_writes-"+id) || !strings.Contains(r.err, "the rule names the id") {
		t.Fatalf("by name: %d %q %s", r.code, r.out, r.err)
	}
}

// policy explain --as-kind/--as-level/--as-app sends a what-if caller; an app's name becomes its id first.
func TestPolicyExplainAsAnotherCaller(t *testing.T) {
	h, _ := eventsHarness(t, true)
	r := h.run("admin", "apps", "add", "--name", "triage", "--scopes", "events:read", "--redirect-uris", "https://triage.example/cb",
		"--jwks-url", "https://triage.example/jwks.json", "--automation", "interactive")
	id, _ := r.json(t)["id"].(string)
	if r.code != 0 || id == "" {
		t.Fatalf("add app: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("policy", "explain", "-c", "github-org", "--op", "github.search.issues", "--as-kind", "agent", "--as-level", "top", "--as-app", "triage")
	if r.code != 0 {
		t.Fatalf("explain: %d %s %s", r.code, r.out, r.err)
	}
	w := h.g.Explains[len(h.g.Explains)-1].Principal
	if w == nil || w.Kind == nil || *w.Kind != "agent" || w.Level == nil || *w.Level != "top" || w.App == nil || *w.App != id {
		t.Fatalf("sent %+v", w)
	}
	r = h.run("policy", "explain", "-c", "github-org", "--op", "github.search.issues", "--as-workspace-agent")
	if w := h.g.Explains[len(h.g.Explains)-1].Principal; r.code != 0 || w == nil || w.Of == nil || *w.Of != "workspace" || w.Kind != nil {
		t.Fatalf("as an agent of the workspace: %d %s, sent %+v", r.code, r.err, w)
	}
	r = h.run("policy", "explain", "-c", "github-org", "--op", "github.search.issues")
	if r.code != 0 || h.g.Explains[len(h.g.Explains)-1].Principal != nil {
		t.Fatalf("without the flags: %d %s", r.code, r.err)
	}
	for _, args := range [][]string{{"--as-kind", "app"}, {"--as-level", "admin"}, {"--as-app", "nobody"},
		{"--as-workspace-agent", "--as-kind", "user"}, {"--as-workspace-agent", "--as-app", "triage"}} {
		if r := h.run(append([]string{"policy", "explain", "-c", "github-org", "--op", "x.y"}, args...)...); r.code != 2 {
			t.Errorf("%v: exit %d %s", args, r.code, r.err)
		}
	}
}
