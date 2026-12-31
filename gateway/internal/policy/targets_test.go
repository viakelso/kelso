package policy

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/core"
)

var connectorTargets = NewTargetCanon(github.Connector(), slack.Connector())

func canonPolicy(t testing.TB, src string) *Policy {
	t.Helper()
	_, p, err := parseNamed([]byte(src), WithTargetCanon(connectorTargets))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	if p.conns[string(conID("github-org"))] == nil {
		p.conns[string(conID("github-org"))] = &compiledConn{topDirect: map[string]bool{}}
	}
	return p
}

// githubCall builds a descriptor whose op and targets come from the GitHub connector itself (Describe), as the
// gateway builds it.
func githubCall(t *testing.T, o kit.AnyOp, input string) core.Descriptor {
	t.Helper()
	id := o.Definition().ID
	// Writes resolve repo_id with a declared read of github.repo.get: repoLookupCtx answers it.
	described, err := o.Describe(repoLookupCtx{offlineCtx{context.Background()}, nil}, json.RawMessage(input))
	if err != nil {
		t.Fatalf("describe %s: %v", id, err)
	}
	kind := "write"
	if strings.HasSuffix(id, ".get") || strings.HasSuffix(id, ".list") {
		kind = "read"
	}
	return desc(op(id, kind, 2), func(d *core.Descriptor) {
		d.Targets = described.Targets
		d.Args = described.Args
	})
}

func TestMixedCaseRulesMatchGitHubTargets(t *testing.T) {
	comment := githubCall(t, github.IssueCommentCreate, `{"owner":"acme","name":"api","number":7,"body":"hi"}`)
	other := githubCall(t, github.IssueCommentCreate, `{"owner":"acme","name":"web","number":7,"body":"hi"}`)
	if !slices.Equal(comment.Targets["repo"], []string{"acme/api"}) {
		t.Fatalf("the connector's targets changed: %v", comment.Targets)
	}
	tests := []struct {
		name  string
		rule  string
		d     core.Descriptor
		want  core.Outcome
		plain core.Outcome // without canonicalisation: the mixed-case value never matches
	}{
		{"allow on repo", `{id: r, match: {op: {id: ["github.*"]}, targets: {repo: ["Acme/API"]}}, outcome: allow}`,
			comment, core.OutcomeAllow, core.OutcomeDeny},
		{"allow on owner and name", `{id: r, match: {op: {id: [github.issue.comment.create]}, targets: {owner: [ACME], name: [Api]}}, outcome: allow}`,
			comment, core.OutcomeAllow, core.OutcomeDeny},
		{"allow does not reach another repo", `{id: r, match: {op: {id: ["github.*"]}, targets: {repo: ["Acme/API"]}}, outcome: allow}`,
			other, core.OutcomeDeny, core.OutcomeDeny},
		{"unscoped deny", `{id: r, match: {targets: {repo: ["ACME/Api", "Acme/Web"]}}, outcome: deny}`,
			comment, core.OutcomeDeny, core.OutcomeAllow},
		{"connector-scoped ask", `{id: r, match: {connection: {connector: [github]}, targets: {owner: [AcMe]}}, outcome: ask}`,
			comment, core.OutcomeAsk, core.OutcomeAllow},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			src := "version: 1\nrules:\n  - {id: base, match: {op: {kind: write}}, outcome: allow}\n  - " + tc.rule + "\n"
			if strings.Contains(tc.rule, "outcome: allow") {
				src = "version: 1\nrules:\n  - " + tc.rule + "\n"
			}
			if got := decide(canonPolicy(t, src), tc.d); got.Outcome != tc.want {
				t.Errorf("canonicalised: %s %v", got.Outcome, got.Rules)
			}
			if got := decide(mustPolicy(t, src), tc.d); got.Outcome != tc.plain {
				t.Errorf("as written: %s %v", got.Outcome, got.Rules)
			}
		})
	}
}

func TestTargetCanonScoping(t *testing.T) {
	// A field no candidate op canonicalises keeps its values: slack ops have no repo target.
	p := canonPolicy(t, `{version: 1, rules: [{id: r, match: {op: {id: ["slack.*"]}, targets: {repo: ["Acme/API"]}}, outcome: deny}]}`)
	if got := p.workspace[0].targets["repo"]; !got["Acme/API"] || len(got) != 1 {
		t.Fatalf("slack-scoped repo values changed: %v", got)
	}
	// So do fields no connector knows.
	p = canonPolicy(t, `{version: 1, rules: [{id: r, match: {targets: {project: [Big]}}, outcome: deny}]}`)
	if got := p.workspace[0].targets["project"]; !got["Big"] {
		t.Fatalf("unknown field changed: %v", got)
	}
	// Slack channel ids have one spelling and pass through.
	p = canonPolicy(t, `{version: 1, rules: [{id: r, match: {targets: {channel: [C0123456]}}, outcome: deny}]}`)
	if got := p.workspace[0].targets["channel"]; !got["C0123456"] {
		t.Fatalf("channel: %v", got)
	}
	// Canonical forms of several values are de-duplicated.
	p = canonPolicy(t, `{version: 1, rules: [{id: r, match: {targets: {owner: [Acme, ACME, acme]}}, outcome: deny}]}`)
	if got := p.workspace[0].targets["owner"]; len(got) != 1 || !got["acme"] {
		t.Fatalf("owner: %v", got)
	}
}

// A value no candidate canonicaliser accepts can never match: it is refused at save, without echoing it.
func TestTargetCanonRefusesUnmatchableValues(t *testing.T) {
	secret := canary.GitHubPAT("policy-target")
	for name, rule := range map[string]string{
		"repo without owner":      `{id: r, match: {op: {id: ["github.*"]}, targets: {repo: ["` + secret + `"]}}, outcome: allow}`,
		"owner with a slash":      `{id: r, match: {targets: {owner: ["a/b"]}}, outcome: deny}`,
		"channel name, not an id": `{id: r, match: {connection: {connector: [slack]}, targets: {channel: ["#general"]}}, outcome: deny}`,
	} {
		_, err := documentNamed([]byte("version: 1\nrules: ["+rule+"]"), WithTargetCanon(connectorTargets))
		var pe *ParseError
		if !errors.As(err, &pe) || !strings.HasPrefix(pe.Path, "rules[0].match.targets.") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		canary.AssertAbsent(t, name, []byte(err.Error()))
		// Without canonicalisers the document is accepted.
		if _, err := documentNamed([]byte("version: 1\nrules: [" + rule + "]")); err != nil {
			t.Errorf("%s without canonicalisers: %v", name, err)
		}
	}
}

// The stored document keeps the author's spelling (and so its hash); compiling canonicalises.
func TestTargetCanonKeepsDocument(t *testing.T) {
	src := `{version: 1, rules: [{id: r, match: {targets: {repo: ["Acme/API"]}}, outcome: deny}]}`
	doc, p, err := parseNamed([]byte(src), WithTargetCanon(connectorTargets))
	if err != nil {
		t.Fatal(err)
	}
	if doc.Rules[0].Match.Targets["repo"][0] != "Acme/API" {
		t.Fatalf("document rewritten: %v", doc.Rules[0].Match.Targets)
	}
	_, plain, _ := parseNamed([]byte(src))
	if p.Hash() != plain.Hash() {
		t.Fatal("canonicalising changed the version hash")
	}
}

// Engine drafts use the engine's options.
func TestEngineDraftCanonicalises(t *testing.T) {
	e := NewEngine(nil, WithTargetCanon(connectorTargets))
	draft, _ := json.Marshal(string(byID([]byte(`{version: 1, connections: {github-org: {shortcut: read-only}}, rules: [{id: r, match: {targets: {repo: ["ACME/api"]}}, outcome: deny}]}`))))
	d := githubCall(t, github.IssueGet, `{"owner":"acme","name":"api","number":1}`)
	got := e.Decide(context.Background(), d, core.DecisionContext{Draft: draft})
	if got.Outcome != core.OutcomeDeny || got.Rules[0] != "r" {
		t.Fatalf("%+v", got)
	}
}

// Canonicalising never panics, and a canonical form canonicalises to itself.
func FuzzTargetCanon(f *testing.F) {
	for _, s := range []string{"Acme/API", "acme", "a/b/c", "", "C0123456", "..", "Ünïcode/x", "-x/y"} {
		f.Add("repo", s)
		f.Add("owner", s)
		f.Add("channel", s)
	}
	f.Fuzz(func(t *testing.T, field, v string) {
		out, err := connectorTargets.canonical(field, []string{v}, nil, nil)
		if err != nil {
			return
		}
		again, err := connectorTargets.canonical(field, out, nil, nil)
		if err != nil {
			t.Fatalf("canonical %q of %q refused: %v", out, v, err)
		}
		for _, x := range out {
			if !slices.Contains(again, x) {
				t.Fatalf("not idempotent: %q → %q → %q", v, out, again)
			}
		}
	})
}

// Literal matchesTarget values are compared as written, so one not in canonical form would never match: a deny
// written as matchesTarget('repo', ['Acme/API']) would fail open. It is refused at save with the form to write; the
// canonical spelling compiles and matches.
func TestMatchesTargetLiteralsAreCanonical(t *testing.T) {
	comment := githubCall(t, github.IssueCommentCreate, `{"owner":"acme","name":"api","number":7,"body":"hi"}`)
	rule := func(when string) string {
		return "version: 1\nrules:\n  - {id: base, match: {op: {kind: write}}, outcome: allow}\n" +
			"  - {id: r, match: {op: {id: [\"github.*\"]}}, when: \"" + when + "\", outcome: deny}\n"
	}
	secret := canary.GitHubPAT("cel-target")
	for name, when := range map[string]string{
		"mixed case":     "matchesTarget('repo', ['Acme/API'])",
		"one of two":     "matchesTarget('repo', ['acme/api', 'Acme/Web'])",
		"owner":          "matchesTarget('owner', ['ACME'])",
		"unmatchable":    "matchesTarget('repo', ['" + secret + "'])",
		"inside a logic": "op.kind == 'write' && !matchesTarget('repo', ['acme/web', 'Acme/API'])",
	} {
		_, err := documentNamed([]byte(rule(when)), WithTargetCanon(connectorTargets))
		var pe *ParseError
		if !errors.As(err, &pe) || pe.Path != "rules[1].when" {
			t.Errorf("%s: %v", name, err)
			continue
		}
		canary.AssertAbsent(t, name, []byte(err.Error()))
		if name == "mixed case" && !strings.Contains(err.Error(), `"acme/api"`) {
			t.Errorf("no canonical form suggested: %v", err)
		}
	}
	p := canonPolicy(t, rule("matchesTarget('repo', ['acme/api'])"))
	if got := decide(p, comment); got.Outcome != core.OutcomeDeny {
		t.Fatalf("the canonical spelling: %s %v", got.Outcome, got.Rules)
	}
	// A list that isn't only literals can't be checked: refused for a canonicalised field in any rule. In an allow,
	// a negated call over a value that never matches would fire for the very target it means to exclude.
	allow := func(when string) string { return strings.Replace(rule(when), "outcome: deny", "outcome: allow", 1) }
	for name, src := range map[string]string{
		"a variable":            rule("matchesTarget('repo', principal.roles)"),
		"an expression":         rule("matchesTarget('repo', ['acme/api', 'Acme/' + 'API'])"),
		"a negated allow":       allow("!matchesTarget('repo', principal.roles)"),
		"a negated allow, expr": allow("!matchesTarget('repo', ['acme/web', 'Acme/' + 'API'])"),
	} {
		_, err := documentNamed([]byte(src), WithTargetCanon(connectorTargets))
		var pe *ParseError
		if !errors.As(err, &pe) || pe.Path != "rules[1].when" || !strings.Contains(err.Error(), "string literals only") {
			t.Errorf("%s: %v", name, err)
		}
	}
	canonPolicy(t, rule("matchesTarget('project', ['Big'])"))
	canonPolicy(t, rule("matchesTarget('project', principal.roles)"))

	// The checks guard what an author writes. A stored version that fails them (a canonicaliser changed in an
	// upgrade) still loads, so the active policy doesn't silently deny everything; the finding is reported.
	var reported []error
	src := rule("matchesTarget('repo', ['Acme/API'])")
	if _, _, err := parseNamed([]byte(src), WithTargetCanon(connectorTargets), loading(func(err error) { reported = append(reported, err) })); err != nil {
		t.Fatalf("loading a stored version: %v", err)
	}
	var pe *ParseError
	if len(reported) != 1 || !errors.As(reported[0], &pe) || pe.Path != "rules[1].when" {
		t.Fatalf("reported: %v", reported)
	}
}
