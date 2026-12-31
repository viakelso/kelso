package policy

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

const srcLint = `version: 1
connections:
  github-org:
    shortcut: approve-writes
    rules:
      - id: bots
        match: { principal: { kind: [app], app: [triage-bot] } }
        outcome: deny
`

// The store lints with the workspace's own apps: a name resolves to the id in its workspace only, and every finding has
// its source line. Create, Get, Active, Test and Check carry the findings; DraftRule adds a rule to the active source.
func TestStoreLint(t *testing.T) {
	e := newStoreEnv(t, nil)
	ctx := context.Background()
	if err := e.tx(ctx, e.ta, func(q *store.Queries) error {
		return q.AppInsert(ctx, store.AppInsertParams{WorkspaceID: string(e.ta), ID: string(appTriage), Name: "triage-bot",
			ClientID: string(appTriage), RedirectUris: []string{}, CreatedAt: testkit.Epoch})
	}); err != nil {
		t.Fatal(err)
	}
	check := func(what string, lint []core.PolicyLint, replacement string) {
		t.Helper()
		if len(lint) != 2 || lint[0].Code != LintNeverMatches || lint[1].Code != LintAppName {
			t.Fatalf("%s: lint = %+v", what, lint)
		}
		if lint[0].Line != 7 || lint[1].Line != 7 || byLabel(lint[0].Rule) != "connections.github-org.bots" {
			t.Errorf("%s: lines/rule = %+v", what, lint)
		}
		got := ""
		if lint[1].Fix != nil {
			got = lint[1].Fix.Replacement
		}
		if got != replacement {
			t.Errorf("%s: fix = %q, want %q", what, got, replacement)
		}
	}
	v, err := e.s.Create(ctx, e.ta, owner, srcLint)
	if err != nil {
		t.Fatal(err)
	}
	check("create", v.Lint, string(appTriage))
	if _, err := e.s.Activate(ctx, e.ta, v.Version, owner, "", true); err != nil {
		t.Fatal(err)
	}
	got, err := e.s.Get(ctx, e.ta, v.Version)
	if err != nil {
		t.Fatal(err)
	}
	check("get", got.Lint, string(appTriage))
	act, err := e.s.Active(ctx, e.ta)
	if err != nil {
		t.Fatal(err)
	}
	check("active", act.Lint, string(appTriage))
	res, err := e.s.Test(ctx, e.ta, core.PolicyTestRequest{Source: srcLint})
	if err != nil {
		t.Fatal(err)
	}
	check("test", res.Lint, string(appTriage))
	// Workspace b has no app of that name: no fix.
	c, err := e.s.Check(ctx, e.tb, srcLint, "")
	if err != nil || !c.Valid || c.Error != nil {
		t.Fatalf("check: %+v %v", c, err)
	}
	check("check in another workspace", c.Lint, "")

	// An invalid draft: the first problem with its line.
	c, err = e.s.Check(ctx, e.ta, strings.Replace(srcLint, "outcome: deny", "outcome: maybe", 1), "")
	if err != nil || c.Valid || c.Error == nil || c.Error.Path != "connections.github-org.rules[0].outcome" || c.Error.Line != 8 {
		t.Fatalf("invalid check: %+v %v", c.Error, err)
	}
	c, err = e.s.Check(ctx, e.ta, "version: 1\nrules: [\n", "")
	if err != nil || c.Valid || c.Error == nil || c.Error.Line == 0 {
		t.Fatalf("syntax error check: %+v %v", c.Error, err)
	}

	d, err := e.s.DraftRule(ctx, e.ta, core.PolicyRuleDraft{Connection: "github-org", Kind: DraftAllowOp, Op: "github.search.code", App: appTriage})
	if err != nil {
		t.Fatal(err)
	}
	if d.Rule != "allow-github.search.code-"+string(appTriage) || byLabel(d.Path) != "connections.github-org.rules[1]" || d.Line == 0 || len(d.Lint) != 2 {
		t.Fatalf("draft = %+v", d)
	}
	if _, err := e.s.DraftRule(ctx, e.tb, core.PolicyRuleDraft{Connection: "github-org", Kind: DraftReadOnly}); code(err) != problem.NotFound {
		t.Fatalf("draft without an active version: %v", err)
	}
	if _, err := e.s.DraftRule(ctx, e.ta, core.PolicyRuleDraft{Connection: "jira", Kind: DraftReadOnly}); code(err) != problem.InvalidInput {
		t.Fatalf("draft for an unknown connection: %v", err)
	}
}
