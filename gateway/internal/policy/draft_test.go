package policy

import (
	"errors"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

const draftBase = `version: 1
# the workspace's policy
connections:
  github-org:
    shortcut: approve-writes # writes ask
    rules:
      - { id: allow-github.search.code, match: { op: { id: [github.other] } }, outcome: allow }
  slack:
    shortcut: read-only
rules:
  - id: reads
    match: { op: { kind: [read] } }
    outcome: allow
`

func TestAddRule(t *testing.T) {
	cases := []struct {
		name    string
		d       RuleDraft
		id      string
		path    string
		outcome core.Outcome
	}{
		{"allow an explicit op, id taken", RuleDraft{Connection: "github-org", Kind: DraftAllowOp, Op: "github.search.code"},
			"allow-github.search.code-2", "connections.github-org.rules[1]", core.OutcomeAllow},
		{"allow for an app", RuleDraft{Connection: "github-org", Kind: DraftAllowOp, Op: "github.search.code", App: appTriage},
			"allow-github.search.code-" + string(appTriage), "connections.github-org.rules[1]", core.OutcomeAllow},
		{"read-only, no rules yet", RuleDraft{Connection: "slack", Kind: DraftReadOnly, App: appTriage},
			"read-only-" + string(appTriage), "connections.slack.rules[0]", core.OutcomeDeny},
		{"ask for writes", RuleDraft{Connection: "slack", Kind: DraftAskWrites}, "ask-writes", "connections.slack.rules[0]", core.OutcomeAsk},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := addRuleNamed([]byte(draftBase), c.d)
			if err != nil {
				t.Fatal(err)
			}
			if got.RuleID != c.id || got.Path != c.path {
				t.Fatalf("rule %q at %s, want %q at %s", got.RuleID, got.Path, c.id, c.path)
			}
			for _, keep := range []string{"# the workspace's policy", "# writes ask", "id: reads"} {
				if !strings.Contains(got.Source, keep) {
					t.Errorf("the new source lost %q:\n%s", keep, got.Source)
				}
			}
			doc, err := documentNamed([]byte(got.Source))
			if err != nil {
				t.Fatalf("the new source doesn't parse: %v\n%s", err, got.Source)
			}
			rules := doc.Connections[string(conID(c.d.Connection))].Rules
			r := rules[len(rules)-1]
			if r.ID != c.id || r.Outcome != c.outcome {
				t.Fatalf("rule = %+v", r)
			}
			if c.d.App != "" && (r.Match.Principal == nil || len(r.Match.Principal.App) != 1 || r.Match.Principal.App[0] != string(c.d.App)) {
				t.Errorf("rule doesn't name the app: %+v", r.Match.Principal)
			}
			if c.d.Kind == DraftAllowOp && (r.Match.Op == nil || len(r.Match.Op.ID) != 1 || r.Match.Op.ID[0] != c.d.Op || len(r.Match.Tier) != 1) {
				t.Errorf("allow is not narrow: %+v", r.Match)
			}
			if fs, _ := Lint(doc, testApps); len(fs) != 0 {
				t.Errorf("a drafted rule has lint findings: %+v", fs)
			}
			if line := got.Line; line == 0 || !strings.Contains(strings.Split(got.Source, "\n")[line-1], c.id) {
				t.Errorf("line %d is not the rule's:\n%s", line, got.Source)
			}
		})
	}
}

// The draft allows exactly the op it names: an explicit op of the connection runs, its other ops keep the shortcut
// (which allows no explicit op).
func TestAddRuleAllowsOnlyThatOp(t *testing.T) {
	base := "version: 1\nconnections:\n  github-org:\n    shortcut: trusted-writes\n"
	got, err := addRuleNamed([]byte(base), RuleDraft{Connection: "github-org", Kind: DraftAllowOp, Op: "github.search.code", App: appTriage})
	if err != nil {
		t.Fatal(err)
	}
	p := mustPolicyExact(t, got.Source)
	call := func(op string, app core.AppID) core.Outcome {
		d := desc(func(d *core.Descriptor) {
			d.Op = &core.OpRef{ID: op, Version: 1, Kind: "read", Risk: 1, Effects: []string{}, Wire: "single", Explicit: true}
			d.Principal.App = string(app)
		})
		return Evaluate(p, d, core.DecisionContext{}).Decision.Outcome
	}
	if o := call("github.search.code", appTriage); o != core.OutcomeAllow {
		t.Errorf("the drafted op through the app: %s, want allow", o)
	}
	if o := call("github.search.code", ""); o == core.OutcomeAllow {
		t.Error("the drafted op without the app is allowed")
	}
	if o := call("github.search.commits", appTriage); o == core.OutcomeAllow {
		t.Error("another explicit op is allowed")
	}
}

func TestAddRuleRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		src string
		d   RuleDraft
	}{
		"unknown connection": {draftBase, RuleDraft{Connection: "jira", Kind: DraftAskWrites}},
		"glob op":            {draftBase, RuleDraft{Connection: "slack", Kind: DraftAllowOp, Op: "slack.*"}},
		"no op":              {draftBase, RuleDraft{Connection: "slack", Kind: DraftAllowOp}},
		"app name":           {draftBase, RuleDraft{Connection: "slack", Kind: DraftReadOnly, App: "triage-bot"}},
		"unknown kind":       {draftBase, RuleDraft{Connection: "slack", Kind: "allow_all"}},
		"invalid source":     {"version: [", RuleDraft{Connection: "slack", Kind: DraftReadOnly}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := addRuleNamed([]byte(c.src), c.d)
			var pe *ParseError
			if !errors.As(err, &pe) {
				t.Fatalf("err = %v, want a ParseError", err)
			}
		})
	}
}

func TestUniqueRuleID(t *testing.T) {
	long := strings.Repeat("a", 80)
	existing := []Rule{{ID: long[:64]}}
	if got := uniqueRuleID(long, existing); got != long[:62]+"-2" {
		t.Errorf("long id = %q", got)
	}
	if got := uniqueRuleID("allow-a b/c", nil); got != "allow-a-b-c" {
		t.Errorf("id = %q", got)
	}
	if got := uniqueRuleID("-", nil); got != "rule" {
		t.Errorf("id = %q", got)
	}
}

// A generated version's source is canonical JSON; the draft comes back as block YAML.
func TestAddRuleToJSONSource(t *testing.T) {
	src := `{"version":1,"defaults":{"unmatched":"deny"},"connections":{"slack":{"shortcut":"read-only"}}}`
	got, err := addRuleNamed([]byte(src), RuleDraft{Connection: "slack", Kind: DraftAskWrites})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got.Source, "\"") || !strings.Contains(got.Source, "\n  slack:\n    shortcut: read-only\n") {
		t.Fatalf("source is not block YAML:\n%s", got.Source)
	}
	if _, err := documentNamed([]byte(got.Source)); err != nil {
		t.Fatal(err)
	}
}

// A draft never reaches past its connection: a rules list another connection aliases, an aliased or anchored entry
// and a merged one (<<) are refused, so the rule is added in the editor, where the sharing is visible.
func TestAddRuleRefusesSharedYAML(t *testing.T) {
	for name, src := range map[string]string{
		"an anchored rules list": "version: 1\nconnections:\n  a:\n    shortcut: read-only\n    rules: &shared\n      - { id: x, match: { op: { id: [o.x] } }, outcome: deny }\n" +
			"  b:\n    shortcut: read-only\n    rules: *shared\n",
		"an aliased rules list": "version: 1\nconnections:\n  b:\n    shortcut: read-only\n    rules: &shared []\n  a:\n    shortcut: read-only\n    rules: *shared\n",
		"a merged entry":        "version: 1\nconnections:\n  base: &d\n    shortcut: read-only\n    rules:\n      - { id: no, match: { op: { kind: [write] } }, outcome: deny }\n  a:\n    <<: *d\n",
		"an anchored entry":     "version: 1\nconnections:\n  a: &e\n    shortcut: read-only\n  b: *e\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := addRuleNamed([]byte(src), RuleDraft{Connection: "a", Kind: DraftAllowOp, Op: "o.y"})
			var pe *ParseError
			if !errors.As(err, &pe) || !strings.Contains(pe.Msg, "anchors") {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// addRuleNamed is AddRule for a source and a draft with names; what it returns has names.
func addRuleNamed(src []byte, d RuleDraft) (DraftedRule, error) {
	d.Connection = string(conID(d.Connection))
	got, err := AddRule(byID(src), d)
	got.Source, got.Path = byLabel(got.Source), byLabel(got.Path)
	return got, err
}
