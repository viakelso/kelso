package policy

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
)

func explicitOp(id, kind string) core.OpRef {
	return core.OpRef{ID: id, Version: 1, Kind: kind, Risk: 1, Effects: []string{}, Wire: "single", Explicit: true}
}

var githubOrg = core.ConnectionRef{ID: conID("github-org"), Label: "github-org", Connector: "github", Scope: "shared"}

func TestCoverage(t *testing.T) {
	for name, c := range map[string]struct {
		src    string
		op     core.OpRef
		status string
		rules  []string
		conds  []string // of the first rule
		reason string   // a part of the reason, when a check outside the rules refuses
	}{
		"a category's allow skips an explicit op": {
			src: "version: 1\nconnections:\n  github-org:\n    shortcut: trusted-writes\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageNeedsRule,
		},
		"an exact rule": {
			src: "version: 1\nconnections:\n  github-org:\n    shortcut: read-only\n    rules:\n      - { id: s, match: { op: { id: [github.search.code] } }, outcome: allow }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageCovered, rules: []string{"connections.github-org.s"},
		},
		"a glob counts": {
			src: "version: 1\nrules:\n  - { id: g, match: { op: { id: [github.search.*] } }, outcome: ask }\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.issues", "read"), status: core.CoverageCovered, rules: []string{"g"},
		},
		"a kind-only rule counts": {
			src: "version: 1\nrules:\n  - { id: reads, match: { op: { kind: [read] } }, outcome: allow }\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageCovered, rules: []string{"reads"},
		},
		"a rule for another connection doesn't": {
			src: "version: 1\nrules:\n  - { id: r, match: { connection: { label: [other] }, op: { kind: [read] } }, outcome: allow }\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageNeedsRule,
		},
		"a rule for one app is conditional": {
			src: "version: 1\nrules:\n  - { id: app, match: { op: { id: [github.search.code] }, principal: { app: [app_aaaaaaaaaaaaaaaaaaaaaaaaaa] } }, outcome: allow }\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageConditional, rules: []string{"app", "defaults.unmatched"}, conds: []string{"principal"},
		},
		"a condition is conditional": {
			src: "version: 1\nrules:\n  - id: w\n    match: { op: { id: [github.search.code] } }\n    when: 'principal.level == \"top\"'\n    outcome: allow\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageConditional, rules: []string{"w", "defaults.unmatched"}, conds: []string{"when"},
		},
		"a deny of every call refuses": {
			src: "version: 1\nrules:\n  - { id: no, match: { op: { id: [github.search.*] } }, outcome: deny }\n  - { id: yes, match: { op: { id: [github.search.code] } }, outcome: allow }\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageRefused, rules: []string{"no", "yes"},
		},
		"a category's ask applies to an explicit write": {
			src: "version: 1\nconnections:\n  github-org: { shortcut: approve-writes }\n",
			op:  explicitOp("github.repo.dispatch", "write"), status: core.CoverageCovered,
		},
		"a category's refusal is listed": {
			src: "version: 1\nconnections:\n  github-org:\n    shortcut: read-only\n    rules:\n      - { id: w, match: { op: { id: [github.repo.dispatch] } }, outcome: allow }\n",
			op:  explicitOp("github.repo.dispatch", "write"), status: core.CoverageRefused,
		},
		// Coverage must agree with Evaluate.
		"defaults.unmatched ask asks for an explicit op no rule names": {
			src: "version: 1\ndefaults:\n  unmatched: ask\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageCovered, rules: []string{"defaults.unmatched"},
		},
		"a conditional deny beside an unconditional allow": {
			src: "version: 1\nrules:\n  - { id: yes, match: { op: { id: [github.search.code] } }, outcome: allow }\n  - { id: agents, match: { op: { id: [github.search.code] }, principal: { kind: [agent] } }, outcome: deny }\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageConditional, rules: []string{"yes", "agents"},
		},
		"a connection without an entry": {
			src: "version: 1\nrules:\n  - { id: yes, match: { op: { id: [github.search.code] } }, outcome: allow }\nconnections:\n  other: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageRefused, reason: "no entry",
		},
		"an empty approver intersection": {
			src: "version: 1\nrules:\n  - { id: a, match: { op: { id: [github.search.code] } }, outcome: ask, approvers: { roles: [x] } }\n  - { id: b, match: { op: { id: [github.search.code] } }, outcome: ask, approvers: { roles: [y] } }\nconnections:\n  github-org: { shortcut: read-only }\n",
			op:  explicitOp("github.search.code", "read"), status: core.CoverageRefused, reason: "intersect to nobody",
		},
	} {
		t.Run(name, func(t *testing.T) {
			got := mustPolicyExact(t, c.src).Coverage(githubOrg, c.op)
			if !strings.Contains(got.Reason, c.reason) || (c.reason == "") != (got.Reason == "") {
				t.Errorf("reason %q, want %q", got.Reason, c.reason)
			}
			if got.Status != c.status {
				t.Errorf("status %s, want %s (%+v)", got.Status, c.status, got.Rules)
			}
			var ids []string
			for _, r := range got.Rules {
				if !r.Preset {
					ids = append(ids, byLabel(r.ID))
				}
			}
			if c.rules != nil && !slices.Equal(ids, c.rules) {
				t.Errorf("rules %v, want %v", ids, c.rules)
			}
			if c.conds != nil && (len(got.Rules) == 0 || !slices.Equal(got.Rules[0].Conditions, c.conds)) {
				t.Errorf("conditions %+v, want %v", got.Rules, c.conds)
			}
		})
	}
}

// Coverage agrees with the engine: an op covered for every call is decided by the rules it lists, and one that needs
// a rule is never allowed or asked, whoever calls.
func TestCoverageAgreesWithTheEngine(t *testing.T) {
	src := "version: 1\nrules:\n  - { id: reads, match: { op: { kind: [read] }, connection: { label: [github-org] } }, outcome: allow }\n" +
		"  - { id: app, match: { op: { id: [github.repo.*] }, principal: { app: [app_aaaaaaaaaaaaaaaaaaaaaaaaaa] } }, outcome: ask }\n" +
		"connections:\n  github-org: { shortcut: trusted-writes }\n"
	p := mustPolicyExact(t, src)
	for _, op := range []core.OpRef{explicitOp("github.search.code", "read"), explicitOp("github.repo.dispatch", "write"), explicitOp("github.gist.create", "write")} {
		cov := p.Coverage(githubOrg, op)
		for _, app := range []string{"", "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"} {
			o := op
			d := desc(func(d *core.Descriptor) { d.Op = &o; d.Principal.App = app })
			out := Evaluate(p, d, core.DecisionContext{}).Decision.Outcome
			switch cov.Status {
			case core.CoverageNeedsRule, core.CoverageRefused:
				if out != core.OutcomeDeny {
					t.Errorf("%s (%s) via %q: %s", op.ID, cov.Status, app, out)
				}
			case core.CoverageCovered:
				if out == core.OutcomeDeny {
					t.Errorf("%s covered but denied via %q", op.ID, app)
				}
			}
		}
	}
	if s := p.Coverage(githubOrg, explicitOp("github.repo.dispatch", "write")).Status; s != core.CoverageConditional {
		t.Errorf("the app's rule: %s", s)
	}
	if s := p.Coverage(githubOrg, explicitOp("github.gist.create", "write")).Status; s != core.CoverageNeedsRule {
		t.Errorf("no rule: %s", s)
	}
}

// A write on a connection whose ceiling is read-only is refused whatever the rules allow; a read isn't.
func TestCoverageReadOnlyConnection(t *testing.T) {
	p := mustPolicyExact(t, "version: 1\nrules:\n  - { id: yes, match: { op: { kind: [read, write] } }, outcome: allow }\nconnections:\n  github-org: { shortcut: read-only }\n")
	ro := githubOrg
	ro.Access = "read"
	if c := p.Coverage(ro, explicitOp("github.repo.dispatch", "write")); c.Status != core.CoverageRefused || !strings.Contains(c.Reason, "read-only") {
		t.Errorf("write: %+v", c)
	}
	if c := p.Coverage(ro, explicitOp("github.search.code", "read")); c.Status != core.CoverageCovered {
		t.Errorf("read: %+v", c)
	}
}

// Property: over generated policies (defaults.unmatched, the connection's entry and shortcut, workspace and connection
// rules by op id, glob or kind, with and without conditions, ask rules with or without approver roles x, y or both)
// and a read-only or read-write connection, coverage agrees with Evaluate for every caller the conditions can tell
// apart (agent or user, standard or top level): needs_rule and refused mean every call is denied, covered that none
// is, and conditional is only reported when a conditional rule can match. With one conditional rule, conditional
// also means some caller's call goes the other way than the unconditional rules alone decide: allowed or asked where
// they deny, denied where they don't (a deny, or approver sets that intersect to nobody). With several, coverage
// doesn't relate their conditions (an allow and a deny for the same callers), so it may say conditional where every
// call goes one way.
func TestCoverageAgreesWithEvaluate(t *testing.T) {
	ops := []core.OpRef{
		explicitOp("github.search.code", "read"), explicitOp("github.repo.dispatch", "write"),
		{ID: "github.issue.get", Version: 1, Kind: "read", Risk: 1, Effects: []string{}, Wire: "single"},
		{ID: "github.issue.comment.create", Version: 1, Kind: "write", Risk: 3, Effects: []string{"outward"}, Wire: "single"},
		{ID: "github.repo.delete", Version: 1, Kind: "write", Risk: 4, Effects: []string{"destructive"}, Wire: "single"},
	}
	matches := []string{
		"op: { id: [github.search.code] }", "op: { id: [github.repo.*] }", "op: { id: [github.*] }",
		"op: { kind: [read] }", "op: { kind: [write] }", "tier: [op]",
	}
	conds := []string{"", "", ", principal: { kind: [agent] }", ", principal: { kind: [user] }", "when"}
	rapid.Check(t, func(t *rapid.T) {
		var b strings.Builder
		b.WriteString("version: 1\ndefaults:\n  unmatched: " + rapid.SampledFrom([]string{"deny", "ask"}).Draw(t, "unmatched") + "\n")
		rule := func(i int, indent string) string {
			m := rapid.SampledFrom(matches).Draw(t, "match")
			c := rapid.SampledFrom(conds).Draw(t, "cond")
			when := ""
			if c == "when" {
				c, when = "", indent+"  when: 'principal.level == \"top\"'\n"
			}
			outcome := rapid.SampledFrom([]string{"allow", "ask", "deny"}).Draw(t, "outcome")
			approvers := ""
			if outcome == "ask" {
				if a := rapid.SampledFrom([]string{"", "[x]", "[y]", "[x, y]"}).Draw(t, "approvers"); a != "" {
					approvers = indent + "  approvers: { roles: " + a + " }\n"
				}
			}
			return fmt.Sprintf("%s- id: r%d\n%s  match: { %s%s }\n%s  outcome: %s\n%s%s", indent, i, indent, m, c, indent,
				outcome, approvers, when)
		}
		n := rapid.IntRange(0, 3).Draw(t, "workspace rules")
		if n > 0 {
			b.WriteString("rules:\n")
			for i := range n {
				b.WriteString(rule(i, "  "))
			}
		}
		label := rapid.SampledFrom([]string{"github-org", "github-org", "other"}).Draw(t, "entry")
		b.WriteString("connections:\n  " + label + ":\n    shortcut: " + rapid.SampledFrom([]string{"read-only", "approve-writes", "trusted-writes"}).Draw(t, "preset") + "\n")
		if m := rapid.IntRange(0, 3).Draw(t, "connection rules"); m > 0 {
			b.WriteString("    rules:\n")
			for i := range m {
				b.WriteString(rule(10+i, "      "))
			}
		}
		src := b.String()
		_, p, err := parseNamed([]byte(src))
		if err != nil {
			t.Fatalf("parse: %v\n%s", err, src)
		}
		con := githubOrg
		con.Access = rapid.SampledFrom([]string{"read", "read_write"}).Draw(t, "access")
		op := rapid.SampledFrom(ops).Draw(t, "op")
		cov := p.Coverage(con, op)
		var open, denied int
		for _, kind := range []string{"agent", "user"} {
			for _, level := range []core.Level{core.LevelStandard, core.LevelTop} {
				o := op
				d := desc(func(d *core.Descriptor) {
					d.Connection = con
					d.Op = &o
					d.Principal.Kind, d.Principal.Level = core.PrincipalKind(kind), level
					if kind == "user" {
						d.Principal.ID, d.Principal.Chain = owner, core.Chain{IDs: []core.PrincipalID{owner}}
					}
				})
				if Evaluate(p, d, core.DecisionContext{}).Decision.Outcome == core.OutcomeDeny {
					denied++
				} else {
					open++
				}
			}
		}
		// What the unconditional rules alone decide (defaults.unmatched is listed among them when none matches).
		conditional, baseDeny := 0, false
		for _, r := range cov.Rules {
			if len(r.Conditions) > 0 {
				conditional++
			} else if r.Outcome == core.OutcomeDeny {
				baseDeny = true
			}
		}
		switch cov.Status {
		case core.CoverageNeedsRule, core.CoverageRefused:
			if open > 0 {
				t.Fatalf("%s %+v but %d callers are allowed or asked\n%s", cov.Status, cov, open, src)
			}
		case core.CoverageCovered:
			if denied > 0 {
				t.Fatalf("covered %+v but %d callers are denied\n%s", cov, denied, src)
			}
		case core.CoverageConditional:
			if conditional == 0 {
				t.Fatalf("conditional without a conditional rule %+v\n%s", cov, src)
			}
			if conditional == 1 && (baseDeny && open == 0 || !baseDeny && denied == 0) {
				t.Fatalf("conditional %+v but no caller's call goes against the unconditional rules (%d open, %d denied)\n%s",
					cov, open, denied, src)
			}
		default:
			t.Fatalf("status %q", cov.Status)
		}
	})
}
