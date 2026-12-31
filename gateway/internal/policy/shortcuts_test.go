package policy

import (
	"slices"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
)

// The shortcut table of 30 Shortcuts.
func TestShortcutTable(t *testing.T) {
	reads := desc()
	w2 := desc(op("github.issue.label.add", "write", 2))
	w3 := desc(op("github.issue.comment.create", "write", 3, "outward"))
	w4 := desc(op("github.pull.merge", "write", 4, "irreversible"))
	crit2 := desc(op("github.branch.delete", "write", 2, "destructive"))
	type row struct {
		reads, w2, w3, w4 core.Outcome
		reviewers         bool // write and outward asks may be decided by reviewers
	}
	allow, ask, deny := core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny
	want := map[string]row{
		ShortcutReadOnly:         {allow, deny, deny, deny, false},
		ShortcutApproveWrites:    {allow, ask, ask, ask, false},
		ShortcutTrustedWrites:    {allow, allow, ask, ask, false},
		ShortcutReviewerAssisted: {allow, ask, ask, ask, true},
		ShortcutFullAccess:       {allow, allow, allow, allow, false},
	}
	for preset, w := range want {
		p := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: "+preset+" } }\n")
		got := row{decide(p, reads).Outcome, decide(p, w2).Outcome, decide(p, w3).Outcome, decide(p, w4).Outcome,
			decide(p, w2).Approvers.Reviewers && decide(p, w3).Approvers.Reviewers}
		if got != w {
			t.Errorf("%s: got %+v want %+v", preset, got, w)
		}
		// Risk 4 and high-risk ops: a human, never reviewers.
		for _, d := range []core.Descriptor{w4, crit2} {
			if dec := decide(p, d); dec.Outcome == ask && (!dec.Approvers.HumanOnly || dec.Approvers.Reviewers) {
				t.Errorf("%s %s: %+v", preset, d.Op.ID, dec.Approvers)
			}
		}
		// A high-risk op of low risk follows high_risk, not its risk.
		if dec := decide(p, crit2); dec.Outcome != w.w4 || (dec.Outcome == ask && !dec.Approvers.HumanOnly) {
			t.Errorf("%s high-risk: %+v", preset, dec)
		}
		// Full access alone opens the raw tier.
		rawRead := deny
		if preset == ShortcutFullAccess {
			rawRead = allow
		}
		if dec := decide(p, desc(raw("GET", "/user"))); dec.Outcome != rawRead {
			t.Errorf("%s raw: %+v", preset, dec)
		}
	}
}

// explain golden files for the shortcuts: what `kelso policy explain` shows.
func TestExplainGoldenShortcuts(t *testing.T) {
	cases := []struct {
		name string
		d    core.Descriptor
		dc   core.DecisionContext
	}{
		{"read", desc(), core.DecisionContext{}},
		{"write-risk2", desc(op("github.issue.label.add", "write", 2)), core.DecisionContext{}},
		{"write-risk3-outward", desc(op("github.issue.comment.create", "write", 3, "outward"), flow("public_sink")), core.DecisionContext{}},
		{"write-risk4", desc(op("github.pull.merge", "write", 4, "irreversible")), core.DecisionContext{}},
		{"critical-risk2", desc(op("github.branch.delete", "write", 2, "destructive")), core.DecisionContext{}},
		{"critical-top", desc(op("github.branch.delete", "write", 2, "destructive"), level(core.LevelTop)), core.DecisionContext{}},
		{"tainted-sink", desc(op("github.issue.comment.create", "write", 3, "outward"), flow("public_sink"), taint(core.TaintBase)), core.DecisionContext{}},
		{"raw-read", desc(raw("GET", "/user")), core.DecisionContext{}},
		{"approved-write", desc(op("github.issue.label.add", "write", 2)), core.DecisionContext{Approved: true}},
	}
	for _, preset := range Shortcuts {
		p := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: "+preset+", top_direct: [github.branch.delete] } }\n")
		out := map[string]core.Explanation{}
		for _, c := range cases {
			out[c.name] = Evaluate(p, c.d, c.dc)
		}
		testkit.GoldenJSON(t, "explain-"+preset, jsonNamed(t, out))
	}
}

// TestShortcutsSkipExplicitOps: under every shortcut but full access (TestFullAccessWritesOutItsReach) a category's allow
// doesn't reach an op the manifest marks explicit; it falls to defaults.unmatched until a rule of the admin's names it, and
// that rule allows it.
func TestShortcutsSkipExplicitOps(t *testing.T) {
	explicit := func(d *core.Descriptor) { d.Op.Explicit = true }
	search := desc(op("github.search.issues", "read", 1), explicit)
	for _, preset := range Shortcuts {
		if preset == ShortcutFullAccess {
			continue
		}
		p := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: "+preset+" } }\n")
		if dec := decide(p, search); dec.Outcome != core.OutcomeDeny || len(dec.Rules) != 1 || dec.Rules[0] != "defaults.unmatched" {
			t.Errorf("%s: %+v", preset, dec)
		}
		if dec := decide(p, desc()); dec.Outcome != core.OutcomeAllow {
			t.Errorf("%s: other reads %+v", preset, dec)
		}
		if dec := decide(p, search); !slices.Contains(dec.Reasons, "this action reaches further than its category suggests, so the category's allow doesn't reach it: its own setting, a rule or marked: follow does") {
			t.Errorf("%s: reasons %v", preset, dec.Reasons)
		}
		p = mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: "+preset+
			", rules: [{id: search, match: {op: {id: [github.search.issues]}}, outcome: allow}] } }\n")
		if dec := decide(p, search); dec.Outcome != core.OutcomeAllow {
			t.Errorf("%s with a rule: %+v", preset, dec)
		}
	}
}

// TestShortcutsStayStrictForExplicitOps: a category's deny and ask still reach an explicit op, so an admin's broad
// allow doesn't get past them: under read-only an explicit write stays denied, under approve-writes it is asked.
func TestShortcutsStayStrictForExplicitOps(t *testing.T) {
	explicit := func(d *core.Descriptor) { d.Op.Explicit = true }
	w := desc(op("github.example.update", "write", 2), explicit)
	for preset, want := range map[string]core.Outcome{
		ShortcutReadOnly: core.OutcomeDeny, ShortcutApproveWrites: core.OutcomeAsk, ShortcutReviewerAssisted: core.OutcomeAsk,
		ShortcutTrustedWrites: core.OutcomeAllow, // its write allow doesn't reach it; the admin's allow decides
		ShortcutFullAccess:    core.OutcomeAllow, // its write allow does
	} {
		p := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: "+preset+
			", rules: [{id: all, match: {op: {id: [\"github.*\"]}}, outcome: allow}] } }\n")
		dec := decide(p, w)
		if dec.Outcome != want {
			t.Errorf("%s: %+v", preset, dec)
		}
		if preset == ShortcutTrustedWrites && (len(dec.Rules) != 1 || dec.Rules[0] != "connections.github-org.all") {
			t.Errorf("%s: allowed by %v, want the admin's rule alone", preset, dec.Rules)
		}
	}
}
