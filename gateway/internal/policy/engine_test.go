package policy

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

func TestOutcomeCombination(t *testing.T) {
	p := mustPolicy(t, `
version: 1
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
  - { id: writes-judge, match: { op: { kind: write } }, outcome: ask_judge }
  - { id: comments-ask, match: { op: { id: ["github.issue.comment.*"] } }, outcome: ask }
  - { id: deletes, match: { op: { id: ["*.delete"] } }, outcome: deny, reason: "no deletes" }
`)
	tests := []struct {
		name  string
		d     core.Descriptor
		want  core.Outcome
		rules []string
	}{
		{"read allowed", desc(), core.OutcomeAllow, []string{"reads"}},
		{"ask beats ask_judge", desc(write), core.OutcomeAsk, []string{"comments-ask"}},
		{"ask_judge falls back to ask", desc(op("github.label.add", "write", 2)), core.OutcomeAsk, []string{"writes-judge"}},
		{"deny beats all", desc(op("github.issue.comment.delete", "write", 2)), core.OutcomeDeny, []string{"deletes"}},
		{"unmatched denies", desc(op("github.issue.get", "unknown-kind", 1), func(d *core.Descriptor) { d.Op.ID = "x.y" }), core.OutcomeAsk, []string{"writes-judge"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := decide(p, tc.d)
			if got.Outcome != tc.want || !slices.Equal(got.Rules, tc.rules) {
				t.Fatalf("got %s %v, want %s %v (reasons %v)", got.Outcome, got.Rules, tc.want, tc.rules, got.Reasons)
			}
			if got.Outcome == core.OutcomeDeny && got.DenyCode != DenyPolicy {
				t.Fatalf("deny code %q", got.DenyCode)
			}
			if got.PolicyVersion != p.Hash() {
				t.Fatal("decision does not carry the policy hash")
			}
		})
	}
}

func TestUnmatchedDefault(t *testing.T) {
	deny := mustPolicy(t, "version: 1\n")
	d := decide(deny, desc())
	if d.Outcome != core.OutcomeDeny || !slices.Equal(d.Rules, []string{unmatchedRuleID}) {
		t.Fatalf("got %+v", d)
	}
	ask := mustPolicy(t, "version: 1\ndefaults: { unmatched: ask }\n")
	if d := decide(ask, desc()); d.Outcome != core.OutcomeAsk || d.ExpiresIn != DefaultExpires {
		t.Fatalf("got %+v", d)
	}
	x := Evaluate(ask, desc(), core.DecisionContext{})
	if x.Unmatched != "ask" || len(x.Matched) != 0 {
		t.Fatalf("explain: %+v", x)
	}
}

// Where on a list: an allow needs every element listed, a deny or ask holds for any.
func TestTargetsListRule(t *testing.T) {
	// Most restrictive wins, so the allow-list stands alone and anything it doesn't hold for is unmatched (deny).
	allow := mustPolicy(t, `
version: 1
rules:
  - { id: limit, match: { op: { kind: write }, targets: { labels: [bug, docs] } }, outcome: allow }
`)
	for _, tc := range []struct {
		vals []string
		want core.Outcome
	}{
		{[]string{"bug", "docs"}, core.OutcomeAllow},
		{[]string{"bug", "deploy"}, core.OutcomeDeny},
		{[]string{}, core.OutcomeDeny},
		{nil, core.OutcomeDeny},
	} {
		if got := decide(allow, desc(write, targets("labels", tc.vals...))).Outcome; got != tc.want {
			t.Errorf("allow-list %v: got %s want %s", tc.vals, got, tc.want)
		}
	}
	for _, o := range []string{"deny", "ask"} {
		p := mustPolicy(t, `
version: 1
rules:
  - { id: base, match: { op: { kind: write } }, outcome: allow }
  - { id: limit, match: { op: { kind: write }, targets: { labels: [deploy] } }, outcome: `+o+` }
`)
		if got := decide(p, desc(write, targets("labels", "bug", "deploy"))).Outcome; string(got) != o {
			t.Errorf("%s holds for any element: got %s", o, got)
		}
		if got := decide(p, desc(write, targets("labels", "bug"))).Outcome; got != core.OutcomeAllow {
			t.Errorf("%s on other elements: got %s", o, got)
		}
		// A missing or empty target field counts as all values: a restrictive rule holds.
		if got := decide(p, desc(write)).Outcome; string(got) != o {
			t.Errorf("%s with the field left out: got %s", o, got)
		}
		if got := decide(p, desc(write, targets("labels"))).Outcome; string(got) != o {
			t.Errorf("%s with an empty list: got %s", o, got)
		}
	}
	// A deny on a field nobody fills (a typo) holds: it never silently opens.
	typo := mustPolicy(t, `
version: 1
rules:
  - { id: base, match: { op: { kind: write } }, outcome: allow }
  - { id: limit, match: { op: { kind: write }, targets: { rep0: [x] } }, outcome: deny }
`)
	if got := decide(typo, desc(write, targets("repo", "a"))).Outcome; got != core.OutcomeDeny {
		t.Errorf("typo field: got %s", got)
	}
}

func TestArgsComparisons(t *testing.T) {
	p := mustPolicy(t, `
version: 1
defaults: { unmatched: ask }
rules:
  - id: small
    match: { op: { kind: write }, args: { amount: { lte: 100, gt: 0 }, currency: { in: [EUR, USD] } } }
    outcome: allow
  - id: protected
    match: { op: { kind: write }, args: { branch: { glob: "release/*" } } }
    outcome: deny
  - id: not-main
    match: { op: { kind: write }, args: { env: { ne: prod } } }
    outcome: ask_judge
`)
	tests := []struct {
		name string
		a    []any
		want core.Outcome
	}{
		{"all hold", []any{"amount", 50.0, "currency", "EUR", "branch", "dev", "env", "prod"}, core.OutcomeAllow},
		{"json number", []any{"amount", json.Number("99"), "currency", "USD", "branch", "dev", "env", "prod"}, core.OutcomeAllow},
		{"too large", []any{"amount", 500, "currency", "EUR", "branch", "dev", "env", "prod"}, core.OutcomeAsk},
		{"ne holds", []any{"amount", 500, "currency", "EUR", "branch", "dev", "env", "dev"}, core.OutcomeAsk},
		{"not in", []any{"amount", 5, "currency", "GBP", "branch", "dev", "env", "prod"}, core.OutcomeAsk},
		{"wrong type is not an allow", []any{"amount", "50", "currency", "EUR", "branch", "dev", "env", "prod"}, core.OutcomeAsk},
		{"missing amount is not an allow", []any{"currency", "EUR", "branch", "dev", "env", "prod"}, core.OutcomeAsk},
		{"deny on glob", []any{"amount", 1, "currency", "EUR", "branch", "release/1.0", "env", "prod"}, core.OutcomeDeny},
		{"deny holds on a missing field", []any{"amount", 1, "currency", "EUR", "env", "prod"}, core.OutcomeDeny},
		{"deny holds on a wrong type", []any{"amount", 1, "currency", "EUR", "branch", 7, "env", "prod"}, core.OutcomeDeny},
		{"deny on any list element", []any{"amount", 1, "currency", "EUR", "branch", []any{"dev", "release/2"}, "env", "prod"}, core.OutcomeDeny},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := decide(p, desc(write, args(tc.a...))); got.Outcome != tc.want {
				t.Fatalf("got %s %v", got.Outcome, got.Rules)
			}
		})
	}
	nested := mustPolicy(t, `
version: 1
rules:
  - { id: n, match: { args: { "pr.base": { eq: main } } }, outcome: allow }
`)
	if got := decide(nested, desc(args("pr", map[string]any{"base": "main"}))).Outcome; got != core.OutcomeAllow {
		t.Fatalf("nested arg: %s", got)
	}
}

func TestMatchers(t *testing.T) {
	p := mustPolicy(t, `
version: 1
rules:
  - id: m
    match:
      connection: { label: [github-org], connector: [github], scope: [shared], env: [prod] }
      tier: [op]
      action: [call]
      op: { id: ["github.issue.*"], kind: [write], risk: [2, 3], effects: [outward], flow: [public_sink] }
      principal: { kind: [agent], level: [standard], roles: [dev], app: [triage-bot] }
      session: { taint: [none] }
    outcome: allow
`)
	base := func(o ...func(*core.Descriptor)) core.Descriptor {
		all := []func(*core.Descriptor){write, flow("public_sink"), func(d *core.Descriptor) {
			d.Connection.Env = "prod"
			d.Principal.Roles = []string{"x", "dev"}
			d.Principal.App = "triage-bot"
		}}
		return desc(append(all, o...)...)
	}
	if got := decide(p, base()).Outcome; got != core.OutcomeAllow {
		t.Fatalf("all matchers: %s", got)
	}
	for name, o := range map[string]func(*core.Descriptor){
		"label":     conn("other"),
		"connector": func(d *core.Descriptor) { d.Connection.Connector = "slack" },
		"scope": func(d *core.Descriptor) {
			d.Connection.Scope = "personal"
			d.Connection.Owner = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"
		},
		"env":     func(d *core.Descriptor) { d.Connection.Env = "dev" },
		"tier":    func(d *core.Descriptor) { d.Tier = core.TierMCP; d.MCP = &core.MCPRef{Class: "write"} },
		"action":  func(d *core.Descriptor) { d.Action = core.ActionRelease },
		"op id":   func(d *core.Descriptor) { d.Op.ID = "github.pull.merge" },
		"kind":    func(d *core.Descriptor) { d.Op.Kind = "read" },
		"risk":    func(d *core.Descriptor) { d.Op.Risk = 1 },
		"effects": func(d *core.Descriptor) { d.Op.Effects = []string{"cost"} },
		"flow":    func(d *core.Descriptor) { d.Op.Flow = nil },
		"kind p":  func(d *core.Descriptor) { d.Principal.Kind = "app" },
		"level":   level(core.LevelReviewer),
		"roles":   func(d *core.Descriptor) { d.Principal.Roles = []string{"ops"} },
		"app":     func(d *core.Descriptor) { d.Principal.App = "" },
		"taint":   taint(core.TaintBase),
	} {
		if got := decide(p, base(o)); got.Outcome == core.OutcomeAllow {
			t.Errorf("%s: still allowed", name)
		}
	}
	// The matcher written with the connection's id.
	withID := mustPolicy(t, `{version: 1, rules: [{id: a, match: {connection: [`+string(conID("github-org"))+`]}, outcome: allow}]}`)
	if got := decide(withID, desc()).Outcome; got != core.OutcomeAllow {
		t.Fatalf("connection id: %s", got)
	}
}

func TestRawTierAndHTTPMatchers(t *testing.T) {
	p := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access, unknown: reads }
rules:
  - { id: no-raw-issues, match: { tier: [http], http: { methods: [get, HEAD], path: ["/repos/*/issues", "/user/**"] } }, outcome: deny }
`)
	for _, tc := range []struct {
		method, path string
		want         core.Outcome
		rule         string
	}{
		{"GET", "/repos/acme/issues", core.OutcomeDeny, "no-raw-issues"},
		{"get", "/user/a/b/c", core.OutcomeDeny, "no-raw-issues"},
		{"GET", "/repos/acme/x/issues", core.OutcomeAllow, "permissions.read"},  // '*' stays in its segment
		{"POST", "/repos/acme/issues", core.OutcomeDeny, "permissions.unknown"}, // unknown writes: reads only
	} {
		got := decide(p, desc(raw(tc.method, tc.path)))
		if got.Outcome != tc.want || got.Rules[0] != tc.rule {
			t.Errorf("%s %s: got %s %q %v", tc.method, tc.path, got.Outcome, got.DenyCode, got.Rules)
		}
	}
	// Floor: an unknown write the setting admits is at least ask, whatever allows it.
	withRaw := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access, unknown: reads_ask }
rules:
  - { id: raw-writes, match: { tier: [http], http: { methods: [POST] } }, outcome: allow }
`)
	got := decide(withRaw, desc(raw("POST", "/x")))
	if got.Outcome != core.OutcomeAsk || !got.Floor {
		t.Fatalf("unknown write: %+v", got)
	}
	// A broad rule opens no unknown request: the setting (deny by default) decides.
	broad := mustPolicy(t, `{version: 1, connections: {github-org: {}}, rules: [{id: everything, match: {}, outcome: allow}]}`)
	if got := decide(broad, desc(raw("DELETE", "/x"))); got.Outcome != core.OutcomeDeny || got.Rules[0] != "permissions.unknown" {
		t.Fatalf("broad rule on an unknown write: %+v", got)
	}
	// A raw request that matched an op route carries that op and is decided like it.
	routed := desc(raw("POST", "/repos/a/issues/1/comments"), write)
	if got := decide(broad, routed); got.Outcome != core.OutcomeAllow {
		t.Fatalf("routed raw: %+v", got)
	}
}

func TestFloor(t *testing.T) {
	allowAll := mustPolicy(t, `
version: 1
connections:
  github-org: { shortcut: trusted-writes, top_direct: [github.repo.delete] }
rules:
  - { id: everything, match: {}, outcome: allow }
`)
	del := op("github.repo.delete", "write", 2, "destructive")
	got := decide(allowAll, desc(del))
	if got.Outcome != core.OutcomeAsk || !got.Floor || !got.Approvers.HumanOnly || got.Approvers.Reviewers || got.Approvers.AllowSelf {
		t.Fatalf("critical op under allow-all: %+v", got)
	}
	// The relaxation: a top token on a top_direct op is allowed directly and marked for the audit entry.
	got = decide(allowAll, desc(del, level(core.LevelTop)))
	if got.Outcome != core.OutcomeAllow || !got.Relaxed {
		t.Fatalf("top relaxation: %+v", got)
	}
	// Not for standard or reviewer tokens, not for other ops, not on other connections.
	for name, d := range map[string]core.Descriptor{
		"standard":  desc(del),
		"reviewer":  desc(del, level(core.LevelReviewer)),
		"other op":  desc(op("github.repo.archive", "write", 3, "irreversible"), level(core.LevelTop)),
		"other con": desc(del, level(core.LevelTop), conn("github-other")),
	} {
		if got := decide(allowAll, d); got.Outcome == core.OutcomeAllow || got.Relaxed {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A deny stays a deny, also for a top token.
	denied := mustPolicy(t, `
version: 1
connections: { github-org: { top_direct: [github.repo.delete] } }
rules: [ { id: no-deletes, match: { op: { effects: [destructive] } }, outcome: deny } ]
`)
	if got := decide(denied, desc(del, level(core.LevelTop))); got.Outcome != core.OutcomeDeny || got.Relaxed {
		t.Fatalf("deny with top: %+v", got)
	}
	// A quorum rule is not relaxed: the human at the keyboard is one approver, not two.
	quorum := mustPolicy(t, `
version: 1
connections: { github-org: { shortcut: trusted-writes, top_direct: [github.repo.delete] } }
rules: [ { id: two, match: { op: { effects: [destructive] } }, outcome: ask, approvers: { roles: [admin], min: 2 } } ]
`)
	if got := decide(quorum, desc(del, level(core.LevelTop))); got.Outcome != core.OutcomeAsk || got.Relaxed || got.Approvers.Min != 2 {
		t.Fatalf("quorum with top: %+v", got)
	}
	// Detokenise and release are at least ask.
	for _, a := range []core.Action{core.ActionDetokenize, core.ActionRelease} {
		got := decide(allowAll, desc(func(d *core.Descriptor) { d.Action = a }))
		if got.Outcome != core.OutcomeAsk || !got.Floor {
			t.Errorf("%s: %+v", a, got)
		}
	}
	// A tool call needs its MCP part; a tool no pattern classified is an unknown write the unknown-requests setting
	// decides (deny by default), and a classified one follows its categories.
	noRef := func(d *core.Descriptor) { d.Tier = core.TierMCP; d.Op = &core.OpRef{ID: "x", Kind: "read", Risk: 1} }
	if got := decide(allowAll, desc(noRef)); got.Outcome != core.OutcomeDeny {
		t.Fatalf("tool call without its MCP part: %+v", got)
	}
	if got := decide(allowAll, desc(mcpUnknown)); got.Outcome != core.OutcomeDeny {
		t.Fatalf("unknown tool: %+v", got)
	}
	if got := decide(allowAll, desc(mcpTool("read"))); got.Outcome != core.OutcomeAllow {
		t.Fatalf("classified tool: %+v", got)
	}
}

func TestTaintGate(t *testing.T) {
	p := mustPolicy(t, `{version: 1, permissions: {shortcut: trusted-writes, steering: ask, unknown: reads_ask}, rules: [{id: everything, match: {}, outcome: allow}, {id: raw, match: {tier: [http]}, outcome: allow}]}`)
	sink := func(o ...func(*core.Descriptor)) core.Descriptor {
		return desc(append([]func(*core.Descriptor){op("slack.chat.post", "write", 3, "outward"), flow("public_sink")}, o...)...)
	}
	tests := []struct {
		name string
		d    core.Descriptor
		want core.Outcome
		code string
	}{
		{"none, sink", sink(), core.OutcomeAllow, ""},
		{"base, sink", sink(taint(core.TaintBase)), core.OutcomeAsk, ""},
		{"base, write", desc(write, taint(core.TaintBase)), core.OutcomeAllow, ""},
		{"high, write", desc(write, taint(core.TaintHigh)), core.OutcomeAsk, ""},
		{"high, sink", sink(taint(core.TaintHigh)), core.OutcomeAsk, ""},
		{"high, read", desc(taint(core.TaintHigh)), core.OutcomeAllow, ""},
		{"unknown taint is high", desc(write, taint("weird")), core.OutcomeAsk, ""},
		{"base, raw write", desc(raw("POST", "/x"), taint(core.TaintBase)), core.OutcomeDeny, DenyTaint},
		{"base, raw read", desc(raw("GET", "/x"), taint(core.TaintBase)), core.OutcomeAllow, ""},
	}
	for _, tc := range tests {
		got := decide(p, tc.d)
		if got.Outcome != tc.want || got.DenyCode != tc.code {
			t.Errorf("%s: got %s %q %v", tc.name, got.Outcome, got.DenyCode, got.Rules)
		}
		if got.Taint != effectiveTaint(tc.d.Session.Taint) {
			t.Errorf("%s: decision taint %q", tc.name, got.Taint)
		}
	}
}

func TestHardInvariants(t *testing.T) {
	p := mustPolicy(t, `{version: 1, permissions: {shortcut: trusted-writes, unknown: reads}, rules: [{id: everything, match: {}, outcome: allow}, {id: raw, match: {tier: [http]}, outcome: allow}]}`)
	tests := map[string]core.Descriptor{
		"read-only connection": desc(write, func(d *core.Descriptor) { d.Connection.Access = "read" }),
		"personal, other root": desc(func(d *core.Descriptor) {
			d.Connection.Scope, d.Connection.Owner = "personal", core.UserID(other)
		}),
		"personal, no owner": desc(func(d *core.Descriptor) { d.Connection.Scope = "personal" }),
		"unknown scope":      desc(func(d *core.Descriptor) { d.Connection.Scope = "" }),
		"unknown level":      desc(level("admin")),
		"deep chain": desc(func(d *core.Descriptor) {
			d.Principal.Chain.IDs = slices.Repeat([]core.PrincipalID{agent}, 9)
		}),
		"constraint ops":         desc(func(d *core.Descriptor) { d.Principal.Constraints.Ops = []string{"slack.*"} }),
		"constraint connections": desc(func(d *core.Descriptor) { d.Principal.Constraints.Connections = []string{"con_slack"} }),
		"constraint ops on raw":  desc(raw("GET", "/x"), func(d *core.Descriptor) { d.Principal.Constraints.Ops = []string{"*"} }),
	}
	for name, d := range tests {
		got := decide(p, d)
		if got.Outcome != core.OutcomeDeny || got.DenyCode != DenyPolicy || !strings.HasPrefix(got.Rules[0], "hard.") {
			t.Errorf("%s: %+v", name, got)
		}
	}
	ok := map[string]core.Descriptor{
		"personal, own root": desc(func(d *core.Descriptor) {
			d.Connection.Scope, d.Connection.Owner = "personal", core.UserID(owner)
		}),
		"read-only connection, read": desc(func(d *core.Descriptor) { d.Connection.Access = "read" }),
		"constraints match": desc(func(d *core.Descriptor) {
			d.Principal.Constraints.Ops = []string{"github.issue.*"}
			d.Principal.Constraints.Connections = []string{string(d.Connection.ID)}
		}),
		"web session (no level)": desc(level("")),
	}
	for name, d := range ok {
		if got := decide(p, d); got.Outcome != core.OutcomeAllow {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// Hard invariants also beat an approval and the top relaxation.
	x := Evaluate(p, desc(write, func(d *core.Descriptor) { d.Connection.Access = "read" }), core.DecisionContext{Approved: true})
	if x.Decision.Outcome != core.OutcomeDeny || len(x.Hard) != 1 {
		t.Fatalf("approved but read-only: %+v", x)
	}
}

func TestApprovers(t *testing.T) {
	p := mustPolicy(t, `
version: 1
rules:
  - { id: a, match: { op: { kind: write } }, outcome: ask, approvers: { roles: [approver, admin], reviewers: true, min: 1 }, expires: 2h }
  - { id: b, match: { op: { id: ["github.*"] } }, outcome: ask, approvers: { roles: [admin, sec], reviewers: true, min: 2 }, expires: 30m }
  - { id: c, match: { op: { id: ["github.pull.*"] } }, outcome: ask, approvers: { users: [usr_bbbbbbbbbbbbbbbbbbbbbbbbbb] } }
  - { id: d, match: { op: { kind: read } }, outcome: ask }
`)
	got := decide(p, desc(write))
	want := core.ApproverSpec{Roles: []string{"admin"}, Reviewers: true, Min: 2}
	if got.Outcome != core.OutcomeAsk || !equalSpec(got.Approvers, want) || got.ExpiresIn != 30*time.Minute {
		t.Fatalf("intersection: %+v", got)
	}
	// Roles and a user list intersect to nobody: deny, no_eligible_approver.
	got = decide(p, desc(op("github.pull.comment.create", "write", 2)))
	if got.Outcome != core.OutcomeDeny || got.DenyCode != DenyNoApprover {
		t.Fatalf("empty intersection: %+v", got)
	}
	// The default spec (none given) constrains nobody.
	got = decide(p, desc(op("slack.history.get", "read", 1)))
	if got.Outcome != core.OutcomeAsk || !equalSpec(got.Approvers, core.ApproverSpec{}) || got.ExpiresIn != DefaultExpires {
		t.Fatalf("default: %+v", got)
	}
}

func equalSpec(a, b core.ApproverSpec) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

func TestApprovedRedecision(t *testing.T) {
	p := mustPolicy(t, `{version: 1, rules: [{id: w, match: {op: {kind: write}}, outcome: ask}, {id: d, match: {op: {id: ["*.delete"]}}, outcome: deny}]}`)
	if got := Evaluate(p, desc(write), core.DecisionContext{Approved: true}).Decision; got.Outcome != core.OutcomeAllow {
		t.Fatalf("approved ask: %+v", got)
	}
	if got := Evaluate(p, desc(op("x.delete", "write", 2)), core.DecisionContext{Approved: true}).Decision; got.Outcome != core.OutcomeDeny {
		t.Fatalf("approved deny: %+v", got)
	}
	// A taint rise after the request still counts the approval for an ask, but an opaque write is refused.
	if got := Evaluate(p, desc(raw("POST", "/x"), taint(core.TaintBase)), core.DecisionContext{Approved: true}).Decision; got.Outcome != core.OutcomeDeny {
		t.Fatalf("approved raw write in tainted session: %+v", got)
	}
}

func TestCELConditions(t *testing.T) {
	p := mustPolicy(t, `
version: 1
rules:
  - { id: reads, match: { op: { kind: read } }, outcome: allow }
  - id: require-dpop-for-writes
    match: { op: { kind: write } }
    when: '!principal.dpop'
    outcome: deny
    reason: "writes need a sender-constrained token"
  - id: small-refunds
    match: { op: { id: [billing.refund.create] } }
    when: 'args.amount_micros <= 50000000 && now.getHours("Europe/Berlin") in [8, 9, 10, 11, 12, 13, 14, 15, 16, 17]'
    outcome: allow
  - { id: writes, match: { op: { kind: write } }, outcome: ask }
  - id: own-repos
    match: { op: { kind: write } }
    when: 'matchesTarget("repo", ["acme/api", "acme/web"]) && glob(op.id, "github.*")'
    outcome: allow
  - id: internal-ip
    match: { op: { id: [net.check] } }
    when: 'has(args.ip) && cidr("10.0.0.0/8").containsIP(ip(args.ip))'
    outcome: allow
`)
	dpop := func(d *core.Descriptor) { d.Principal.DPoP = true }
	refund := op("billing.refund.create", "write", 3, "money")
	tests := []struct {
		name string
		d    core.Descriptor
		want core.Outcome
	}{
		{"no dpop write denied", desc(write), core.OutcomeDeny},
		{"dpop write asks", desc(write, dpop, targets("repo", "acme/other")), core.OutcomeAsk},
		{"refund in hours, floor still asks", desc(refund, dpop, args("amount_micros", 100)), core.OutcomeAsk},
		{"read", desc(), core.OutcomeAllow},
		{"ip in range", desc(op("net.check", "read", 1), args("ip", "10.1.2.3")), core.OutcomeAllow},
	}
	for _, tc := range tests {
		got := decide(p, tc.d)
		if got.Outcome != tc.want {
			t.Errorf("%s: got %s %v", tc.name, got.Outcome, got.Rules)
		}
	}
	x := Evaluate(p, desc(refund, dpop, args("amount_micros", 100)), core.DecisionContext{})
	if !slices.ContainsFunc(x.Matched, func(r core.RuleExplanation) bool { return r.ID == "small-refunds" }) {
		t.Fatalf("small-refunds should match at 10:30 Berlin: %+v", x.Matched)
	}
	// At 22:00 Berlin the time condition fails.
	late := desc(refund, dpop, args("amount_micros", 100), func(d *core.Descriptor) { d.Now = d.Now.Add(11 * time.Hour) })
	x = Evaluate(p, late, core.DecisionContext{})
	if slices.ContainsFunc(x.Matched, func(r core.RuleExplanation) bool { return r.ID == "small-refunds" }) {
		t.Fatal("small-refunds matched outside hours")
	}
}

// A `when` that fails at runtime fails closed: a restrictive rule counts as matched, an allow does not.
func TestCELFailsClosed(t *testing.T) {
	p := mustPolicy(t, `
version: 1
rules:
  - { id: base, match: {}, outcome: allow }
  - { id: deny-big, match: { op: { id: [github.issue.get] } }, when: 'args.amount > 100', outcome: deny }
`)
	if got := decide(p, desc()); got.Outcome != core.OutcomeDeny {
		t.Fatalf("missing args key on a deny: %+v", got)
	}
	if got := decide(p, desc(args("amount", 5))); got.Outcome != core.OutcomeAllow {
		t.Fatalf("present: %+v", got)
	}
	q := mustPolicy(t, `
version: 1
rules:
  - { id: allow-small, match: { op: { id: [github.issue.get] } }, when: 'args.amount < 100', outcome: allow }
`)
	if got := decide(q, desc()); got.Outcome != core.OutcomeDeny {
		t.Fatalf("missing args key on an allow: %+v", got)
	}
	// has() guards make the unscoped form explicit.
	g := mustPolicy(t, `{version: 1, rules: [{id: a, match: {}, when: 'has(args.amount) && args.amount < 100', outcome: allow}]}`)
	if got := decide(g, desc(args("amount", 1))); got.Outcome != core.OutcomeAllow {
		t.Fatalf("guarded: %+v", got)
	}
}

func TestCELCostLimits(t *testing.T) {
	// Over the per-expression budget: a quadratic comprehension over a large list.
	heavy := `args.xs.all(a, args.xs.all(b, a + b >= 0))`
	big := make([]any, 400)
	for i := range big {
		big[i] = int64(i)
	}
	p := mustPolicy(t, `
version: 1
rules:
  - { id: base, match: {}, outcome: allow }
  - { id: heavy-deny, match: {}, when: 'has(args.xs) && `+heavy+` && false', outcome: deny }
`)
	if got := decide(p, desc(args("xs", big))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("over budget deny must count as matched: %+v", got)
	}
	q := mustPolicy(t, `{version: 1, rules: [{id: heavy-allow, match: {}, when: 'has(args.xs) && `+heavy+`', outcome: allow}]}`)
	if got := decide(q, desc(args("xs", big))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("over budget allow must not match: %+v", got)
	}
	// The per-decision budget: many cheap-but-not-free expressions exhaust it, and the rest fail closed.
	var b strings.Builder
	b.WriteString("version: 1\nrules:\n  - { id: base, match: {}, outcome: allow }\n")
	mid := `has(args.xs) && args.xs.all(a, a >= 0)`
	small := make([]any, 900)
	for i := range small {
		small[i] = int64(i)
	}
	for i := range 40 {
		b.WriteString("  - { id: r" + strconv.Itoa(i) + ", match: {}, when: '" + mid + " && false', outcome: deny }\n")
	}
	many := mustPolicy(t, b.String())
	if got := decide(many, desc(args("xs", small))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("decision budget exhausted must fail closed: %+v", got)
	}
}

func TestDescriptorNotChanged(t *testing.T) {
	p := mustPolicy(t, `{version: 1, rules: [{id: a, match: {}, outcome: allow}]}`)
	d := desc(op("x.y", "bogus", 9))
	before, _ := json.Marshal(d)
	_ = decide(p, d)
	after, _ := json.Marshal(d)
	if string(before) != string(after) {
		t.Fatal("Evaluate modified the caller's descriptor")
	}
	// A bogus kind or risk is the worst case of itself: a write of risk 4.
	got := Evaluate(mustPolicy(t, `{version: 1, rules: [{id: a, match: {op: {kind: read}}, outcome: allow}]}`), d, core.DecisionContext{})
	if got.Decision.Outcome != core.OutcomeDeny {
		t.Fatalf("bogus kind treated as read: %+v", got.Decision)
	}
	// An op-tier descriptor without an op can't be decided.
	if got := decide(p, desc(func(d *core.Descriptor) { d.Op = nil })); got.Outcome != core.OutcomeDeny {
		t.Fatalf("no op: %+v", got)
	}
	if got := decide(p, desc(func(d *core.Descriptor) { d.Tier = "ftp" })); got.Outcome != core.OutcomeDeny {
		t.Fatalf("unknown tier: %+v", got)
	}
}

func TestEngine(t *testing.T) {
	ctx := context.Background()
	src := NewStaticSource()
	e := NewEngine(src)
	// No policy: deny, never an error.
	if got := e.Decide(ctx, desc(), core.DecisionContext{}); got.Outcome != core.OutcomeDeny || got.DenyCode != DenyPolicy {
		t.Fatalf("no policy: %+v", got)
	}
	if _, err := e.Explain(ctx, desc(), core.DecisionContext{}); err == nil {
		t.Fatal("explain without a policy must fail")
	}
	old := mustPolicy(t, `{version: 1, rules: [{id: a, match: {}, outcome: ask}]}`)
	src.Set(wspA, old)
	cur := mustPolicy(t, `{version: 1, rules: [{id: a, match: {}, outcome: allow}]}`)
	src.Set(wspA, cur)
	if got := e.Decide(ctx, desc(), core.DecisionContext{}); got.Outcome != core.OutcomeAllow {
		t.Fatalf("active: %+v", got)
	}
	if got := e.Decide(ctx, desc(), core.DecisionContext{PolicyVersion: old.Hash()}); got.Outcome != core.OutcomeAsk {
		t.Fatalf("pinned: %+v", got)
	}
	if got := e.Decide(ctx, desc(), core.DecisionContext{PolicyVersion: [32]byte{1}}); got.Outcome != core.OutcomeDeny {
		t.Fatalf("unknown pin: %+v", got)
	}
	// Drafts: a JSON document, or a JSON string with the YAML source.
	draftYAML, _ := json.Marshal("version: 1\nrules: [{id: d, match: {}, outcome: deny}]\n")
	for _, draft := range []json.RawMessage{draftYAML, json.RawMessage(`{"version":1,"rules":[{"id":"d","match":{},"outcome":"deny"}]}`)} {
		x, err := e.Explain(ctx, desc(), core.DecisionContext{Draft: draft})
		if err != nil || x.Decision.Outcome != core.OutcomeDeny || x.Decision.Rules[0] != "d" {
			t.Fatalf("draft: %+v %v", x, err)
		}
	}
	if _, err := e.Explain(ctx, desc(), core.DecisionContext{Draft: json.RawMessage(`"version: 2"`)}); err == nil {
		t.Fatal("invalid draft must fail")
	}
	if got := e.Decide(ctx, desc(), core.DecisionContext{Draft: json.RawMessage(`"version: 2"`)}); got.Outcome != core.OutcomeDeny {
		t.Fatalf("invalid draft decides deny: %+v", got)
	}
}

func BenchmarkDecide1000Rules(b *testing.B) {
	var sb strings.Builder
	sb.WriteString("version: 1\nconnections:\n  github-org: { shortcut: approve-writes }\nrules:\n")
	for i := range 1000 {
		n := strconv.Itoa(i % 100)
		switch i % 4 {
		case 0:
			sb.WriteString("  - { id: r" + n + "-" + strconv.Itoa(i/100) + "a, match: { op: { id: [\"svc" + n + ".*\"] } }, outcome: allow }\n")
		case 1:
			sb.WriteString("  - { id: r" + n + "-" + strconv.Itoa(i/100) + "b, match: { connection: [c" + n + "], op: { kind: write } }, outcome: ask }\n")
		case 2:
			sb.WriteString("  - { id: r" + n + "-" + strconv.Itoa(i/100) + "c, match: { targets: { repo: [acme/r" + n + "] } }, outcome: deny }\n")
		default:
			sb.WriteString("  - { id: r" + n + "-" + strconv.Itoa(i/100) + "d, match: { op: { id: [\"svc" + n + ".x\"] } }, when: 'principal.dpop && args.n < 5', outcome: allow }\n")
		}
	}
	p := mustPolicy(b, sb.String())
	d := desc(write, targets("repo", "acme/api"))
	b.ResetTimer()
	for b.Loop() {
		_ = Evaluate(p, d, core.DecisionContext{})
	}
}
