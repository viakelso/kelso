package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

var (
	labelW     = op("github.issue.label.add", "write", 2)
	commentW   = op("github.issue.comment.create", "write", 3, "outward")
	deleteW    = op("github.issue.delete", "write", 2, "destructive")
	sendDelete = op("mail.thread.send_and_delete", "write", 3, "outward", "irreversible")
)

// mcpTool is a vendor tool a pattern classified, on its pinned definition (31 Custom MCP servers).
func mcpTool(kind string) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		risk := 2
		if kind == manifest.KindRead {
			risk = 1
		}
		d.Tier = core.TierMCP
		d.MCP = &core.MCPRef{Server: "s", Tool: "t", Class: kind}
		d.Op = &core.OpRef{ID: "s.mcp." + kind, Kind: kind, Risk: risk, Effects: []string{}, ClassifiedBy: manifest.ByPattern}
	}
}

// mcpUnknown is a tool no pattern classified, or one the owner hasn't pinned: an unknown write.
func mcpUnknown(d *core.Descriptor) {
	d.Tier = core.TierMCP
	d.MCP = &core.MCPRef{Server: "s", Tool: "t"}
	d.Op = &core.OpRef{ID: "mcp.tool", Kind: manifest.KindWrite, ClassifiedBy: manifest.ByDefault}
}

// A document without a permissions section gets the default shortcut written out; shortcuts are expanded and never
// stored, so a shortcut and its values hash the same.
func TestPermissionsWrittenOut(t *testing.T) {
	doc, err := documentNamed([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := shortcutPermissions(DefaultShortcut)
	if p := doc.Permissions; p == nil || p.CategoryPermissions != want || p.HighRiskTouch != HighRiskTouchEach || p.Shortcut != "" {
		t.Fatalf("default: %+v", doc.Permissions)
	}
	a, err := documentNamed([]byte("version: 1\nconnections: {gh: {shortcut: reviewer-assisted}}\npermissions: {shortcut: approve-writes}\n"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := documentNamed([]byte(`version: 1
connections: {gh: {}}
permissions:
  read: allow
  write: ask
  outward: ask
  high_risk: ask
  high_risk_touch: each
  confirm_by: {write: [person]}
  services:
    gh: {read: allow, write: ask, outward: ask, high_risk: ask, confirm_by: {write: [reviewer, person], outward: [person, reviewer]},
      marked: own_choice, unknown: deny, tool_definitions: pinned, sensitive: hold}
`))
	if err != nil {
		t.Fatal(err)
	}
	ha, _ := a.Hash()
	hb, _ := b.Hash()
	if ha != hb {
		ca, _ := a.Canonical()
		cb, _ := b.Canonical()
		t.Fatalf("a shortcut and its values hash differently:\n%s\n%s", ca, cb)
	}
	if c, _ := a.Canonical(); strings.Contains(string(c), "shortcut") {
		t.Fatalf("a shortcut was stored: %s", c)
	}
	// An empty service entry is dropped.
	c, err := documentNamed([]byte("version: 1\nconnections: {gh: {}}\npermissions: {shortcut: trusted-writes, services: {gh: {}}}\n"))
	if err != nil || c.Permissions.Services != nil {
		t.Fatalf("empty entry: %+v %v", c.Permissions, err)
	}
}

// A service's entry wins over the workspace's per category; an op in several categories gets the strictest.
func TestPermissionsResolution(t *testing.T) {
	p := mustPolicy(t, `
version: 1
connections: { github-org: {}, slack: {}, mail: {} }
permissions:
  shortcut: full-access
  services:
    github-org: { write: ask }
    mail: { outward: allow, high_risk: ask }
`)
	cases := []struct {
		name string
		d    core.Descriptor
		want core.Outcome
		rule string
	}{
		{"workspace allows", desc(labelW, conn("slack")), core.OutcomeAllow, "permissions.write"},
		{"service asks", desc(labelW), core.OutcomeAsk, "permissions.services.github-org.write"},
		{"service inherits", desc(commentW), core.OutcomeAllow, "permissions.outward"},
		{"strictest of several", desc(sendDelete, conn("mail")), core.OutcomeAsk, "permissions.services.mail.high_risk"},
		{"high-risk allowed", desc(deleteW, conn("slack")), core.OutcomeAllow, "permissions.high_risk"},
	}
	for _, c := range cases {
		x := Evaluate(p, c.d, core.DecisionContext{})
		if x.Decision.Outcome != c.want || !slices.Contains(allByLabel(x.Decision.Rules), c.rule) {
			t.Errorf("%s: %+v", c.name, x.Decision)
		}
	}
	x := Evaluate(p, desc(sendDelete, conn("mail")), core.DecisionContext{})
	if !slices.Equal(x.Categories, []string{manifest.CategoryOutward, manifest.CategoryHighRisk}) {
		t.Fatalf("categories %v", x.Categories)
	}
	// A rule the admin wrote still combines: the most restrictive outcome wins over a category's allow.
	q := mustPolicy(t, `
version: 1
connections: { github-org: { rules: [ { id: merges, match: { op: { id: [github.pull.merge] } }, outcome: ask } ] } }
permissions: { shortcut: full-access }
`)
	if got := decide(q, desc(op("github.pull.merge", "write", 4, "irreversible"))); got.Outcome != core.OutcomeAsk ||
		got.Rules[0] != "connections.github-org.merges" {
		t.Fatalf("an admin's ask under full-access: %+v", got)
	}
}

// A category's allow reaches only ops called as ops that aren't explicit; ask and deny reach every call.
func TestPermissionsAllowReach(t *testing.T) {
	full := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow }\n")
	explicit := func(d *core.Descriptor) { d.Op.Explicit = true }
	for name, d := range map[string]core.Descriptor{
		"raw read":       desc(raw("GET", "/user")),
		"raw write":      desc(raw("POST", "/repos")),
		"unknown tool":   desc(mcpUnknown),
		"explicit write": desc(labelW, explicit),
	} {
		if got := decide(full, d); got.Outcome == core.OutcomeAllow {
			t.Errorf("the four allowed opened %s: %+v", name, got)
		}
	}
	// A tool a pattern classified is an action its categories reach, like a known raw request.
	for _, kind := range []string{manifest.KindRead, manifest.KindWrite} {
		if got := decide(full, desc(mcpTool(kind))); got.Outcome != core.OutcomeAllow {
			t.Errorf("the four allowed, tool %s: %+v", kind, got)
		}
	}
	// Under ask a classified write tool asks a person; under deny it is refused.
	for _, c := range []struct {
		settings string
		want     core.Outcome
	}{{"shortcut: approve-writes", core.OutcomeAsk}, {"shortcut: read-only", core.OutcomeDeny}} {
		p := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { "+c.settings+" }\nrules: [ { id: tools, match: { tier: [mcp] }, outcome: allow } ]\n")
		got := decide(p, desc(mcpTool("write")))
		if got.Outcome != c.want {
			t.Errorf("%s tier-2 write: %+v", c.settings, got)
		}
		if got := decide(p, desc(mcpTool("read"))); got.Outcome != core.OutcomeAllow {
			t.Errorf("%s tier-2 read: %+v", c.settings, got)
		}
	}
	// With the admin's rule, an explicit op runs under full-access; under read-only its write is still refused.
	p := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: read-only }\nrules: [ { id: x, match: { op: { id: [github.issue.label.add] } }, outcome: allow } ]\n")
	if got := decide(p, desc(labelW, explicit)); got.Outcome != core.OutcomeDeny || got.Rules[0] != "permissions.write" {
		t.Fatalf("explicit under read-only: %+v", got)
	}
}

// A per-action override wins over the categories while the op is what it was when set; an allow override also
// reaches an explicit op. Once the op gains a category, a looser override stops applying and the explanation says
// why; a deny, or an override at least as strict, holds whatever the op becomes.
func TestPermissionsOpOverrides(t *testing.T) {
	p := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions:
  shortcut: approve-writes
  services:
    github-org:
      ops:
        github.issue.delete: { permission: allow, categories: [high_risk] }
        github.issue.label.add: { permission: allow, categories: [write] }
        github.issue.comment.create: deny
        github.search.issues: { permission: allow, categories: [read] }
`)
	if got := decide(p, desc(deleteW)); got.Outcome != core.OutcomeAllow ||
		got.Rules[0] != "permissions.services.github-org.ops.github.issue.delete" {
		t.Fatalf("override: %+v", got)
	}
	if got := decide(p, desc(commentW)); got.Outcome != core.OutcomeDeny {
		t.Fatalf("deny override: %+v", got)
	}
	search := desc(op("github.search.issues", "read", 1), func(d *core.Descriptor) { d.Op.Explicit = true })
	if got := decide(p, search); got.Outcome != core.OutcomeAllow {
		t.Fatalf("an override allows an explicit op: %+v", got)
	}
	// A later manifest makes label.add destructive: the old allow no longer applies.
	grown := desc(op("github.issue.label.add", "write", 2, "destructive"))
	x := Evaluate(p, grown, core.DecisionContext{})
	if x.Decision.Outcome != core.OutcomeAsk || x.Decision.Rules[0] != "permissions.high_risk" || len(x.Permissions) != 1 ||
		!strings.Contains(x.Permissions[0], "set again") {
		t.Fatalf("grown op: %+v %v", x.Decision, x.Permissions)
	}
	// A deny holds after the op grew.
	if got := decide(p, desc(op("github.issue.comment.create", "write", 4, "outward", "destructive"))); got.Outcome != core.OutcomeDeny {
		t.Fatalf("deny after growth: %+v", got)
	}
	// Overrides reach a raw request matched to the op's route (31: a known action is an action, whatever door).
	routed := desc(deleteW, func(d *core.Descriptor) {
		d.Tier = core.TierHTTP
		d.HTTP = &core.HTTPRef{Method: "DELETE", Path: "/x"}
	})
	if got := decide(p, routed); got.Outcome != core.OutcomeAllow ||
		got.Rules[0] != "permissions.services.github-org.ops.github.issue.delete" {
		t.Fatalf("an override missed a routed raw request: %+v", got)
	}
	// A deny override holds on a raw request matched to the op's route, even with a raw door open and the
	// category allowed; an allow override applies to it as to the op.
	q := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions:
  shortcut: full-access
  services:
    github-org:
      ops:
        github.issue.delete: deny
        github.issue.label.add: { permission: allow, categories: [write] }
rules: [ { id: raw, match: { tier: [http] }, outcome: allow } ]
`)
	if got := decide(q, routed); got.Outcome != core.OutcomeDeny ||
		got.Rules[0] != "permissions.services.github-org.ops.github.issue.delete" {
		t.Fatalf("a deny override missed a routed raw request: %+v", got)
	}
	routedLabel := desc(labelW, func(d *core.Descriptor) {
		d.Tier = core.TierHTTP
		d.HTTP = &core.HTTPRef{Method: "POST", Path: "/x"}
	})
	if got := decide(q, routedLabel); got.Outcome != core.OutcomeAllow ||
		!slices.Contains(got.Rules, "permissions.services.github-org.ops.github.issue.label.add") {
		t.Fatalf("an allow override missed a routed raw request: %+v", got)
	}
}

// Who decides a generated ask: reviewers only for write and outward when confirm_by lists them; a high-risk ask is
// always a person's, one per touch unless high_risk_touch is group.
func TestPermissionsApprovers(t *testing.T) {
	p := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: reviewer-assisted }\n")
	if got := decide(p, desc(labelW)); got.Outcome != core.OutcomeAsk || !got.Approvers.Reviewers || got.Approvers.OneTouch {
		t.Fatalf("write: %+v", got)
	}
	for _, o := range []func(*core.Descriptor){deleteW, sendDelete} {
		got := decide(p, desc(o))
		if got.Outcome != core.OutcomeAsk || got.Approvers.Reviewers || !got.Approvers.HumanOnly || !got.Approvers.OneTouch || !got.Floor {
			t.Fatalf("high-risk: %+v", got)
		}
	}
	// A service set to a shortcut without reviewers doesn't inherit the workspace's.
	svc := mustPolicy(t, "version: 1\nconnections: { github-org: { shortcut: approve-writes } }\npermissions: { shortcut: reviewer-assisted }\n")
	if got := decide(svc, desc(labelW)); got.Outcome != core.OutcomeAsk || got.Approvers.Reviewers {
		t.Fatalf("service approve-writes under a reviewer-assisted workspace: %+v", got)
	}
	g := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: approve-writes, high_risk_touch: group }\n")
	if got := decide(g, desc(deleteW)); got.Approvers.OneTouch || !got.Approvers.HumanOnly {
		t.Fatalf("high-risk in a group: %+v", got.Approvers)
	}
	// An admin's asking rule on a high-risk op is constrained the same way.
	r := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access }
rules: [ { id: deletes, match: { op: { effects: [destructive] } }, outcome: ask, approvers: { reviewers: true, allow_self: true } } ]
`)
	if got := decide(r, desc(deleteW)); got.Outcome != core.OutcomeAsk || got.Approvers.Reviewers || got.Approvers.AllowSelf ||
		!got.Approvers.OneTouch || !got.Approvers.HumanOnly {
		t.Fatalf("admin ask on high-risk: %+v", got)
	}
}

// Moving any permission toward allow is widening; tightening is not.
func TestPermissionsWidening(t *testing.T) {
	base := `version: 1
connections: { github-org: {}, mail: {} }
permissions:
  shortcut: approve-writes
  services:
    mail: { outward: deny }
    github-org:
      ops:
        github.issue.delete: deny
        github.issue.label.add: { permission: allow, categories: [write] }
`
	cases := []struct {
		name string
		edit func(string) string
		want bool
	}{
		{"unchanged", func(s string) string { return s }, false},
		{"workspace looser", func(s string) string {
			return strings.Replace(s, "shortcut: approve-writes", "shortcut: trusted-writes", 1)
		}, true},
		{"workspace stricter", func(s string) string { return strings.Replace(s, "shortcut: approve-writes", "shortcut: read-only", 1) }, false},
		{"service looser", func(s string) string { return strings.Replace(s, "outward: deny", "outward: ask", 1) }, true},
		{"service entry removed", func(s string) string { return strings.Replace(s, "    mail: { outward: deny }\n", "", 1) }, true},
		{"service stricter", func(s string) string {
			return strings.Replace(s, "mail: { outward: deny }", "mail: { outward: deny, read: ask }", 1)
		}, false},
		{"override allowed", func(s string) string {
			return strings.Replace(s, "github.issue.delete: deny", "github.issue.delete: { permission: allow, categories: [high_risk] }", 1)
		}, true},
		{"override removed", func(s string) string { return strings.Replace(s, "        github.issue.delete: deny\n", "", 1) }, true},
		{"override more categories", func(s string) string {
			return strings.Replace(s, "categories: [write]", "categories: [write, high_risk]", 1)
		}, true},
		{"deny override to ask", func(s string) string {
			return strings.Replace(s, "github.issue.delete: deny", "github.issue.delete: { permission: ask, categories: [high_risk] }", 1)
		}, true},
		{"override stricter", func(s string) string {
			return strings.Replace(s, "{ permission: allow, categories: [write] }", "deny", 1)
		}, false},
		{"new ask override on a denied category", func(s string) string {
			return strings.Replace(s, "mail: { outward: deny }", "mail: { outward: deny, ops: { mail.send: { permission: ask, categories: [outward] } } }", 1)
		}, true},
		{"new ask override under ask", func(s string) string {
			return strings.Replace(s, "mail: { outward: deny }", "mail: { outward: deny, ops: { mail.label: { permission: ask, categories: [write] } } }", 1)
		}, false},
		{"reviewers", func(s string) string {
			return strings.Replace(s, "shortcut: approve-writes", "shortcut: reviewer-assisted", 1)
		}, true},
		{"high-risk in groups", func(s string) string {
			return strings.Replace(s, "shortcut: approve-writes", "shortcut: approve-writes\n  high_risk_touch: group", 1)
		}, true},
		{"new connection", func(s string) string {
			return strings.Replace(s, "mail: {} }", "mail: {}, slack: { shortcut: read-only } }", 1)
		}, true},
	}
	prev, err := documentNamed([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		next, err := documentNamed([]byte(c.edit(base)))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := IsWidening(prev, next); got != c.want {
			t.Errorf("%s: widening %v, want %v: %v", c.name, got, c.want, WideningReasons(prev, next))
		}
	}
}

// Coverage lists the permission settings' rule as generated.
func TestPermissionsCoverage(t *testing.T) {
	p := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: approve-writes }\n")
	con := core.ConnectionRef{ID: conID("github-org"), Label: "github-org", Connector: "github", Scope: "shared"}
	cov := p.Coverage(con, core.OpRef{ID: "github.issue.delete", Kind: "write", Risk: 2, Effects: []string{"destructive"}})
	if cov.Status != core.CoverageCovered || len(cov.Rules) != 1 || cov.Rules[0].ID != "permissions.high_risk" || !cov.Rules[0].Preset {
		t.Fatalf("%+v", cov)
	}
}

func TestMatchShortcut(t *testing.T) {
	for _, name := range Shortcuts {
		s, _ := ShortcutPermissions(name)
		if got := MatchShortcut(s.CategoryPermissions, s.ConfirmBy, s.reach("")); got != name {
			t.Errorf("%s: %q", name, got)
		}
	}
	custom := CategoryPermissions{core.OutcomeAllow, core.OutcomeAllow, core.OutcomeDeny, core.OutcomeAsk}
	if got := MatchShortcut(custom, nil, core.PermissionReach{}); got != "" {
		t.Errorf("custom: %q", got)
	}
	// The four of Balanced with the reach of Full access left standing aren't Balanced, whichever of the values it is.
	balanced, _ := ShortcutPermissions(ShortcutTrustedWrites)
	for _, r := range []core.PermissionReach{{Marked: MarkedFollow}, {Unknown: UnknownReads}, {Unknown: UnknownAllow}, {ToolDefinitions: ToolDefinitionsAny}, shortcutReach(ShortcutFullAccess)} {
		if got := MatchShortcut(balanced.CategoryPermissions, nil, r); got != "" {
			t.Errorf("the four of Balanced that reach %+v: %q", r, got)
		}
	}
	full, _ := ShortcutPermissions(ShortcutFullAccess)
	if got := MatchShortcut(full.CategoryPermissions, nil, core.PermissionReach{}); got != ShortcutFullAccess {
		t.Errorf("full access from before the reach was set: %q", got)
	}
}

// A high-risk call the settings allow and the taint gate makes ask is still a person's to decide, one per touch.
func TestPermissionsTaintRaisedHighRiskAskIsHuman(t *testing.T) {
	p := mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: reviewer-assisted, high_risk: allow, steering: ask }
`)
	got := decide(p, desc(deleteW, taint(core.TaintHigh)))
	if got.Outcome != core.OutcomeAsk || !got.Approvers.HumanOnly || got.Approvers.Reviewers || got.Approvers.AllowSelf ||
		!got.Approvers.OneTouch || !got.Floor {
		t.Fatalf("taint-raised high-risk ask: %+v", got)
	}
	// A write that isn't high-risk keeps the settings' reviewers for its taint-raised ask.
	if got := decide(p, desc(labelW, taint(core.TaintHigh))); got.Outcome != core.OutcomeAsk || got.Approvers.HumanOnly {
		t.Fatalf("taint-raised write ask: %+v", got)
	}
}

// TestDefaultShortcutIsBalanced pins the one default (design 30 Shortcuts): the permission settings page's
// "Balanced", which the admin's new-connection and adopt forms preselect too (web/apps/admin/src/lib/presets.ts).
func TestDefaultShortcutIsBalanced(t *testing.T) {
	if DefaultShortcut != ShortcutTrustedWrites {
		t.Fatalf("DefaultShortcut = %q, want %q (Balanced)", DefaultShortcut, ShortcutTrustedWrites)
	}
	p, ok := ShortcutPermissions(DefaultShortcut)
	if !ok {
		t.Fatal("the default shortcut is unknown")
	}
	want := CategoryPermissions{Read: core.OutcomeAllow, Write: core.OutcomeAllow, Outward: core.OutcomeAsk, HighRisk: core.OutcomeAsk}
	if p.CategoryPermissions != want || p.ConfirmBy != nil {
		t.Fatalf("default permissions = %+v (confirm_by %v), want %+v and the owner confirming", p.CategoryPermissions, p.ConfirmBy, want)
	}
}

// TestRawSharedRouteStrictest: github.issue.close and github.issue.reopen both PATCH an issue, and a raw PATCH (an edit
// of the title as much as a close) carries no op of its own: it is decided as each op on the route and the strictest
// decision stands, so an override on either reaches it.
func TestRawSharedRouteStrictest(t *testing.T) {
	shared := func(d *core.Descriptor) {
		d.Tier = core.TierHTTP
		d.HTTP = &core.HTTPRef{Method: "PATCH", Path: "/repos/acme/api/issues/3"}
		d.Op = &core.OpRef{ID: "github.issue.close", Version: 1, Kind: "write", Risk: 2, Effects: []string{"outward"},
			Wire: "single", ClassifiedBy: "op", Candidates: []string{"github.issue.close@1", "github.issue.reopen@1"}}
	}
	src := func(ops string) *Policy {
		return mustPolicy(t, `
version: 1
connections: { github-org: {} }
permissions:
  shortcut: full-access
  services:
    github-org:
      ops: { `+ops+` }
`)
	}
	for name, c := range map[string]struct {
		ops  string
		want core.Outcome
		rule string
	}{
		"deny on the second op":  {"github.issue.reopen: deny", core.OutcomeDeny, "permissions.services.github-org.ops.github.issue.reopen"},
		"deny on the first op":   {"github.issue.close: deny", core.OutcomeDeny, "permissions.services.github-org.ops.github.issue.close"},
		"ask on the second op":   {"github.issue.reopen: { permission: ask, categories: [outward] }", core.OutcomeAsk, "permissions.services.github-org.ops.github.issue.reopen"},
		"allow on one, ask else": {"github.issue.close: { permission: allow, categories: [outward] }, github.issue.reopen: { permission: ask, categories: [outward] }", core.OutcomeAsk, "permissions.services.github-org.ops.github.issue.reopen"},
		"no override":            {"", core.OutcomeAllow, ""},
	} {
		got := decide(src(c.ops), desc(shared))
		if got.Outcome != c.want || (c.rule != "" && !slices.Contains(got.Rules, c.rule)) {
			t.Errorf("%s: %+v", name, got)
		}
		if len(got.Reasons) == 0 || !strings.Contains(got.Reasons[len(got.Reasons)-1], "several ops share") {
			t.Errorf("%s: reasons %v", name, got.Reasons)
		}
	}
	// The typed op is its own op: close is allowed while reopen is denied.
	if got := decide(src("github.issue.reopen: deny"), desc(op("github.issue.close", "write", 2, "outward"))); got.Outcome != core.OutcomeAllow {
		t.Fatalf("typed close: %+v", got)
	}
}

// TestRawSharedRouteApproversJoin: when several candidate ops ask, the approvers of every asking candidate hold, as
// asking rules on one op intersect: a quorum or approver list on the second op isn't dropped because the first op also
// asks.
func TestRawSharedRouteApproversJoin(t *testing.T) {
	shared := func(d *core.Descriptor) {
		d.Tier = core.TierHTTP
		d.HTTP = &core.HTTPRef{Method: "PATCH", Path: "/repos/acme/api/issues/3"}
		d.Op = &core.OpRef{ID: "github.issue.close", Version: 1, Kind: "write", Risk: 2, Effects: []string{"outward"},
			Wire: "single", ClassifiedBy: "op", Candidates: []string{"github.issue.close@1", "github.issue.reopen@1"}}
	}
	p := mustPolicy(t, `
version: 1
rules:
  - { id: c, match: { op: { id: ["github.issue.close"] } }, outcome: ask, approvers: { roles: [admin, ops] }, expires: 2h }
  - { id: r, match: { op: { id: ["github.issue.reopen"] } }, outcome: ask, approvers: { roles: [admin, sec], min: 2 }, expires: 30m }
`)
	got := decide(p, desc(shared))
	want := core.ApproverSpec{Roles: []string{"admin"}, Min: 2}
	if got.Outcome != core.OutcomeAsk || !equalSpec(got.Approvers, want) || got.ExpiresIn != 30*time.Minute ||
		!slices.Contains(got.Rules, "c") || !slices.Contains(got.Rules, "r") {
		t.Fatalf("joined: %+v", got)
	}
	p = mustPolicy(t, `
version: 1
rules:
  - { id: c, match: { op: { id: ["github.issue.close"] } }, outcome: ask, approvers: { users: [usr_aaaaaaaaaaaaaaaaaaaaaaaaaa] } }
  - { id: r, match: { op: { id: ["github.issue.reopen"] } }, outcome: ask, approvers: { users: [usr_bbbbbbbbbbbbbbbbbbbbbbbbbb] } }
`)
	if got := decide(p, desc(shared)); got.Outcome != core.OutcomeDeny || got.DenyCode != DenyNoApprover {
		t.Fatalf("disjoint approvers: %+v", got)
	}
	// A candidate that can't be read denies.
	bad := func(d *core.Descriptor) {
		shared(d)
		d.Op.Candidates = []string{"github.issue.close@1", "not a ref"}
	}
	if got := decide(mustPolicy(t, "version: 1\npermissions: { shortcut: full-access }\n"), desc(bad)); got.Outcome != core.OutcomeDeny {
		t.Fatalf("unreadable candidate: %+v", got)
	}
}
