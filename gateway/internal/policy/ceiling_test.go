package policy

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

func openCeiling() core.AppCeiling {
	return core.AppCeiling{Scopes: []string{core.ScopeOpsRead, core.ScopeOpsWrite}, Connectors: []string{"github", "slack"},
		Operations: []string{"github.*", "slack.*"}, RawHTTP: true, RawGraphQL: true, MCPTools: true, SteeringOff: true,
		Read: core.OutcomeAllow, Write: core.OutcomeAllow, Outward: core.OutcomeAllow, HighRisk: core.OutcomeAllow}
}

// managedBy puts a call into a managed workspace whose app has the open ceiling, changed by f. The token is derived.
func managedBy(f func(*core.AppCeiling)) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		c := openCeiling()
		if f != nil {
			f(&c)
		}
		d.Principal.Ceiling, d.Principal.Derived = &c, true
	}
}

func direct(d *core.Descriptor) { d.Principal.Derived = false }

// send is what the workspace's people see outside of it: a write of the category outward.
var send = op("github.mail.send", "write", 3, "outward")

const allOpen = "version: 1\nconnections: { github-org: {}, slack: {}, svc: {} }\npermissions: { shortcut: full-access }\n"

// What the operator left out is refused whatever the workspace allows, an approval included, and the answer names it.
func TestTheCeilingIsAHardLimit(t *testing.T) {
	p := mustPolicy(t, allOpen)
	destroy := op("github.repo.delete", "write", 4, "destructive")
	both := op("github.invite.revoke", "write", 4, "outward", "destructive")
	for name, c := range map[string]struct {
		call, cap func(*core.Descriptor)
		outside   string
	}{
		"everything open": {write, managedBy(nil), ""},
		"the connector":   {write, managedBy(func(c *core.AppCeiling) { c.Connectors = []string{"slack"} }), "github"},
		"no connector":    {write, managedBy(func(c *core.AppCeiling) { c.Connectors = nil }), "github"},
		"the operation":   {write, managedBy(func(c *core.AppCeiling) { c.Operations = []string{"github.pull.*"} }), "github.issue.comment.create"},
		"no operation":    {write, managedBy(func(c *core.AppCeiling) { c.Operations = nil }), "github.issue.comment.create"},
		"a longer name": {op("github.issues.get", "read", 1), managedBy(func(c *core.AppCeiling) { c.Operations = []string{"github.issue.*"} }),
			"github.issues.get"},
		"by its id":     {write, managedBy(func(c *core.AppCeiling) { c.Operations = []string{"github.issue.comment.create"} }), ""},
		"raw requests":  {raw("GET", "/repos/a/b"), managedBy(func(c *core.AppCeiling) { c.RawHTTP = false }), "http:raw"},
		"raw graphql":   {gql("query"), managedBy(func(c *core.AppCeiling) { c.RawGraphQL = false }), "graphql:raw"},
		"mcp tools":     {mcpTool("read"), managedBy(func(c *core.AppCeiling) { c.MCPTools = false }), "mcp_tools"},
		"a permission":  {send, managedBy(func(c *core.AppCeiling) { c.Outward = core.OutcomeDeny }), manifest.CategoryOutward},
		"one of two":    {both, managedBy(func(c *core.AppCeiling) { c.Outward = core.OutcomeDeny }), manifest.CategoryOutward},
		"the other":     {both, managedBy(func(c *core.AppCeiling) { c.HighRisk = core.OutcomeDeny }), manifest.CategoryHighRisk},
		"the high risk": {destroy, managedBy(func(c *core.AppCeiling) { c.HighRisk = core.OutcomeDeny }), manifest.CategoryHighRisk},
	} {
		for _, whose := range []struct {
			name string
			opt  func(*core.Descriptor)
		}{{"derived", func(*core.Descriptor) {}}, {"direct", direct}} {
			for _, approved := range []bool{false, true} {
				got := Evaluate(p, desc(c.call, c.cap, whose.opt), core.DecisionContext{Approved: approved}).Decision
				if c.outside == "" {
					if got.Outcome != core.OutcomeAllow {
						t.Errorf("%s, %s: %+v", name, whose.name, got)
					}
					continue
				}
				e := core.Denial(got)
				if got.Outcome != core.OutcomeDeny || e.Code != problem.CeilingDenied || e.Detail != c.outside {
					t.Errorf("%s, %s, approved %v: %s, %v", name, whose.name, approved, got.Outcome, e)
				}
				if by := e.DecidedBy(); by == nil || by.Layer != kelso.LayerOperator {
					t.Errorf("%s: decided by %+v", name, by)
				}
			}
		}
	}
	// Without a managing app nothing of this is asked.
	if got := decide(p, desc(write)); got.Outcome != core.OutcomeAllow {
		t.Errorf("an ordinary workspace: %+v", got)
	}
}

// A raw door's scope follows the door, and no list of scopes opens it.
func TestTheScopesOfTheRawDoors(t *testing.T) {
	for _, open := range []bool{true, false} {
		c := &core.AppCeiling{Scopes: []string{core.ScopeOpsRead, core.ScopeHTTPRaw, core.ScopeGraphQLRaw}, RawHTTP: open, RawGraphQL: !open}
		if c.AllowsScope(core.ScopeHTTPRaw) != open || c.AllowsScope(core.ScopeGraphQLRaw) == open || !c.AllowsScope(core.ScopeOpsRead) ||
			c.AllowsScope(core.ScopeOpsWrite) {
			t.Errorf("open to raw requests %v: %+v", open, c)
		}
	}
}

// The strictest of the policy and the ceiling counts. No rule, override or top token gets past the ceiling's ask, an approval
// does, and an agent is asked no more than that: what is allowed on both sides runs.
func TestTheStricterOfPolicyAndCeiling(t *testing.T) {
	ask := managedBy(func(c *core.AppCeiling) { c.Outward, c.HighRisk = core.OutcomeAsk, core.OutcomeAsk })
	loosened := mustPolicy(t, `version: 1
connections: { github-org: { top_direct: [github.repo.delete] } }
permissions: { shortcut: full-access }
rules: [ { id: everything, match: { op: { id: "github.*" } }, outcome: allow } ]
`)
	destroy := op("github.repo.delete", "write", 4, "destructive")
	top := level(core.LevelTop)
	for name, d := range map[string]core.Descriptor{"outward": desc(send, ask), "direct": desc(send, ask, direct),
		"high risk": desc(destroy, ask), "a top token": desc(destroy, ask, top)} {
		if got := decide(loosened, d); got.Outcome != core.OutcomeAsk {
			t.Errorf("%s: %+v", name, got)
		}
		if got := Evaluate(loosened, d, core.DecisionContext{Approved: true}).Decision; got.Outcome != core.OutcomeAllow {
			t.Errorf("%s, approved: %+v", name, got)
		}
	}
	if got := decide(loosened, desc(destroy, ask)); !got.Approvers.HumanOnly || got.Approvers.AllowSelf || got.Approvers.Reviewers {
		t.Errorf("a high-risk ask of the ceiling isn't a person's: %+v", got.Approvers)
	}
	if got := decide(loosened, desc(send, managedBy(nil))); got.Outcome != core.OutcomeAllow {
		t.Errorf("an agent, allowed by both: %+v", got)
	}
	strict := mustPolicy(t, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: read-only }\n")
	if got := decide(strict, desc(send, ask)); got.Outcome != core.OutcomeDeny || got.DenyCode != DenyPolicy {
		t.Errorf("a stricter policy: %+v", got)
	}
	// Where both refuse, the ceiling is named: a looser policy wouldn't help.
	for _, f := range []func(*core.AppCeiling){func(c *core.AppCeiling) { c.Outward = core.OutcomeDeny }, func(c *core.AppCeiling) { c.Operations = nil }} {
		if got := decide(strict, desc(send, managedBy(f))); got.Outcome != core.OutcomeDeny || got.DenyCode != DenyCeiling {
			t.Errorf("both refuse: %+v", got)
		}
	}
}

// The operations limit what may be called, so an operation the called one covers needn't be named; the permissions limit
// what a call does, so a covered effect counts.
func TestTheCeilingAndCovers(t *testing.T) {
	const covering, covered = "github.issue.list", "github.pull.list"
	ix := NewCoverIndex(catalogManifests(t)...)
	p := coversPolicy(t, ix, allOpen)
	call := func(id string, f func(*core.AppCeiling)) core.Decision {
		for _, m := range catalogManifests(t) {
			for _, o := range m.Ops {
				if o.ID == id {
					d := callOf(m.ID, coveredRef(o))
					managedBy(f)(&d)
					return decide(p, d)
				}
			}
		}
		t.Fatalf("no operation %s", id)
		return core.Decision{}
	}
	if !slices.ContainsFunc(ix.Covered(covering), func(o coveredOp) bool { return o.ID == covered }) {
		t.Fatalf("%s no longer covers %s", covering, covered)
	}
	only := func(ops ...string) func(*core.AppCeiling) { return func(c *core.AppCeiling) { c.Operations = ops } }
	if got := call(covering, only(covering)); got.Outcome != core.OutcomeAllow {
		t.Errorf("the covering operation alone: %+v", got)
	}
	if got := call(covering, only(covered)); got.Outcome != core.OutcomeDeny || got.CeilingOut != covering {
		t.Errorf("the covered operation alone allows the covering one: %+v", got)
	}
	if got := call(covered, only(covering)); got.Outcome != core.OutcomeDeny || got.CeilingOut != covered {
		t.Errorf("the covering operation alone allows the covered one: %+v", got)
	}
	if got := call(covering, only("github.*")); got.Outcome != core.OutcomeAllow {
		t.Errorf("a pattern: %+v", got)
	}
	// A pattern ends in one star: "github.*.list" isn't one, and as a name it fits nothing.
	if got := call(covering, only("github.*.list")); got.Outcome != core.OutcomeDeny {
		t.Errorf("a star in the middle: %+v", got)
	}
	found := false
	for _, c := range coverPairs(t, ix) {
		if slices.Contains(c.covered.Categories(), manifest.CategoryOutward) && !slices.Contains(c.op.Categories(), manifest.CategoryOutward) {
			found = true
			if got := call(c.op.ID, func(c *core.AppCeiling) { c.Outward = core.OutcomeDeny }); got.Outcome != core.OutcomeDeny {
				t.Errorf("%s does what %s does, which is refused: %+v", c.op.ID, c.covered.ID, got)
			}
		}
	}
	if !found {
		t.Log("no shipped operation covers one with a stricter category")
	}
}

// An operation that somebody set by name keeps that against the workspace's category for what it covers, but not against the
// ceiling's.
func TestTheCeilingAndCoversSetByName(t *testing.T) {
	a, c := demoOp("github.a.update", "write", 2, "github.c.post"), demoOp("github.c.post", "write", 3)
	c.Effects = []string{"outward"}
	p := coversPolicy(t, NewCoverIndex(demo(a, c)), "version: 1\nconnections: { github-org: {} }\npermissions: { "+
		everyCategory(core.OutcomeAsk, nil)+", services: { github-org: { ops: { github.a.update: { permission: allow, categories: [write] } } } } }\n")
	for _, outward := range []core.Outcome{core.OutcomeAllow, core.OutcomeAsk, core.OutcomeDeny} {
		for _, whose := range []func(*core.Descriptor){func(*core.Descriptor) {}, direct} {
			got := decide(p, desc(op(a.ID, a.Kind, a.Risk), managedBy(func(cl *core.AppCeiling) {
				cl.Operations, cl.Outward = []string{a.ID}, outward
			}), whose))
			if got.Outcome != outward || (outward != core.OutcomeAllow) != slices.Equal(got.DecidedAs, []string{c.ID}) ||
				(outward == core.OutcomeDeny) != (got.CeilingOut == manifest.CategoryOutward) {
				t.Errorf("outward set to %s by the ceiling: %+v", outward, got)
			}
		}
	}
}

// What a session read never changes the answer to a direct call, a written rule included, and is recorded all the same. For a
// derived token it counts, and only the operator turns that off.
func TestTaintInAManagedWorkspace(t *testing.T) {
	p := mustPolicy(t, `version: 1
connections: { github-org: {}, slack: {} }
permissions: { shortcut: full-access, steering: off }
rules: [ { id: careful, match: { op: { id: "github.repo.*" } }, when: 'session.taint != "none" || session.conf_max == "private"', outcome: deny } ]
`)
	sink := func(o ...func(*core.Descriptor)) core.Descriptor {
		return desc(append([]func(*core.Descriptor){op("slack.chat.post", "write", 3, "outward"), flow("public_sink"), taint(core.TaintHigh)}, o...)...)
	}
	private := func(d *core.Descriptor) { d.Session.ConfMax = "private" }
	read := op("github.repo.get", "read", 1)
	steering := func(c *core.AppCeiling) { c.SteeringOff = false }
	for _, c := range []struct {
		name string
		d    core.Descriptor
		want core.Outcome
	}{
		{"direct", sink(managedBy(steering), direct), core.OutcomeAllow},
		{"direct, a rule on the taint", desc(read, taint(core.TaintHigh), managedBy(steering), direct), core.OutcomeAllow},
		{"direct, a rule on the mark", desc(read, private, managedBy(steering), direct), core.OutcomeAllow},
		{"derived", sink(managedBy(steering)), core.OutcomeAsk},
		{"derived, a rule on the taint", desc(read, taint(core.TaintHigh), managedBy(steering)), core.OutcomeDeny},
		{"derived, a rule on the mark", desc(read, private, managedBy(steering)), core.OutcomeDeny},
		{"derived, turned off by the operator", sink(managedBy(nil)), core.OutcomeAllow},
		{"an ordinary workspace that turned it off", sink(), core.OutcomeAllow},
	} {
		got := decide(p, c.d)
		if got.Outcome != c.want || got.Taint != effectiveTaint(c.d.Session.Taint) {
			t.Errorf("%s: %+v, want %s", c.name, got, c.want)
		}
	}
	on := mustPolicy(t, "version: 1\nconnections: { github-org: {}, slack: {} }\npermissions: { shortcut: full-access, steering: ask }\n")
	if got := decide(on, sink(managedBy(nil))); got.Outcome != core.OutcomeAllow {
		t.Errorf("the workspace's own setting counts beside the operator's: %+v", got)
	}
}

// Whoever opens a browser may do everything its signed-in accounts can do: each permission of the ceiling counts for it, and
// it has to be on the list like any other operation.
func TestTheCeilingAndBrowsers(t *testing.T) {
	p := mustPolicy(t, "version: 1\nconnections: { shop: {} }\npermissions: { shortcut: full-access }\n")
	open := core.OpBrowserOpen()
	call := func(f func(*core.AppCeiling)) core.Outcome {
		return decide(p, desc(managedBy(func(c *core.AppCeiling) {
			c.Connectors, c.Operations = []string{core.ConnectorBrowser}, []string{open.ID}
			f(c)
		}), func(d *core.Descriptor) {
			d.Op, d.Connection.Label, d.Connection.Connector = &open, "shop", core.ConnectorBrowser
		})).Outcome
	}
	if got := call(func(*core.AppCeiling) {}); got != core.OutcomeAllow {
		t.Errorf("everything allowed: %s", got)
	}
	if got := call(func(c *core.AppCeiling) { c.Operations = []string{"github.*"} }); got != core.OutcomeDeny {
		t.Errorf("not on the list: %s", got)
	}
	for name, of := range map[string]func(*core.AppCeiling) *core.Outcome{
		"read": func(c *core.AppCeiling) *core.Outcome { return &c.Read }, "write": func(c *core.AppCeiling) *core.Outcome { return &c.Write },
		"outward": func(c *core.AppCeiling) *core.Outcome { return &c.Outward }, "high risk": func(c *core.AppCeiling) *core.Outcome { return &c.HighRisk },
	} {
		for _, want := range []core.Outcome{core.OutcomeAsk, core.OutcomeDeny} {
			if got := call(func(c *core.AppCeiling) { *of(c) = want }); got != want {
				t.Errorf("%s is %s: %s", name, want, got)
			}
		}
	}
}
