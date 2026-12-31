package policy

import (
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core"
)

const (
	wspA  = core.WorkspaceID("wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	owner = core.PrincipalID("usr_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	other = core.PrincipalID("usr_bbbbbbbbbbbbbbbbbbbbbbbbbb")
	agent = core.PrincipalID("agt_aaaaaaaaaaaaaaaaaaaaaaaaaa")
)

// mustPolicy parses src. Engine tests mostly write workspace-wide rules, so connections the test descriptors use
// (github-org, slack) get an empty entry (no rules) when the document has none; a real document always
// has an entry for each connection, and a missing one denies (TestMissingConnectionEntryDenies uses mustPolicyExact).
func mustPolicy(t testing.TB, src string) *Policy {
	t.Helper()
	p := mustPolicyExact(t, src)
	for _, l := range []string{"github-org", "slack"} {
		if l := string(conID(l)); p.conns[l] == nil {
			p.conns[l] = &compiledConn{topDirect: map[string]bool{}}
		}
	}
	return p
}

// mustPolicyExact parses src and compiles it as is.
func mustPolicyExact(t testing.TB, src string) *Policy {
	t.Helper()
	_, p, err := parseNamed([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return p
}

// desc is a read of github.issue.get on the shared connection github-org by a standard agent of the owner.
func desc(opts ...func(*core.Descriptor)) core.Descriptor {
	d := core.Descriptor{
		Workspace: wspA,
		Connection: core.ConnectionRef{
			ID: conID("github-org"), Label: "github-org", Connector: "github", Scope: "shared",
			Access: "read_write", Broker: core.BrokerRef{Group: "bgr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Assurance: "standard"},
		},
		Tier:    core.TierOp,
		Action:  core.ActionCall,
		Op:      &core.OpRef{ID: "github.issue.get", Version: 1, Kind: "read", Risk: 1, Effects: []string{}, Wire: "single"},
		Args:    map[string]any{},
		Targets: map[string][]string{},
		Principal: core.Principal{
			Workspace: wspA, ID: agent, Kind: "agent", Level: core.LevelStandard,
			Chain: core.Chain{IDs: []core.PrincipalID{owner, agent}},
		},
		Session: core.SessionRef{ID: "ws_aaaaaaaaaaaaaaaaaaaaaaaaaa", Taint: core.TaintNone},
		Now:     testkit.Epoch,
	}
	for _, o := range opts {
		o(&d)
	}
	return d
}

func op(id, kind string, risk int, effects ...string) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		if effects == nil {
			effects = []string{}
		}
		d.Op = &core.OpRef{ID: id, Version: 1, Kind: kind, Risk: risk, Effects: effects, Wire: "single"}
	}
}

func flow(f ...string) func(*core.Descriptor) { return func(d *core.Descriptor) { d.Op.Flow = f } }

func targets(field string, vs ...string) func(*core.Descriptor) {
	return func(d *core.Descriptor) { d.Targets[field] = vs }
}

func args(kv ...any) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		for i := 0; i+1 < len(kv); i += 2 {
			d.Args[kv[i].(string)] = kv[i+1]
		}
	}
}

func level(l core.Level) func(*core.Descriptor) {
	return func(d *core.Descriptor) { d.Principal.Level = l }
}

func taint(t core.Taint) func(*core.Descriptor) {
	return func(d *core.Descriptor) { d.Session.Taint = t }
}

func conn(label string) func(*core.Descriptor) {
	return func(d *core.Descriptor) { d.Connection.ID, d.Connection.Label = conID(label), label }
}

func raw(method, path string) func(*core.Descriptor) {
	return func(d *core.Descriptor) {
		d.Tier = core.TierHTTP
		d.Op = nil
		d.HTTP = &core.HTTPRef{Method: method, Path: path}
	}
}

func decide(p *Policy, d core.Descriptor) core.Decision {
	dec := Evaluate(p, d, core.DecisionContext{}).Decision
	dec.Rules, dec.Reasons = allByLabel(dec.Rules), allByLabel(dec.Reasons)
	return dec
}

// write is a risk-2 write without critical effects.
var write = op("github.issue.comment.create", "write", 2, "outward")
