package policy

import (
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// catalogManifests are the manifests of every connector kelso ships.
func catalogManifests(t testing.TB) []*manifest.Manifest {
	t.Helper()
	var ms []*manifest.Manifest
	for _, mf := range manifests.All() {
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		ms = append(ms, &m)
	}
	return ms
}

func coversPolicy(t testing.TB, ix *CoverIndex, src string) *Policy {
	t.Helper()
	_, p, err := parse([]byte(src), WithCovers(ix))
	if err != nil {
		t.Fatalf("parse: %v\n%s", err, src)
	}
	return p
}

// callOf is a call of op on the connection svc.
func callOf(connector string, op core.OpRef) core.Descriptor {
	d := desc(conn("svc"))
	d.Connection.Connector = connector
	d.Op = &op
	return d
}

type coverPair struct {
	connector   string
	op, covered core.OpRef
}

func coverPairs(t testing.TB, ix *CoverIndex) []coverPair {
	t.Helper()
	var out []coverPair
	for _, m := range catalogManifests(t) {
		for _, op := range m.Ops {
			for _, c := range ix.Covered(op.ID) {
				out = append(out, coverPair{m.ID, coveredRef(op), c})
			}
		}
	}
	if len(out) < 30 {
		t.Fatalf("%d covers in the catalog, want every declared one", len(out))
	}
	return out
}

// TestRulesFollowEveryCover: for every cover any shipped connector declares, a rule or an override on the covered op
// reaches the op that covers it: deny, ask with its approvers, and a rule with a condition the call can't settle.
func TestRulesFollowEveryCover(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	const open = "version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access }\n"
	for _, c := range coverPairs(t, ix) {
		t.Run(c.op.ID+"/"+c.covered.ID, func(t *testing.T) {
			d := callOf(c.connector, c.op)
			if got := decide(coversPolicy(t, ix, open), d); got.Outcome != core.OutcomeAllow || len(got.DecidedAs) != 0 {
				t.Fatalf("without a rule: %+v", got)
			}
			match := "match: { op: { id: [" + c.covered.ID + "] }"
			for name, x := range map[string]struct{ rule, outcome string }{
				"deny":             {match + " }, outcome: deny", "deny"},
				"deny on a target": {match + ", targets: { no_such_target: [x] } }, outcome: deny", "deny"},
				"ask":              {match + " }, outcome: ask, approvers: { roles: [admin], min: 2 }, expires: 30m", "ask"},
			} {
				p := coversPolicy(t, ix, open+"rules: [ { id: r, "+x.rule+" } ]\n")
				got := decide(p, d)
				if string(got.Outcome) != x.outcome || !slices.Equal(got.Rules, []string{"r"}) || !slices.Contains(got.DecidedAs, c.covered.ID) {
					t.Errorf("%s: %+v", name, got)
				}
				if got.Outcome == core.OutcomeAsk && (got.Approvers.Min != 2 || !slices.Equal(got.Approvers.Roles, []string{"admin"}) || got.ExpiresIn != 30*time.Minute) {
					t.Errorf("%s: approvers %+v, expires %v", name, got.Approvers, got.ExpiresIn)
				}
				if cov := p.Coverage(d.Connection, c.op); name == "deny" && (cov.Status != core.CoverageRefused || !slices.Contains(cov.DecidedAs, c.covered.ID)) {
					t.Errorf("%s: coverage %+v", name, cov)
				}
			}
			p := coversPolicy(t, ix, "version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access, services: { svc: { ops: { "+c.covered.ID+": deny } } } }\n")
			if got := decide(p, d); got.Outcome != core.OutcomeDeny || !slices.Equal(got.Rules, []string{"permissions.services.svc.ops." + c.covered.ID}) {
				t.Errorf("override: %+v", got)
			}
			// An allow on the op itself doesn't lift it.
			p = coversPolicy(t, ix, open+"rules: [ { id: a, match: { op: { id: ["+c.op.ID+"] } }, outcome: allow }, { id: r, "+match+" }, outcome: deny } ]\n")
			if got := decide(p, d); got.Outcome != core.OutcomeDeny {
				t.Errorf("allow beside the deny: %+v", got)
			}
		})
	}
}

// TestShippedPoliciesDecideCoversAlike: no shipped permission shortcut decides a covering op differently because of
// what it covers. One that did would change what an untouched policy lets agents do.
func TestShippedPoliciesDecideCoversAlike(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	for _, name := range Shortcuts {
		for _, steering := range []string{SteeringOff, SteeringAsk} {
			src := "version: 1\nconnections: { svc: {} }\npermissions: { shortcut: " + name + ", steering: " + steering + " }\n"
			with, without := coversPolicy(t, ix, src), coversPolicy(t, nil, src)
			for _, c := range coverPairs(t, ix) {
				for _, asPerson := range []bool{false, true} {
					for _, tn := range []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh} {
						d := callOf(c.connector, c.op)
						d.Connection.AsPerson, d.Session.Taint = asPerson, tn
						a, b := decide(without, d), decide(with, d)
						if a.Outcome != b.Outcome || !equalSpec(a.Approvers, b.Approvers) || a.NoBatch != b.NoBatch {
							t.Errorf("%s, steering %s, %s (covers %s), person %v, taint %s: %s %+v, was %s %+v", name, steering,
								c.op.ID, c.covered.ID, asPerson, tn, b.Outcome, b.Approvers, a.Outcome, a.Approvers)
						}
					}
				}
			}
		}
	}
}

func demo(ops ...manifest.Op) *manifest.Manifest { return &manifest.Manifest{ID: "github", Ops: ops} }

func demoOp(id, kind string, risk int, covers ...string) manifest.Op {
	return manifest.Op{ID: id, Version: 1, Kind: kind, Risk: risk, Covers: covers}
}

// TestCoversSteps: covers are followed through several steps; a circle ends, and a name no op has still closes.
func TestCoversSteps(t *testing.T) {
	ix := NewCoverIndex(demo(
		demoOp("github.a.get", "read", 1, "github.b.get"), demoOp("github.b.get", "read", 1, "github.c.get"),
		demoOp("github.c.get", "read", 1, "github.a.get", "github.gone.get")))
	for _, denied := range []string{"github.b.get", "github.c.get", "github.gone.get"} {
		p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\nrules: [ { id: r, match: { op: { id: ["+denied+"] } }, outcome: deny } ]\n")
		if got := decide(p, desc(op("github.a.get", "read", 1))); got.Outcome != core.OutcomeDeny || !slices.Equal(got.DecidedAs, []string{denied}) {
			t.Errorf("deny %s: %+v", denied, got)
		}
	}
}

// TestCoversJoin: when the op and what it covers both ask, both rules' approvers hold; a high-risk call asked for only
// by a rule on the read it covers is still a person's to decide; and the approval counts once for all.
func TestCoversJoin(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	merge := desc(op("github.pull.merge", "write", 4, "outward", "irreversible"))
	p := coversPolicy(t, ix, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access }
rules:
  - { id: m, match: { op: { id: [github.pull.merge] } }, outcome: ask, approvers: { roles: [admin, ops] }, expires: 2h }
  - { id: g, match: { op: { id: [github.pull.get] } }, outcome: ask, approvers: { roles: [admin, sec], min: 2 }, expires: 30m }
`)
	got := decide(p, merge)
	if got.Outcome != core.OutcomeAsk || !slices.Equal(got.Approvers.Roles, []string{"admin"}) || got.Approvers.Min != 2 ||
		got.ExpiresIn != 30*time.Minute || !slices.Contains(got.Rules, "m") || !slices.Contains(got.Rules, "g") {
		t.Fatalf("joined: %+v", got)
	}
	p = coversPolicy(t, ix, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access }
rules: [ { id: g, match: { op: { id: [github.pull.get] } }, outcome: ask, approvers: { reviewers: true } } ]
`)
	got = decide(p, merge)
	if got.Outcome != core.OutcomeAsk || !got.Approvers.HumanOnly || got.Approvers.Reviewers || !got.Approvers.OneTouch ||
		!slices.Contains(got.Categories, manifest.CategoryHighRisk) {
		t.Fatalf("a high-risk call asked for by a rule on a read: %+v", got)
	}
	got = Evaluate(p, merge, core.DecisionContext{Approved: true}).Decision
	if got.Outcome != core.OutcomeAllow || !slices.Equal(got.Rules, []string{"g"}) || !slices.Equal(got.DecidedAs, []string{"github.pull.get"}) {
		t.Fatalf("approved: %+v", got)
	}
}

// TestCoversRaw: a raw request on a covering op's route follows the covers too.
func TestCoversRaw(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\nrules: [ { id: r, match: { op: { id: [github.pull.list] } }, outcome: deny } ]\n")
	d := desc(op("github.issue.list", "read", 1))
	d.Tier, d.Op.ClassifiedBy = core.TierHTTP, manifest.ByOp
	d.HTTP = &core.HTTPRef{Method: "GET", Path: "/repos/acme/api/issues"}
	if got := decide(p, d); got.Outcome != core.OutcomeDeny || !slices.Equal(got.DecidedAs, []string{"github.pull.list"}) {
		t.Fatalf("raw: %+v", got)
	}
}

// TestCoversOneOfTwo: a rule that asks for an input only the covered op takes closes that op alone (07 Covered ops).
func TestCoversOneOfTwo(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	p := coversPolicy(t, ix, `
version: 1
connections: { slack: {} }
permissions: { shortcut: full-access }
rules: [ { id: r, match: { op: { id: [slack.message.post] } }, when: "has(args.channel)", outcome: deny } ]
`)
	post, dm := op("slack.message.post", "write", 3, "outward"), op("slack.dm.message.post", "write", 3, "outward")
	if got := decide(p, desc(conn("slack"), post, args("channel", "C1", "text", "x"))); got.Outcome != core.OutcomeDeny {
		t.Errorf("post: %+v", got)
	}
	if got := decide(p, desc(conn("slack"), dm, args("user", "U1", "text", "x"))); got.Outcome != core.OutcomeAllow {
		t.Errorf("direct message: %+v", got)
	}
}

// TestCoversDataRules: a data rule naming an op holds for the results of the ops that cover it; a keep, which only
// loosens, doesn't spread.
func TestCoversDataRules(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	p := coversPolicy(t, ix, `
version: 1
connections: { github-org: {} }
masking:
  rules:
    - { name: phones, match: { op: [github.pull.get], detector: phone }, action: mask }
    - { name: keep-mail, match: { op: [github.pull.get], detector: email }, action: keep }
`)
	d := desc()
	if d.Op.ID != "github.issue.get" {
		t.Fatal("the helper's op covers github.pull.get")
	}
	var names []string
	for _, c := range p.ExplainContent(d) {
		names = append(names, c.Name+"="+c.Action)
	}
	if !slices.Equal(names, []string{"phones=" + string(screen.ActionMask)}) {
		t.Fatalf("rules on github.issue.get's results: %v", names)
	}
}

// TestCoversPermissionsPreview: the permission settings show the setting of the action itself, and what it comes to
// with what it covers.
func TestCoversPermissionsPreview(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	p := coversPolicy(t, ix, "version: 1\nconnections: { slack: {} }\npermissions: { shortcut: full-access, services: { slack: { ops: { slack.message.post: deny } } } }\n")
	ops := []core.OpDef{{Op: core.OpRef{ID: "slack.dm.message.post", Version: 1, Kind: "write", Risk: 3, Effects: []string{"outward"}}, Title: "dm"}}
	got := connectionActions(p, desc(conn("slack")).Connection, ops, "en")
	if len(got) != 1 || got[0].Permission != core.OutcomeAllow || got[0].DecidedBy != "category" || got[0].Effective != core.OutcomeDeny ||
		!slices.Equal(got[0].DecidedAs, []string{"slack.message.post"}) || got[0].Coverage != core.CoverageRefused {
		t.Fatalf("%+v", got)
	}
}

// TestCoversExplained: the explanation names the covered op that decided.
func TestCoversExplained(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {} }\nrules: [ { id: r, match: { op: { id: [github.pull.get] } }, outcome: deny } ]\n")
	x := Evaluate(p, desc(), core.DecisionContext{})
	if !strings.Contains(strings.Join(x.Decision.Reasons, "\n"), "decided as github.pull.get, which github.issue.get covers") {
		t.Fatalf("reasons: %v", x.Decision.Reasons)
	}
	if e := core.Denial(x.Decision); e.Rule != "r" || e.Detail != "r, decided as github.pull.get" {
		t.Fatalf("denial: %q %q", e.Rule, e.Detail)
	}
}

// TestCoversLeaveTheTokensOps: a token's list of ops names what it may call. For every cover, a token limited to the
// covering op may call it, without a decision about the covered one; a token limited to the covered op may not; and a
// deny of the covered op still holds for the first.
func TestCoversLeaveTheTokensOps(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	const open = "version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access }\n"
	p := coversPolicy(t, ix, open)
	for _, c := range coverPairs(t, ix) {
		d := callOf(c.connector, c.op)
		for _, ops := range [][]string{{c.op.ID}, {c.op.ID, c.connector + ".no.such"}} {
			d.Principal.Constraints.Ops = ops
			if got := decide(p, d); got.Outcome != core.OutcomeAllow || len(got.DecidedAs) != 0 {
				t.Errorf("%s with a token for %v: %+v", c.op.ID, ops, got)
			}
		}
		denied := coversPolicy(t, ix, open+"rules: [ { id: r, match: { op: { id: ["+c.covered.ID+"] } }, outcome: deny } ]\n")
		if got := decide(denied, d); got.Outcome != core.OutcomeDeny || !slices.Equal(got.Rules, []string{"r"}) {
			t.Errorf("%s with a token for it and a deny of %s: %+v", c.op.ID, c.covered.ID, got)
		}
		d.Principal.Constraints.Ops = []string{c.covered.ID}
		if got := decide(p, d); got.Outcome != core.OutcomeDeny || !slices.Equal(got.Rules, []string{"hard.constraints_ops"}) {
			t.Errorf("%s with a token for %s: %+v", c.op.ID, c.covered.ID, got)
		}
	}
}

// TestCoversLeaveTheCallsChecks: the other checks of the call hold once, for the op it calls: a read-only connection
// serves a read whatever it covers, and a raw request must have every candidate in the token's ops, not what they cover.
func TestCoversLeaveTheCallsChecks(t *testing.T) {
	ix := NewCoverIndex(demo(
		demoOp("github.a.list", "read", 1, "github.w.update"), demoOp("github.b.list", "read", 1, "github.c.get"),
		demoOp("github.c.get", "read", 1), demoOp("github.w.update", "write", 2)))
	const open = "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\n"
	p := coversPolicy(t, ix, open)
	d := desc(op("github.a.list", "read", 1))
	d.Connection.Access = "read"
	if got := decide(p, d); got.Outcome != core.OutcomeAllow {
		t.Errorf("a read on a read-only connection: %+v", got)
	}

	raw := desc(op("github.a.list", "read", 1))
	raw.Tier, raw.Op.ClassifiedBy, raw.Op.Candidates = core.TierHTTP, manifest.ByOp, []string{"github.a.list@1", "github.b.list@1"}
	raw.HTTP = &core.HTTPRef{Method: "GET", Path: "/repos/acme/api/things"}
	for _, c := range []struct {
		ops  []string
		want core.Outcome
	}{
		{[]string{"github.a.list", "github.b.list"}, core.OutcomeAllow},
		{[]string{"github.*.list"}, core.OutcomeAllow},
		{[]string{"github.a.list"}, core.OutcomeDeny},
		{[]string{"github.a.list", "github.c.get"}, core.OutcomeDeny},
		{[]string{"github.c.get", "github.w.update"}, core.OutcomeDeny},
	} {
		raw.Principal.Constraints.Ops = c.ops
		if got := decide(p, raw); got.Outcome != c.want || c.want == core.OutcomeDeny && !slices.Equal(got.Rules, []string{"hard.constraints_ops"}) {
			t.Errorf("raw with a token for %v: %+v", c.ops, got)
		}
	}
	raw.Principal.Constraints.Ops = []string{"github.a.list", "github.b.list"}
	denied := coversPolicy(t, ix, open+"rules: [ { id: r, match: { op: { id: [github.c.get] } }, outcome: deny } ]\n")
	if got := decide(denied, raw); got.Outcome != core.OutcomeDeny || !slices.Equal(got.DecidedAs, []string{"github.c.get"}) {
		t.Errorf("raw with a deny of what a candidate covers: %+v", got)
	}
}
