package policy

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"pgregory.net/rapid"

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
	_, p, err := parseNamed([]byte(src), WithCovers(ix))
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

// opening is a rule, for the start of a rules list, that allows an explicit op by a pattern, since no category's allow
// reaches it; empty for any other op.
func opening(op core.OpRef) string {
	if !op.Explicit {
		return ""
	}
	return "{ id: open, match: { op: { id: ['" + op.ID[:strings.LastIndex(op.ID, ".")] + ".*'] } }, outcome: allow }, "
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
				if len(c.when) > 0 {
					continue // covers_when_test.go
				}
				out = append(out, coverPair{m.ID, coveredRef(op), c.OpRef})
			}
		}
	}
	if len(out) < 30 {
		t.Fatalf("%d covers in the catalog, want every declared one", len(out))
	}
	return out
}

// whenPairs are the covers that hold for some calls only.
func whenPairs(t testing.TB, ix *CoverIndex) []coverPair {
	t.Helper()
	var out []coverPair
	for _, m := range catalogManifests(t) {
		for _, op := range m.Ops {
			for _, c := range ix.Covered(op.ID) {
				if len(c.when) > 0 {
					out = append(out, coverPair{m.ID, coveredRef(op), c.OpRef})
				}
			}
		}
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
			if got := decide(coversPolicy(t, ix, open+"rules: [ "+opening(c.op)+" ]\n"), d); got.Outcome != core.OutcomeAllow || len(got.DecidedAs) != 0 {
				t.Fatalf("without a rule: %+v", got)
			}
			match := "match: { op: { id: [" + c.covered.ID + "] }"
			for name, x := range map[string]struct{ rule, outcome string }{
				"deny":             {match + " }, outcome: deny", "deny"},
				"deny on a target": {match + ", targets: { no_such_target: [x] } }, outcome: deny", "deny"},
				"ask":              {match + " }, outcome: ask, approvers: { roles: [admin], min: 2 }, expires: 30m", "ask"},
			} {
				p := coversPolicy(t, ix, open+"rules: [ "+opening(c.op)+"{ id: r, "+x.rule+" } ]\n")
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
			p := coversPolicy(t, ix, "version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access, services: { svc: { ops: { "+c.covered.ID+": deny } } } }\nrules: [ "+opening(c.op)+" ]\n")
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
			for _, c := range append(coverPairs(t, ix), whenPairs(t, ix)...) {
				for _, asPerson := range []bool{false, true} {
					for _, tn := range []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh} {
						d := callOf(c.connector, c.op) // without arguments, so what some calls reach counts too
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
	ix := NewCoverIndex(demo(demoOp("github.pull.merge", "write", 4, "github.pull.get"), demoOp("github.pull.get", "read", 1)))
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
	for _, c := range coverPairs(t, ix) {
		p := coversPolicy(t, ix, open+"rules: [ "+opening(c.op)+" ]\n")
		d := callOf(c.connector, c.op)
		for _, ops := range [][]string{{c.op.ID}, {c.op.ID, c.connector + ".no.such"}} {
			d.Principal.Constraints.Ops = ops
			if got := decide(p, d); got.Outcome != core.OutcomeAllow || len(got.DecidedAs) != 0 {
				t.Errorf("%s with a token for %v: %+v", c.op.ID, ops, got)
			}
		}
		denied := coversPolicy(t, ix, open+"rules: [ "+opening(c.op)+"{ id: r, match: { op: { id: ["+c.covered.ID+"] } }, outcome: deny } ]\n")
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

// TestCoversJoinedCoverage: the coverage intersects the approvers of the op and of what it covers, as the decision does:
// a call nobody can approve is refused, or conditional when a condition decides, and never shown as covered.
func TestCoversJoinedCoverage(t *testing.T) {
	ix := NewCoverIndex(demo(demoOp("github.pull.merge", "write", 4, "github.pull.get"), demoOp("github.pull.get", "read", 1)))
	merge := core.OpRef{ID: "github.pull.merge", Version: 1, Kind: "write", Risk: 4, Effects: []string{"outward", "irreversible"}}
	const dpop = ", when: 'principal.dpop'"
	for _, c := range []struct{ name, ownWhen, own, coveredWhen, covered, extra, status string }{
		{"nobody in common", "", "sec", "", "admin", "", core.CoverageRefused},
		{"nobody in common when a condition holds", dpop, "sec", "", "admin", "", core.CoverageConditional},
		{"nobody in common when the covered op's condition holds", "", "sec", dpop, "admin", "", core.CoverageConditional},
		{"nobody in common beside a conditional deny", "", "sec", "", "admin",
			"  - { id: x, match: { op: { id: [github.pull.merge] } }, when: 'principal.dpop', outcome: deny }\n", core.CoverageRefused},
		{"somebody in common", "", "sec, admin", "", "admin", "", core.CoverageCovered},
	} {
		p := coversPolicy(t, ix, `
version: 1
connections: { github-org: {} }
permissions: { shortcut: full-access }
rules:
  - { id: m, match: { op: { id: [github.pull.merge] } }, outcome: ask, approvers: { roles: [`+c.own+`] }`+c.ownWhen+` }
  - { id: g, match: { op: { id: [github.pull.get] } }, outcome: ask, approvers: { roles: [`+c.covered+`] }`+c.coveredWhen+` }
`+c.extra)
		got := p.Coverage(desc().Connection, merge)
		if got.Status != c.status || (c.status != core.CoverageCovered) != slices.Equal(got.DecidedAs, []string{"github.pull.get"}) {
			t.Errorf("%s: %+v", c.name, got)
		}
		if d := decide(p, desc(op(merge.ID, merge.Kind, merge.Risk, merge.Effects...))); c.status == core.CoverageRefused && d.DenyCode != DenyNoApprover {
			t.Errorf("%s: the decision is %+v", c.name, d)
		}
	}
}

// TestCoversReadOnlyCoverage: a read is shown as covered on a read-only connection whatever it covers, as it is decided;
// a write isn't.
func TestCoversReadOnlyCoverage(t *testing.T) {
	list, update := demoOp("github.a.list", "read", 1, "github.w.update"), demoOp("github.w.update", "write", 2)
	p := coversPolicy(t, NewCoverIndex(demo(list, update)), "version: 1\nconnections: { github-org: {} }\npermissions: { shortcut: full-access }\n")
	con := desc().Connection
	con.Access = "read"
	if got := p.Coverage(con, coveredRef(list)); got.Status != core.CoverageCovered {
		t.Errorf("the read: %+v", got)
	}
	if got := p.Coverage(con, coveredRef(update)); got.Status != core.CoverageRefused {
		t.Errorf("the write: %+v", got)
	}
}

// TestCoversKeepProperties: a covered op is decided with its explicit mark, the direction of its transfer and how the
// call's raw request was recognised, so an allow or a rule that looks at one of them decides it as it would alone.
func TestCoversKeepProperties(t *testing.T) {
	const open = "version: 1\nconnections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow }\n"
	a, c := demoOp("github.a.list", "read", 1, "github.c.get"), demoOp("github.c.get", "read", 1)
	policy := func(c manifest.Op, rule string) *Policy {
		return coversPolicy(t, NewCoverIndex(demo(a, c)), open+rule)
	}
	call := desc(op("github.a.list", "read", 1))

	explicit := c
	explicit.Explicit = true
	if got := decide(policy(explicit, ""), call); got.Outcome != core.OutcomeDeny || !slices.Equal(got.DecidedAs, []string{c.ID}) {
		t.Errorf("a category's allow reaches an explicit covered op: %+v", got)
	}

	for dir, transfer := range map[string]manifest.Op{
		core.TransferDownload: {ID: c.ID, Version: 1, Kind: "read", Risk: 1, Transfer: &manifest.Transfer{Download: manifest.TransferBody}},
		core.TransferUpload:   {ID: c.ID, Version: 1, Kind: "write", Risk: 2, Transfer: &manifest.Transfer{Upload: manifest.TransferBody}},
	} {
		rule := "rules: [ { id: r, match: { op: { id: [github.c.get], transfer: [" + dir + "] } }, outcome: deny } ]\n"
		if got := decide(policy(transfer, rule), call); got.Outcome != core.OutcomeDeny {
			t.Errorf("a rule on a covered %s: %+v", dir, got)
		}
		if got := decide(policy(c, rule), call); got.Outcome != core.OutcomeAllow {
			t.Errorf("a rule on a %s, and the covered op is none: %+v", dir, got)
		}
	}

	raw := desc(op("github.a.list", "read", 1))
	raw.Tier, raw.HTTP = core.TierHTTP, &core.HTTPRef{Method: "GET", Path: "/repos/acme/api/things"}
	p := policy(c, "rules: [ { id: r, match: { op: { id: [github.c.get] } }, when: 'op.classified_by == \"pattern\"', outcome: deny } ]\n")
	for by, want := range map[string]core.Outcome{manifest.ByPattern: core.OutcomeDeny, manifest.ByOp: core.OutcomeAllow} {
		raw.Op.ClassifiedBy = by
		if got := decide(p, raw); got.Outcome != want {
			t.Errorf("a request recognised by %s: %+v", by, got)
		}
	}
}

// everyCategory sets the four categories of a policy to v, but the ones given.
func everyCategory(v core.Outcome, but map[string]core.Outcome) string {
	var out []string
	for _, c := range []string{manifest.CategoryRead, manifest.CategoryWrite, manifest.CategoryOutward, manifest.CategoryHighRisk} {
		o := v
		if b, ok := but[c]; ok {
			o = b
		}
		out = append(out, c+": "+string(o))
	}
	return strings.Join(out, ", ")
}

const allCategories = "[read, write, outward, high_risk]"

// TestSetByNameHoldsAgainstCategories: for every cover, a per-action setting on the op itself keeps its answer against
// the category of the covered op, and gives way to everything said about the covered op by name. The decision, the
// coverage and the settings' preview agree.
func TestSetByNameHoldsAgainstCategories(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	for _, c := range coverPairs(t, ix) {
		t.Run(c.op.ID+"/"+c.covered.ID, func(t *testing.T) {
			d := callOf(c.connector, c.op)
			pattern := c.covered.ID[:strings.LastIndex(c.covered.ID, ".")] + ".*"
			for _, category := range []core.Outcome{core.OutcomeAsk, core.OutcomeDeny} {
				policy := func(ops, rules string) *Policy {
					return coversPolicy(t, ix, "version: 1\nconnections: { svc: {} }\npermissions: { "+everyCategory(category, nil)+
						", steering: off, services: { svc: { ops: { "+ops+" } } } }\n"+rules)
				}
				own := c.op.ID + ": { permission: allow, categories: " + allCategories + " }"
				if got := decide(policy("", ""), d); got.Outcome != category {
					t.Fatalf("without a setting of its own, %s: %+v", category, got)
				}
				for _, x := range []struct {
					name, ops, rules string
					want             core.Outcome
				}{
					{"nothing by name", own, "", core.OutcomeAllow},
					{"a setting: allow", own + ", " + c.covered.ID + ": { permission: allow, categories: " + allCategories + " }", "", core.OutcomeAllow},
					{"a setting: ask", own + ", " + c.covered.ID + ": { permission: ask, categories: " + allCategories + " }", "", core.OutcomeAsk},
					{"a setting: deny", own + ", " + c.covered.ID + ": deny", "", core.OutcomeDeny},
					{"a rule: ask", own, "rules: [ { id: r, match: { op: { id: [" + c.covered.ID + "] } }, outcome: ask } ]\n", core.OutcomeAsk},
					{"a rule: deny", own, "rules: [ { id: r, match: { op: { id: [" + c.covered.ID + "] } }, outcome: deny } ]\n", core.OutcomeDeny},
					{"a rule with a condition", own, "rules: [ { id: r, match: { op: { id: [" + c.covered.ID + "] } }, when: 'args.no_such == 1', outcome: deny } ]\n", core.OutcomeDeny},
					{"a pattern", own, "rules: [ { id: r, match: { op: { id: [\"" + pattern + "\"] } }, outcome: deny } ]\n", core.OutcomeDeny},
				} {
					p := policy(x.ops, x.rules)
					got := decide(p, d)
					if got.Outcome != x.want || (x.want == core.OutcomeAllow && len(got.DecidedAs) != 0) {
						t.Errorf("category %s, %s: %+v", category, x.name, got)
					}
					cov := p.Coverage(d.Connection, c.op)
					status := map[bool]string{true: core.CoverageRefused, false: core.CoverageCovered}[x.want == core.OutcomeDeny]
					if x.name == "a rule with a condition" {
						status = core.CoverageConditional
					}
					if cov.Status != status {
						t.Errorf("category %s, %s: coverage %+v, want %s", category, x.name, cov, status)
					}
					if x.rules != "" {
						continue
					}
					a := connectionActions(p, d.Connection, []core.OpDef{{Op: c.op}}, "en")
					if effective := cmp.Or(a[0].Effective, a[0].Permission); effective != x.want {
						t.Errorf("category %s, %s: the preview says %s", category, x.name, effective)
					}
				}
			}
		})
	}
}

// TestRepliesAllowedNewMessagesAsk: the default settings with replies allowed.
func TestRepliesAllowedNewMessagesAsk(t *testing.T) {
	ix := NewCoverIndex(catalogManifests(t)...)
	send, reply := op("telegram.message.send", "write", 3, "outward"), op("telegram.message.reply", "write", 3, "outward")
	allowed := "telegram.message.reply: { permission: allow, categories: [write, outward] }"
	for _, x := range []struct {
		name, ops   string
		send, reply core.Outcome
	}{
		{"as set out", "", core.OutcomeAsk, core.OutcomeAsk},
		{"replies allowed", allowed, core.OutcomeAsk, core.OutcomeAllow},
		{"replies allowed, new messages denied", allowed + ", telegram.message.send: deny", core.OutcomeDeny, core.OutcomeDeny},
	} {
		p := coversPolicy(t, ix, "version: 1\nconnections: { telegram: {} }\npermissions: { "+
			everyCategory(core.OutcomeAsk, map[string]core.Outcome{manifest.CategoryRead: core.OutcomeAllow, manifest.CategoryWrite: core.OutcomeAllow})+
			", services: { telegram: { ops: { "+x.ops+" } } } }\n")
		if got := decide(p, desc(conn("telegram"), send)); got.Outcome != x.send {
			t.Errorf("%s: a new message: %+v", x.name, got)
		}
		if got := decide(p, desc(conn("telegram"), reply)); got.Outcome != x.reply {
			t.Errorf("%s: a reply: %+v", x.name, got)
		}
	}
}

// TestAllowRuleByNameHoldsAgainstCategories: an allow rule with the op's exact id does what a per-action setting does;
// one for a pattern or a kind doesn't, nor does one that doesn't match the call.
func TestAllowRuleByNameHoldsAgainstCategories(t *testing.T) {
	a, c := demoOp("github.a.update", "write", 2, "github.c.post"), demoOp("github.c.post", "write", 3)
	c.Effects = []string{"outward"}
	ix := NewCoverIndex(demo(a, c))
	call := desc(op(a.ID, a.Kind, a.Risk))
	for _, x := range []struct {
		match  string
		want   core.Outcome
		status string
	}{
		{"op: { id: [github.a.update] }", core.OutcomeAllow, core.CoverageCovered},
		{"op: { id: [github.b.get, github.a.update] }", core.OutcomeAllow, core.CoverageCovered},
		{"op: { id: [\"github.a.*\"] }", core.OutcomeDeny, core.CoverageRefused},
		{"op: { kind: [write] }", core.OutcomeDeny, core.CoverageRefused},
		{"op: { id: [github.a.update] }, principal: { level: [top] }", core.OutcomeDeny, core.CoverageConditional},
		{"op: { id: [github.a.update] }, connection: [other]", core.OutcomeDeny, core.CoverageRefused},
	} {
		p := coversPolicy(t, ix, "version: 1\nconnections: { github-org: {}, other: {} }\npermissions: { "+
			everyCategory(core.OutcomeAllow, map[string]core.Outcome{manifest.CategoryOutward: core.OutcomeDeny})+
			" }\nrules: [ { id: r, match: { "+x.match+" }, outcome: allow } ]\n")
		if got := decide(p, call); got.Outcome != x.want {
			t.Errorf("%s: %+v", x.match, got)
		}
		if got := p.Coverage(call.Connection, *call.Op); got.Status != x.status {
			t.Errorf("%s: coverage %+v, want %s", x.match, got, x.status)
		}
		acts := connectionActions(p, call.Connection, []core.OpDef{{Op: *call.Op}}, "en")
		if effective := cmp.Or(acts[0].Effective, acts[0].Permission); effective != x.want {
			t.Errorf("%s: the preview says %s", x.match, effective)
		}
	}
}

// TestSetByNameKeepsProtections: a setting on the op itself doesn't lift what isn't a category: the protection against
// steering, a person for a high-risk action, and a setting on the covered op whose categories changed since.
func TestSetByNameKeepsProtections(t *testing.T) {
	a, c := demoOp("github.a.update", "write", 2, "github.c.post"), demoOp("github.c.post", "write", 3)
	c.Effects, c.Flow = []string{"outward"}, []string{"public_sink"}
	policy := func(c manifest.Op, own, more string) *Policy {
		return coversPolicy(t, NewCoverIndex(demo(a, c)), "version: 1\nconnections: { github-org: {} }\npermissions: { "+
			everyCategory(core.OutcomeAsk, nil)+", steering: ask, services: { github-org: { ops: { github.a.update: { permission: "+own+
			", categories: [write] }"+more+" } } } }\n")
	}
	call := desc(op(a.ID, a.Kind, a.Risk))
	if got := decide(policy(c, "allow", ""), call); got.Outcome != core.OutcomeAllow {
		t.Errorf("no steering: %+v", got)
	}
	steered := call
	steered.Session.Taint = core.TaintHigh
	if got := decide(policy(c, "allow", ""), steered); got.Outcome != core.OutcomeAsk || !slices.Equal(got.DecidedAs, []string{c.ID}) {
		t.Errorf("steered: %+v", got)
	}

	risky := c
	risky.Risk, risky.Effects = 4, []string{"outward", "irreversible"}
	if got := decide(policy(risky, "allow", ""), call); got.Outcome != core.OutcomeAllow {
		t.Errorf("allowed by name: %+v", got)
	}
	got := decide(policy(risky, "ask", ""), call)
	if got.Outcome != core.OutcomeAsk || !got.Approvers.HumanOnly || got.Approvers.Reviewers || !got.Approvers.OneTouch {
		t.Errorf("a covered high-risk action, asked for: %+v", got)
	}

	stale := ", github.c.post: { permission: ask, categories: [read] }"
	if got := decide(policy(c, "allow", stale), call); got.Outcome != core.OutcomeAsk {
		t.Errorf("a setting on the covered op, set before its categories changed: %+v", got)
	}
}

// TestSetByNameUnmatched: with nothing said about the covered op, defaults.unmatched doesn't count against an op that is
// set by name either.
func TestSetByNameUnmatched(t *testing.T) {
	a, c := demoOp("github.a.list", "read", 1, "github.c.get"), demoOp("github.c.get", "read", 1)
	c.Explicit = true // no category's allow reaches it, so nothing matches
	call := desc(op(a.ID, a.Kind, a.Risk))
	for rule, want := range map[string]core.Outcome{
		"op: { id: [github.a.list] }": core.OutcomeAllow, "op: { id: [\"github.a.*\"] }": core.OutcomeDeny,
	} {
		p := coversPolicy(t, NewCoverIndex(demo(a, c)), "version: 1\nconnections: { github-org: {} }\npermissions: { read: allow, write: allow, outward: allow, high_risk: allow }\n"+
			"rules: [ { id: r, match: { "+rule+" }, outcome: allow } ]\n")
		got, cov := decide(p, call), p.Coverage(call.Connection, *call.Op)
		if got.Outcome != want || (cov.Status == core.CoverageCovered) != (want == core.OutcomeAllow) {
			t.Errorf("%s: %+v, coverage %+v", rule, got, cov)
		}
	}
}

// TestSetByNameRawRequest: a raw request that may be one of two ops is held by the category of what either covers,
// unless each of the two is set by name.
func TestSetByNameRawRequest(t *testing.T) {
	a, b, c := demoOp("github.a.update", "write", 2, "github.c.post"), demoOp("github.b.update", "write", 2, "github.c.post"), demoOp("github.c.post", "write", 3)
	c.Effects = []string{"outward"}
	call := desc(op(a.ID, a.Kind, a.Risk))
	call.Tier, call.HTTP = core.TierHTTP, &core.HTTPRef{Method: "POST", Path: "/repos/acme/api/things"}
	call.Op.ClassifiedBy, call.Op.Candidates = manifest.ByOp, []string{"github.a.update@1", "github.b.update@1"}
	set := func(id string) string { return id + ": { permission: allow, categories: [write] }" }
	for ops, want := range map[string]core.Outcome{
		set(a.ID): core.OutcomeAsk, set(b.ID): core.OutcomeAsk, set(a.ID) + ", " + set(b.ID): core.OutcomeAllow,
	} {
		p := coversPolicy(t, NewCoverIndex(demo(a, b, c)), "version: 1\nconnections: { github-org: {} }\npermissions: { "+
			everyCategory(core.OutcomeAllow, map[string]core.Outcome{manifest.CategoryOutward: core.OutcomeAsk})+", services: { github-org: { ops: { "+ops+" } } } }\n")
		if got := decide(p, call); got.Outcome != want {
			t.Errorf("%s: %+v", ops, got)
		}
	}
}

// TestCoverageAgreesWithDecisions: under policies put together at random, no call of an op shown as covered is refused
// and none of one shown as refused or without a rule is allowed.
func TestCoverageAgreesWithDecisions(t *testing.T) {
	a, b, c := demoOp("github.a.update", "write", 2, "github.b.post", "github.c.get"), demoOp("github.b.post", "write", 3, "github.c.get"), demoOp("github.c.get", "read", 1)
	b.Effects = []string{"outward"}
	ix := NewCoverIndex(demo(a, b, c))
	ids := []string{a.ID, b.ID, c.ID}
	check := func(rt *rapid.T) {
		pick := func(s ...string) string { return rapid.SampledFrom(s).Draw(rt, "choice") }
		src := "version: 1\nconnections: { github-org: {} }\npermissions: { steering: off"
		for _, cat := range []string{"read", "write", "outward", "high_risk"} {
			src += ", " + cat + ": " + pick("allow", "ask", "deny")
		}
		var ops, rules []string
		for _, id := range ids {
			if pick("set", "", "") != "" {
				ops = append(ops, id+": { permission: "+pick("allow", "ask", "deny")+", categories: "+pick("[read]", allCategories)+" }")
			}
		}
		for i := range rapid.IntRange(0, 3).Draw(rt, "rules") {
			outcome := pick("allow", "allow", "ask", "deny")
			rule := "{ id: r" + strconv.Itoa(i) + ", match: { op: { id: [" + pick(append(ids, "\"github.a.*\"", "\"github.*\"")...) + "] } }, outcome: " + outcome
			if outcome == "ask" {
				rule += ", approvers: { roles: [" + pick("admin", "sec", "admin, sec") + "] }"
			}
			rules = append(rules, rule+pick("", "", ", when: 'principal.dpop'")+" }")
		}
		src += ", services: { github-org: { ops: { " + strings.Join(ops, ", ") + " } } } }\nrules: [ " + strings.Join(rules, ", ") + " ]\n"
		p := coversPolicy(t, ix, src)
		for _, o := range []manifest.Op{a, b, c} {
			cov := p.Coverage(desc().Connection, coveredRef(o))
			for _, dpop := range []bool{false, true} {
				d := desc(op(o.ID, o.Kind, o.Risk, o.Effects...))
				d.Principal.DPoP = dpop
				refused := decide(p, d).Outcome == core.OutcomeDeny
				if cov.Status == core.CoverageCovered && refused || !refused && (cov.Status == core.CoverageRefused || cov.Status == core.CoverageNeedsRule) {
					rt.Fatalf("%s, dpop %v: refused %v, coverage %+v, decision %+v\n%s", o.ID, dpop, refused, cov, decide(p, d), src)
				}
			}
		}
	}
	for range 20 {
		rapid.Check(t, check)
	}
}

// TestAskByNameIsALooseningForWhatIsCovered: an ask override takes the place of a denied category of what its op covers,
// so setting one is a loosening then, and only then.
func TestAskByNameIsALooseningForWhatIsCovered(t *testing.T) {
	a, c := demoOp("github.a.update", "write", 2, "github.c.post"), demoOp("github.c.post", "write", 3)
	c.Effects = []string{"outward"}
	explicit := c
	explicit.Explicit = true
	for _, x := range []struct {
		name     string
		covered  manifest.Op
		settings string
		want     bool
	}{
		{"the covered op's category denies", c, "read: ask, write: ask, outward: deny, high_risk: ask", true},
		{"another category denies", c, "read: ask, write: ask, outward: ask, high_risk: deny", false},
		{"messages sent as a person are denied", c, "read: ask, write: ask, outward: ask, high_risk: ask, send_as_you: deny", true},
		{"no category reached the covered op", explicit, "read: ask, write: ask, outward: allow, high_risk: ask", true},
	} {
		s := &Store{}
		s.UseCovers(NewCoverIndex(demo(a, x.covered)))
		ix := s.withCovered(opCategoriesOf([]core.PermissionConnection{{Connection: desc().Connection,
			Ops: []core.OpDef{{Op: coveredRef(a)}, {Op: coveredRef(x.covered)}}}}))
		doc := func(ops string) *Document {
			d, err := documentNamed([]byte("version: 1\nconnections: { github-org: {} }\npermissions: { " + x.settings +
				", services: { github-org: { ops: { " + ops + " } } } }\n"))
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		reasons := wideningReasons(doc(""), doc("github.a.update: { permission: ask, categories: [write] }"), ix)
		if (len(reasons) > 0) != x.want {
			t.Errorf("%s: %v", x.name, reasons)
		}
	}
}
