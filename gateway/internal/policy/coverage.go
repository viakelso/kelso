package policy

import (
	"context"
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
)

// The matchers that decide per call, as Coverage names them.
const (
	condPrincipal = "principal"
	condSession   = "session"
	condFiles     = "files"
	condTargets   = "targets"
	condArgs      = "args"
	condWhen      = "when"
)

// conditions names the rule's matchers that only a call can settle: who calls, the session's taint, the file, the
// targets, the arguments and the CEL condition.
func (c *compiledRule) conditions() []string {
	var out []string
	if c.hasPrincipal {
		out = append(out, condPrincipal)
	}
	if c.sessTaints != nil {
		out = append(out, condSession)
	}
	if c.files != nil {
		out = append(out, condFiles)
	}
	if len(c.targets) > 0 {
		out = append(out, condTargets)
	}
	if len(c.args) > 0 {
		out = append(out, condArgs)
	}
	if c.when != nil {
		out = append(out, condWhen)
	}
	return out
}

// Coverage is what p does with a call of op on con before its caller, arguments or conditions are known (a
// connection page's "needs a rule"), as Evaluate decides it. It runs the engine's own call matchers (connection,
// tier, action, op id globs, kind, risk, effects and flow), so a glob or a kind-only rule counts, and the permission
// settings' rule is the one a decision generates (a category's allow skips an explicit op). A rule with matchers only a
// call settles (its conditions) may or may not match; one without matches every call. So:
//
//   - the hard invariants a call can't change come first: a connection without an entry, and a write on a
//     connection whose ceiling is access: read, are refused whatever the rules say;
//   - the outcome of a call no conditional rule matches is the most restrictive unconditional rule's, or
//     defaults.unmatched when none matches (listed as the rule defaults.unmatched);
//   - when that outcome is deny, the op is refused (a deny rule) or needs a rule (defaults.unmatched), unless a
//     conditional allow or ask can match: then it is conditional;
//   - when it is allow or ask, the op is covered, unless a conditional deny can match, or the asking rules'
//     approver sets can intersect to nobody once a conditional asking rule joins: then it is conditional; an
//     unconditional asking set that is already empty refuses every call (no_eligible_approver).
//
// The floor only raises allow to ask, so it never changes the status. Checks that depend on the caller alone (the
// level, a personal connection's owner, the taint gate) are not part of it.
//
// As a call is decided as every op its op covers, the coverage is the strictest among them, with the rules of all, and
// the approver sets of all their asking rules intersect as those of one op do; DecidedAs names the covered ops that
// make it stricter than the op itself. An op set by name keeps that against a category of what it covers, as in Evaluate.
// What only some calls reach (covers_when) makes it conditional at most, and its rules carry the condition args.
func (p *Policy) Coverage(con core.ConnectionRef, op core.OpRef) core.OpCoverage {
	c := p.coverage(con, op, coverOwn)
	own, always, sometimes, out := c.OpCoverage, c.always, c.sometimes, c.OpCoverage
	name := func(id string) {
		if !slices.Contains(out.DecidedAs, id) {
			out.DecidedAs = append(out.DecidedAs, id)
		}
	}
	var asks []string // the covered ops with an asking rule
	set, maySet := c.setByName(op.ID)
	for _, c := range p.covers.Covered(op.ID) {
		o := p.coverage(con, c.OpRef, coverCovered)
		if set || maySet {
			named := p.coverage(con, c.OpRef, coverNamedOnly)
			if !set {
				// The rule that sets the op by name may match a call or not, and the category counts only when it doesn't.
				named.sometimes = append(append(named.sometimes, o.always...), o.sometimes...)
				named.Rules = o.Rules
				if named.Status != o.Status {
					named.Status, named.Reason = core.CoverageConditional, ""
				}
			}
			o = named
		}
		if len(c.when) > 0 {
			// Only some calls reach it, so none of its rules matches every call, and it closes the op for those at most.
			o.always, o.sometimes = nil, append(o.always, o.sometimes...)
			for i, r := range o.Rules {
				if !slices.Contains(r.Conditions, condArgs) {
					o.Rules[i].Conditions = append(r.Conditions, condArgs)
				}
			}
			if coverageStrictness(o.Status) > coverageStrictness(core.CoverageConditional) {
				o.Status, o.Reason = core.CoverageConditional, ""
			}
		}
		for _, r := range o.Rules {
			if !slices.ContainsFunc(out.Rules, func(h core.RuleCoverage) bool { return h.ID == r.ID }) {
				out.Rules = append(out.Rules, r)
			}
		}
		always, sometimes = append(always, o.always...), append(sometimes, o.sometimes...)
		if anyAsks(o.always) || anyAsks(o.sometimes) {
			asks = append(asks, c.ID)
		}
		if coverageStrictness(o.Status) <= coverageStrictness(own.Status) {
			continue
		}
		name(c.ID)
		if coverageStrictness(o.Status) > coverageStrictness(out.Status) {
			out.Status, out.Reason = o.Status, o.Reason
		}
	}
	if len(asks) == 0 || out.Status != core.CoverageCovered && out.Status != core.CoverageConditional {
		return out
	}
	switch {
	case intersectApprovers(always).empty:
		out.Status, out.Reason = core.CoverageRefused, noApprover
	case out.Status == core.CoverageCovered && intersectApprovers(append(slices.Clone(always), sometimes...)).empty:
		out.Status = core.CoverageConditional
	default:
		return out
	}
	for _, id := range asks {
		name(id)
	}
	return out
}

// noApprover is the coverage's reason when no one could approve a call.
const noApprover = "the approver sets of the asking rules intersect to nobody"

// anyAsks reports whether one of the rules asks.
func anyAsks(rs []*compiledRule) bool {
	return slices.ContainsFunc(rs, func(r *compiledRule) bool { return r.restrictive && r.outcome != core.OutcomeDeny })
}

// coverageStrictness orders coverage statuses: a higher one leaves less to call.
func coverageStrictness(status string) int {
	switch status {
	case core.CoverageCovered:
		return 0
	case core.CoverageConditional:
		return 1
	case core.CoverageNeedsRule:
		return 2
	default:
		return 3
	}
}

// coverSide says what coverage looks at an op as.
type coverSide int

const (
	coverOwn       coverSide = iota // the op called; only then does a read-only connection refuse it (hardInvariants)
	coverCovered                    // an op it covers
	coverNamedOnly                  // the same, when the op called is set by name (decideSide.namedOnly)
)

// opCoverage is Coverage of one op alone.
type opCoverage struct {
	core.OpCoverage
	always, sometimes []*compiledRule // the rules that match every call of it, and those that may
	set               bool            // a per-action setting decides on it
}

// setByName reports whether every call of the op id is one somebody set by name (evaluated.set), and whether some may be.
func (o opCoverage) setByName(id string) (always, sometimes bool) {
	byName := func(r *compiledRule) bool { return r.allowsByName(id) }
	return o.set || slices.ContainsFunc(o.always, byName), slices.ContainsFunc(o.sometimes, byName)
}

func (p *Policy) coverage(con core.ConnectionRef, op core.OpRef, side coverSide) (out opCoverage) {
	d := core.Descriptor{Connection: con, Tier: core.TierOp, Action: core.ActionCall, Op: &op}
	out.OpCoverage = core.OpCoverage{Op: op.ID, Status: core.CoverageNeedsRule, Rules: []core.RuleCoverage{}}
	norm, ok := normaliseDescriptor(&d)
	cc := p.conns[entryKey(con)]
	switch {
	case !ok:
		out.Status, out.Reason = core.CoverageRefused, "the call can't be described"
		return out
	case cc == nil:
		out.Status, out.Reason = core.CoverageRefused, "the connection has no entry in the policy"
		return out
	case side == coverOwn && con.Access == "read" && norm.write:
		out.Status, out.Reason = core.CoverageRefused, "the connection is read-only (access: read)"
		return out
	}
	add := func(r *compiledRule) {
		if !r.callMatches(&d) {
			return
		}
		rc := core.RuleCoverage{ID: r.id, Outcome: r.outcome, Preset: r.generated, Conditions: r.conditions()}
		out.Rules = append(out.Rules, rc)
		if len(rc.Conditions) == 0 {
			out.always = append(out.always, r)
		} else {
			out.sometimes = append(out.sometimes, r)
		}
	}
	for _, r := range p.workspace {
		add(r)
	}
	for _, r := range cc.rules {
		add(r)
	}
	if pr := p.permissionRule(&d, norm, descriptorCategories(&d, norm)); pr.rule != nil && (side != coverNamedOnly || pr.named) {
		out.set = pr.set
		add(pr.rule) // the permission settings' generated rule matches every call
	}
	always, sometimes := out.always, out.sometimes
	base := p.unmatched
	if len(always) > 0 || side == coverNamedOnly {
		base = core.OutcomeAllow
		for _, r := range always {
			if r.outcome.Restrictiveness() > base.Restrictiveness() {
				base = r.outcome
			}
		}
	} else {
		out.Rules = append(out.Rules, core.RuleCoverage{ID: unmatchedRuleID, Outcome: p.unmatched})
	}
	opens, refuses := false, false
	for _, r := range sometimes {
		if r.outcome == core.OutcomeDeny {
			refuses = true
		} else {
			opens = true
		}
	}
	switch {
	case base == core.OutcomeDeny && len(always) > 0:
		out.Status = core.CoverageRefused
	case base == core.OutcomeDeny && opens:
		out.Status = core.CoverageConditional
	case base == core.OutcomeDeny:
		out.Status = core.CoverageNeedsRule
	case anyAsks(always) && intersectApprovers(always).empty:
		out.Status, out.Reason = core.CoverageRefused, noApprover
	case refuses || anyAsks(sometimes) && intersectApprovers(append(slices.Clone(always), sometimes...)).empty:
		out.Status = core.CoverageConditional
	default:
		out.Status = core.CoverageCovered
	}
	return out
}

// Coverage implements core.PolicyStore: the coverage of ops on con under a draft, or the active version when source
// is empty.
func (s *Store) Coverage(ctx context.Context, wsp core.WorkspaceID, source string, con core.ConnectionRef, ops []core.OpRef) ([]core.OpCoverage, error) {
	var p *Policy
	if source == "" {
		var err error
		if p, err = s.ActivePolicy(ctx, wsp); err != nil {
			return nil, err
		}
	} else {
		_, _, draft, err := s.parseSource(ctx, wsp, source)
		if err != nil {
			return nil, invalid(err)
		}
		p = draft
	}
	out := make([]core.OpCoverage, len(ops))
	for i, op := range ops {
		out[i] = p.Coverage(con, op)
	}
	return out, nil
}
