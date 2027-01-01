package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// Deny codes in core.Decision.DenyCode.
const (
	DenyPolicy        = string(problem.PolicyDenied)
	DenyFloor         = string(problem.FloorDenied)
	DenyTaint         = string(problem.TaintDenied)
	DenyNoApprover    = string(problem.NoEligibleApprover)
	DenyCeiling       = string(problem.CeilingDenied)
	maxChainDepth     = 8
	unmatchedRuleID   = "defaults.unmatched"
	policyErrorRuleID = "policy.unavailable"
)

// Source gives the engine compiled policies. The database-backed Store implements it; tests use StaticSource.
type Source interface {
	// ActivePolicy returns the workspace's active policy.
	ActivePolicy(ctx context.Context, wsp core.WorkspaceID) (*Policy, error)
	// LatestPolicy is ActivePolicy as the database has it now, never from a cache.
	LatestPolicy(ctx context.Context, wsp core.WorkspaceID) (*Policy, error)
	// PolicyByHash returns the policy with this version hash.
	PolicyByHash(ctx context.Context, wsp core.WorkspaceID, hash [32]byte) (*Policy, error)
}

// Engine implements core.PolicyEngine over a Source.
type Engine struct {
	src    Source
	opts   []Option // for drafts
	mu     sync.Mutex
	drafts map[[32]byte]*Policy // compiled drafts by the hash of their bytes; small and bounded
}

var _ core.PolicyEngine = (*Engine)(nil)

// NewEngine returns an engine reading policies from src. opts apply to drafts; give it the same WithTargetCanon as
// the store.
func NewEngine(src Source, opts ...Option) *Engine {
	return &Engine{src: src, opts: opts, drafts: map[[32]byte]*Policy{}}
}

const maxDrafts = 32

// Decide implements core.PolicyEngine. It never fails: a policy that can't be loaded yields deny.
func (e *Engine) Decide(ctx context.Context, d core.Descriptor, dc core.DecisionContext) core.Decision {
	p, err := e.policyFor(ctx, d.Workspace, dc)
	if err != nil {
		return unavailable(d, err)
	}
	return Evaluate(p, d, dc).Decision
}

// Explain implements core.PolicyEngine: every matched rule, the floor, taint and hard-invariant effects and the
// final decision, for `kelso policy explain`.
func (e *Engine) Explain(ctx context.Context, d core.Descriptor, dc core.DecisionContext) (core.Explanation, error) {
	p, err := e.policyFor(ctx, d.Workspace, dc)
	if err != nil {
		return core.Explanation{}, err
	}
	x := Evaluate(p, d, dc)
	x.Content = p.ExplainContent(d)
	return x, nil
}

func unavailable(d core.Descriptor, err error) core.Decision {
	code := DenyPolicy
	if errors.Is(err, store.ErrBusy) { // nothing decided against the call: it is refused, but worth repeating
		code = string(problem.Transient)
	}
	return core.Decision{
		Outcome: core.OutcomeDeny, Rules: []string{policyErrorRuleID}, DenyCode: code,
		Reasons: []string{"the policy could not be loaded; denied"}, Taint: effectiveTaint(d.Session.Taint),
	}
}

// policyFor picks the draft, the pinned version or the active policy.
func (e *Engine) policyFor(ctx context.Context, wsp core.WorkspaceID, dc core.DecisionContext) (*Policy, error) {
	if len(dc.Draft) > 0 {
		return e.draft(dc.Draft)
	}
	if e.src == nil {
		return nil, kelso.New(problem.NotFound, "no policy source")
	}
	if dc.PolicyVersion != ([32]byte{}) {
		return e.src.PolicyByHash(ctx, wsp, dc.PolicyVersion)
	}
	if dc.Latest {
		return e.src.LatestPolicy(ctx, wsp)
	}
	return e.src.ActivePolicy(ctx, wsp)
}

// draft compiles a draft document: its JSON, or a JSON string holding the YAML source.
func (e *Engine) draft(raw json.RawMessage) (*Policy, error) {
	key := sha256.Sum256(raw)
	e.mu.Lock()
	p, ok := e.drafts[key]
	e.mu.Unlock()
	if ok {
		return p, nil
	}
	src := []byte(raw)
	if t := bytes.TrimSpace(raw); len(t) > 0 && t[0] == '"' {
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return nil, kelso.Wrap(problem.InvalidInput, err, "draft: invalid JSON string")
		}
		src = []byte(s)
	}
	doc, err := parseDocument(src)
	if err != nil {
		return nil, kelso.Wrap(problem.InvalidInput, err, err.Error())
	}
	p, err = Compile(doc, e.opts...)
	if err != nil {
		return nil, kelso.Wrap(problem.InvalidInput, err, err.Error())
	}
	e.mu.Lock()
	if len(e.drafts) >= maxDrafts {
		clear(e.drafts)
	}
	e.drafts[key] = p
	e.mu.Unlock()
	return p, nil
}

// StaticSource serves fixed compiled policies; for tests and for `kelso policy test` fixtures.
type StaticSource struct {
	mu       sync.RWMutex
	active   map[core.WorkspaceID]*Policy
	versions map[[32]byte]*Policy
}

// NewStaticSource returns an empty static source.
func NewStaticSource() *StaticSource {
	return &StaticSource{active: map[core.WorkspaceID]*Policy{}, versions: map[[32]byte]*Policy{}}
}

// Set makes p the workspace's active policy.
func (s *StaticSource) Set(wsp core.WorkspaceID, p *Policy) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active[wsp] = p
	s.versions[p.hash] = p
}

// ActivePolicy implements Source.
func (s *StaticSource) ActivePolicy(_ context.Context, wsp core.WorkspaceID) (*Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.active[wsp]; ok {
		return p, nil
	}
	return nil, kelso.New(problem.NotFound, "no active policy")
}

// LatestPolicy implements Source.
func (s *StaticSource) LatestPolicy(ctx context.Context, wsp core.WorkspaceID) (*Policy, error) {
	return s.ActivePolicy(ctx, wsp)
}

// PolicyByHash implements Source.
func (s *StaticSource) PolicyByHash(_ context.Context, _ core.WorkspaceID, h [32]byte) (*Policy, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if p, ok := s.versions[h]; ok {
		return p, nil
	}
	return nil, kelso.New(problem.NotFound, "no such policy version")
}

// Evaluate decides one descriptor against a compiled policy in the order of 07 (Outcomes and evaluation):
//
//  1. collect every rule whose structured matchers and `when` hold (a `when` that errors or runs over its cost
//     budget fails closed: it counts as matched for deny, ask and ask_judge rules and as not matched for allow);
//  2. the most restrictive outcome wins (deny > ask > ask_judge > allow); approver specs of the asking rules are
//     intersected;
//  3. no match → defaults.unmatched;
//  4. ask_judge becomes ask (there is no judge);
//  5. the floor may raise the outcome; the one relaxation lets a top token call an op listed in its connection's
//     top_direct as allow;
//  6. the taint gate may raise the outcome, when the protection against steering is on for the connection;
//  7. hard invariants may only lower it to deny;
//  8. an empty approver intersection turns ask into deny (no_eligible_approver);
//  9. when re-deciding an approved call (DecisionContext.Approved), ask counts as approved: allow.
//
// The descriptor's values never appear in reasons.
//
// A call is decided as its op and as every op that op covers (WithCovers; one covered only for some calls, when this
// call uses that part of the input), and a raw request whose route several ops share, with nothing in it to pick one
// (core.OpRef.Candidates), as each of them and what they cover. One whose path is an op's but for a "/" at its end is decided as
// that op too (core.OpRef.Near). The strictest decision stands: a rule or a per-action
// override on any of the ops reaches the call. An op somebody set by name keeps that against a mere category of what it
// covers (decideSide.namedOnly). When the strictest is ask, every op that asks is joined in as asking rules are
// (intersectApprovers): the approver sets intersect, the largest quorum, the shortest expiry, a person with a passkey
// or one touch when any asks for it; sets that intersect to nobody deny.
// Decision.DecidedAs names the covered ops whose rules are part of the answer, and those of a raw request that counts as several or
// as one besides what its path is: the request itself doesn't show which they are.
//
// A direct call in a managed workspace, with the token its product got for the user, is decided as if nothing had been
// read: what the session read is recorded and shown, but changes no answer (37 Which work session a token has).
func Evaluate(p *Policy, d core.Descriptor, dc core.DecisionContext) core.Explanation {
	if d.Principal.Ceiling == nil || d.Principal.Derived {
		return evaluateAll(p, d, dc)
	}
	read := effectiveTaint(d.Session.Taint)
	d.Session.Taint, d.Session.ConfMax, d.Session.ReadSources = core.TaintNone, "public", nil
	x := evaluateAll(p, d, dc)
	x.Decision.Taint = read
	return x
}

func evaluateAll(p *Policy, d core.Descriptor, dc core.DecisionContext) core.Explanation {
	as, ok := p.decideAs(&d, dc)
	if !ok {
		// A candidate that can't be read is an op the request might be and the policy can't decide as: deny.
		return hardDescriptor(p, "a candidate op of the request's route can't be read")
	}
	if len(as) < 2 {
		return evaluate(p, d, dc, decideSide{}).Explanation
	}
	each := dc
	each.Approved = false // counted once, on the joined decision
	xs := make([]evaluated, 0, len(as))
	best, highRisk, set := 0, false, map[string]bool{}
	for i := range as {
		one := d
		one.Op = &as[i].op
		var side decideSide
		if as[i].coveredBy != "" {
			// The call stays as risky as it is whichever covered op's rule asks (humanOnly). Its own ops come first.
			side = decideSide{covered: true, risky: highRisk, namedOnly: p.setBesides(as, set, as[i].op.ID)}
		}
		xs = append(xs, evaluate(p, one, each, side))
		if !side.covered {
			highRisk = highRisk || slices.Contains(xs[i].Categories, manifest.CategoryHighRisk)
			set[one.Op.ID] = xs[i].set
		}
		if xs[i].Decision.Outcome.Restrictiveness() > xs[best].Decision.Outcome.Restrictiveness() {
			best = i
		}
	}
	x := xs[best].Explanation
	dec := &x.Decision
	dec.Rules = slices.Clone(dec.Rules)
	dec.Reasons = slices.Clone(dec.Reasons)
	x.Categories, dec.Categories = xs[0].Categories, xs[0].Decision.Categories
	name := func(a decidedOp) {
		if slices.Contains(dec.DecidedAs, a.op.ID) {
			return
		}
		// The login's own limit is about what kind of action a request is, whichever op it counts as.
		if a.coveredBy == "" && (!a.oneOf || dec.Outcome == core.OutcomeAllow || slices.Contains(dec.Rules, core.RuleMay)) {
			return
		}
		dec.DecidedAs = append(dec.DecidedAs, a.op.ID)
		if a.coveredBy != "" {
			dec.Reasons = append(dec.Reasons, "decided as "+a.op.ID+", which "+a.coveredBy+" covers")
		}
	}
	name(as[best])
	if dec.Outcome == core.OutcomeAsk {
		for i, o := range xs {
			if i != best && o.Decision.Outcome == core.OutcomeAsk && dec.Outcome == core.OutcomeAsk {
				joinAsk(&x, o.Explanation)
				name(as[i])
			}
		}
	}
	for i, o := range xs {
		// The covered op's category doesn't ask here, but what it says about who may approve a high-risk action holds.
		if o.person && dec.Outcome == core.OutcomeAsk {
			dec.Floor = true
			dec.Approvers.HumanOnly, dec.Approvers.Reviewers, dec.Approvers.AllowSelf = true, false, false
			dec.Approvers.OneTouch = dec.Approvers.OneTouch || p.perms.HighRiskTouch != HighRiskTouchGroup
			name(as[i])
		}
	}
	if len(d.Op.Candidates) > 1 {
		dec.Reasons = append(dec.Reasons,
			"several ops share the request's route; it is decided as the strictest of "+strings.Join(d.Op.Candidates, ", "))
	}
	if d.Op.Near != nil {
		dec.Reasons = append(dec.Reasons, "the path is "+d.Op.Near.ID+`'s but for the "/" at its end; it is decided as that too`)
	}
	if dc.Approved && dec.Outcome == core.OutcomeAsk {
		countApproval(dec)
	}
	return x
}

// decidedOp is one op a call is decided as.
type decidedOp struct {
	op        core.OpRef
	coveredBy string // the op of the call that covers it; empty for the call's own op or a candidate
	oneOf     bool   // one of several ops a raw request counts as, or its Near
}

// decideAs lists the ops a call of op is decided as: the op itself, or each candidate of a raw request's route, and its Near, then
// what they cover and the call reaches (coveredOp.reachedBy). ok is false when a candidate can't be read.
func (p *Policy) decideAs(d *core.Descriptor, dc core.DecisionContext) (as []decidedOp, ok bool) {
	op := d.Op
	if op == nil {
		return nil, true
	}
	for i, op := range []*core.OpRef{op, op.Near} {
		if op == nil {
			continue
		}
		if len(op.Candidates) < 2 {
			as = append(as, decidedOp{op: *op, oneOf: i > 0})
			continue
		}
		for _, ref := range op.Candidates {
			id, v, err := manifest.ParseOpRef(ref)
			if err != nil {
				return nil, false
			}
			o := *op
			o.ID, o.Version, o.Candidates = id, v, nil
			as = append(as, decidedOp{op: o, oneOf: true})
		}
	}
	for _, own := range slices.Clone(as) {
		for _, c := range p.covers.Covered(own.op.ID) {
			if dc.Listing && len(c.when) > 0 || !c.reachedBy(d) {
				continue
			}
			if slices.ContainsFunc(as, func(a decidedOp) bool { return a.op.ID == c.ID && a.op.Version == c.Version }) {
				continue
			}
			c.ClassifiedBy = own.op.ClassifiedBy
			as = append(as, decidedOp{op: c.OpRef, coveredBy: own.op.ID})
		}
	}
	return as, true
}

// countApproval re-decides an ask with the approval counted.
func countApproval(dec *core.Decision) {
	dec.Outcome = core.OutcomeAllow
	dec.Reasons = append(dec.Reasons, "approved: the approval is counted")
}

// hardDescriptor is the decision on a descriptor the policy can't decide: deny.
func hardDescriptor(p *Policy, why string) core.Explanation {
	var x core.Explanation
	x.Decision = core.Decision{Outcome: core.OutcomeDeny, DenyCode: DenyPolicy, PolicyVersion: p.hash,
		Rules: []string{"hard.descriptor"}, Reasons: []string{"the request descriptor is incomplete"}}
	x.Matched = []core.RuleExplanation{}
	x.Hard = []string{why}
	return x
}

// joinAsk joins another candidate's ask into x's (both ask): its rules, reasons and matches, and its approvers as
// asking rules intersect (intersectApprovers), with what the floor sets (a person with a passkey, one touch) held
// when either sets it. Approver sets that intersect to nobody turn the ask into deny (no_eligible_approver).
func joinAsk(x *core.Explanation, o core.Explanation) {
	dec, od := &x.Decision, o.Decision
	for _, r := range od.Rules {
		if !slices.Contains(dec.Rules, r) {
			dec.Rules = append(dec.Rules, r)
		}
	}
	for _, r := range od.Reasons {
		if !slices.Contains(dec.Reasons, r) {
			dec.Reasons = append(dec.Reasons, r)
		}
	}
	for _, m := range o.Matched {
		if !slices.ContainsFunc(x.Matched, func(e core.RuleExplanation) bool { return e.ID == m.ID }) {
			x.Matched = append(x.Matched, m)
		}
	}
	dec.Floor = dec.Floor || od.Floor
	dec.NoBatch = dec.NoBatch || od.NoBatch
	if od.ExpiresIn > 0 && (dec.ExpiresIn == 0 || od.ExpiresIn < dec.ExpiresIn) {
		dec.ExpiresIn = od.ExpiresIn
	}
	a, b := dec.Approvers, od.Approvers
	out := core.ApproverSpec{Reviewers: a.Reviewers && b.Reviewers, AllowSelf: a.AllowSelf && b.AllowSelf,
		Min: max(a.Min, b.Min), HumanOnly: a.HumanOnly || b.HumanOnly, OneTouch: a.OneTouch || b.OneTouch}
	out.KelsoPageOnly, out.ClientStepUp = joinClientApproval(a, b)
	explicit := func(s core.ApproverSpec) bool { return len(s.Roles) > 0 || len(s.Users) > 0 || s.ConnectionOwner }
	switch {
	case !explicit(b):
		out.Roles, out.Users, out.ConnectionOwner = a.Roles, a.Users, a.ConnectionOwner
	case !explicit(a):
		out.Roles, out.Users, out.ConnectionOwner = b.Roles, b.Users, b.ConnectionOwner
	default:
		for _, r := range a.Roles {
			if slices.Contains(b.Roles, r) {
				out.Roles = append(out.Roles, r)
			}
		}
		for _, u := range a.Users {
			if slices.Contains(b.Users, u) {
				out.Users = append(out.Users, u)
			}
		}
		out.ConnectionOwner = a.ConnectionOwner && b.ConnectionOwner
		if len(out.Roles) == 0 && len(out.Users) == 0 && !out.ConnectionOwner {
			dec.Outcome = core.OutcomeDeny
			dec.DenyCode = DenyNoApprover
			dec.Approvers = core.ApproverSpec{}
			dec.ExpiresIn = 0
			dec.Reasons = append(dec.Reasons, "the approver sets of the asking rules intersect to nobody")
			return
		}
	}
	if out.HumanOnly {
		out.Reviewers, out.AllowSelf = false, false
	}
	dec.Approvers = out
}

// setBesides reports whether every op of the call that covers the op id has a setting of its own (evaluated.set).
func (p *Policy) setBesides(as []decidedOp, set map[string]bool, id string) bool {
	for _, a := range as {
		if a.coveredBy == "" && !set[a.op.ID] &&
			slices.ContainsFunc(p.covers.Covered(a.op.ID), func(o coveredOp) bool { return o.ID == id }) {
			return false
		}
	}
	return true
}

// decideSide says what evaluate decides a call as. The zero value is its own op, or a candidate of its raw route.
type decideSide struct {
	covered bool // an op its own op covers
	risky   bool // covered, of a high-risk call: a person decides an ask, whatever the covered op's class
	// namedOnly: covered, and somebody set the call's own op by name (evaluated.set). What was set for the covered op's
	// category, or for ops nothing matches, then doesn't count; what was said about the covered op itself does.
	namedOnly bool
}

// evaluated is the decision on a call as one op.
type evaluated struct {
	core.Explanation
	set    bool // a per-action setting, or an allow rule with the op's exact id, decides on this op by name
	person bool // namedOnly, and the category left out would have a person approve a high-risk action
}

// evaluate decides a call as one op. Which op may be called is a question about the call's own op; which rules and
// protections its effects meet is one about everything it covers too. So each step has a side:
//
//	rules                                   both: they speak about what an op does, and hold for whatever does it
//	permission settings, unmatched          both; for a covered op only its per-action setting when the call's own op is
//	                                        set by name (decideSide.namedOnly)
//	floor for unknown writes                own only: such a request has no op, so nothing is covered
//	floor for detokenize and release        own only: it is the call's action, the same whatever is covered
//	a person for high-risk asks             both: from the call's own class or the covered op's
//	top_direct                              each op's own entry: it relaxes that op's ask from the settings, and never
//	                                        lifts the ask of another one, as an allow doesn't
//	taint gate                              both: it looks at effects (a public sink, a write), which are shared
//	the permissions of an app's ceiling     both: they speak about what a call does, and no setting by name is an answer
//	                                        to them
//	files                                   own only: the file is the call's, and so is the transfer's direction
//	hard invariants                         own only: see hardInvariants
//	approver sets that intersect to nobody  both: they come from the rules
func evaluate(p *Policy, d core.Descriptor, dc core.DecisionContext, side decideSide) evaluated {
	var x evaluated
	dec := &x.Decision
	dec.PolicyVersion = p.hash
	taint := effectiveTaint(d.Session.Taint)
	dec.Taint = taint
	dec.Rules = []string{}
	dec.Reasons = []string{}

	norm, ok := normaliseDescriptor(&d)
	if !ok {
		dec.Outcome = core.OutcomeDeny
		dec.DenyCode = DenyPolicy
		dec.Rules = []string{"hard.descriptor"}
		dec.Reasons = []string{"the request descriptor is incomplete"}
		x.Hard = append(x.Hard, "descriptor: unknown tier or missing op")
		return x
	}

	// 1. Matching rules.
	var act *celActivation
	budget := decisionBudget
	var matched, noRole []*compiledRule // noRole: those that hold because an agent of the workspace has no role
	ofWorkspace := d.Principal.Of() == core.OfWorkspace
	consider := func(r *compiledRule) {
		if !r.structural(&d) || dc.Listing && r.forInput() {
			return
		}
		note := ""
		if ofWorkspace && r.restrictive && r.pRoles != nil {
			note = noRoleReason
		}
		if r.when != nil {
			if act == nil {
				act = newActivation(&d)
			}
			res, spent := r.when.eval(act, budget)
			budget -= min(spent, budget)
			switch res {
			case whenFalse:
				return
			case whenFailed, whenOverBudget:
				if !r.restrictive {
					return
				}
				note = "when failed or ran over its cost limit: counted as matched (fails closed)"
				if res == whenFailed {
					note = "when could not be evaluated: counted as matched (fails closed)"
				}
				if res == whenFailed && ofWorkspace && r.when.roles {
					note = noRoleReason
				}
			}
		}
		matched = append(matched, r)
		if note == noRoleReason {
			noRole = append(noRole, r)
		}
		reason := r.src.Reason
		if note != "" {
			reason = strings.TrimSpace(reason + " [" + note + "]")
		}
		x.Matched = append(x.Matched, core.RuleExplanation{ID: r.id, Outcome: r.outcome, When: r.src.When, Reason: reason})
	}
	for _, r := range p.workspace {
		consider(r)
	}
	cc := p.conns[entryKey(d.Connection)]
	if cc != nil {
		for _, r := range cc.rules {
			consider(r)
		}
	}
	// The permission settings decide as one generated rule (permissions.go).
	cats := descriptorCategories(&d, norm)
	x.Categories = cats
	dec.Categories = cats
	highRisk := slices.Contains(cats, manifest.CategoryHighRisk)
	if ur := p.unknownRule(&d, norm); norm.unmatchedRaw && ur != nil {
		// 31 Unknown requests: only this setting reaches an unknown request; when it refuses, nothing reopens it.
		matched = append(matched, ur)
		x.Matched = append(x.Matched, core.RuleExplanation{ID: ur.id, Outcome: ur.outcome, Reason: ur.src.Reason})
	} else if pr := p.permissionRule(&d, norm, cats); side.namedOnly && !pr.named {
		x.person = highRisk && pr.rule != nil && pr.rule.restrictive
	} else if pr.rule != nil {
		x.set = pr.set
		matched = append(matched, pr.rule)
		x.Matched = append(x.Matched, core.RuleExplanation{ID: pr.rule.id, Outcome: pr.rule.outcome, Reason: pr.rule.src.Reason})
		if pr.note != "" {
			x.Permissions = append(x.Permissions, pr.note)
		}
	} else if pr.note != "" {
		x.Permissions = append(x.Permissions, pr.note)
	}
	if x.Matched == nil {
		x.Matched = []core.RuleExplanation{}
	}

	x.set = x.set || slices.ContainsFunc(matched, func(r *compiledRule) bool { return r.allowsByName(d.Op.ID) })

	// 2–3. Combine.
	outcome := p.unmatched
	if len(matched) == 0 && side.namedOnly {
		outcome = core.OutcomeAllow
	} else if len(matched) == 0 {
		x.Unmatched = string(p.unmatched)
		dec.Rules = append(dec.Rules, unmatchedRuleID)
		dec.Reasons = append(dec.Reasons, "no rule matched; defaults.unmatched is "+string(p.unmatched))
		if d.Op != nil && d.Op.Explicit {
			dec.Reasons = append(dec.Reasons, "this action reaches further than its category suggests, so the category's "+
				"allow doesn't reach it: its own setting, a rule or marked: follow does")
		}
	} else {
		outcome = core.OutcomeAllow
		for _, r := range matched {
			if r.outcome.Restrictiveness() > outcome.Restrictiveness() {
				outcome = r.outcome
			}
		}
		for _, r := range matched {
			if r.outcome == outcome {
				dec.Rules = append(dec.Rules, r.id)
				if r.src.Reason != "" {
					dec.Reasons = append(dec.Reasons, r.src.Reason)
				} else {
					dec.Reasons = append(dec.Reasons, "rule "+r.id+": "+string(r.outcome))
				}
				if slices.Contains(noRole, r) && !slices.Contains(dec.Reasons, noRoleReason) {
					dec.Reasons = append(dec.Reasons, noRoleReason)
				}
			}
		}
	}
	appr := intersectApprovers(matched)
	// userAsk: an asking rule the admin wrote (not one generated by the permission settings) matched. top_direct
	// relaxes only the settings' asks, never an asking rule the admin wrote.
	userAsk := false
	for _, r := range matched {
		if r.restrictive && !r.generated {
			userAsk = true
		}
	}
	dec.ExpiresIn = appr.expires

	// 4. ask_judge falls back to ask.
	if outcome == core.OutcomeAskJudge {
		outcome = core.OutcomeAsk
		dec.Reasons = append(dec.Reasons, "ask_judge: no judge is configured, so it falls back to ask")
	}

	// 5. Floor.
	preFloor := outcome
	preRules := slices.Clone(dec.Rules)
	// raise lifts the outcome; when it does, the floor decides (the explanation keeps the matched rules).
	raise := func(to core.Outcome, rule, why string) {
		if outcome.Restrictiveness() < to.Restrictiveness() {
			outcome = to
			dec.Floor = true
			dec.Rules = []string{rule}
			dec.Reasons = []string{why}
		}
		x.Floor = append(x.Floor, why)
	}
	if outcome != core.OutcomeDeny {
		// 31 Unknown requests: a change kelso doesn't recognise runs without a person only under unknown: allow. Describing
		// it with a pattern makes it known, and then its category decides.
		switch {
		case !norm.unmatchedRaw || !norm.write:
		case p.perms.unknown(entryKey(d.Connection)) != UnknownAllow:
			raise(core.OutcomeAsk, "floor.unknown_write", "a change kelso doesn't recognise needs a person's approval")
		case d.MCP != nil && d.MCP.Unpinned: // whether its definition counts is what tool_definitions says
			raise(core.OutcomeAsk, "floor.unknown_write", "nobody reviewed and pinned this tool's definition, so it needs a person's "+
				"approval (a pin, or tool_definitions: any, lets it follow the permissions)")
		case p.mayBeStricter(&d, matched):
			raise(core.OutcomeAsk, "floor.unknown_write", "some actions are set to ask or are forbidden here, and kelso can't tell whether this "+
				"change is one of them, so it needs a person's approval (a rule that allows op.known: false lifts this)")
		}
	}
	if outcome != core.OutcomeDeny && !side.covered {
		switch d.Action {
		case core.ActionDetokenize:
			raise(core.OutcomeAsk, "floor.detokenize", "detokenising a pseudonym needs approval")
		case core.ActionRelease:
			raise(core.OutcomeAsk, "floor.release", "releasing withheld content needs approval")
		}
	}
	// What the floor's fixed minimum was is now the high_risk permission (30 Permission settings): a person may
	// allow high-risk actions. When one asks, whatever rule asks, it is decided by a person with a passkey; never a
	// reviewer agent, never self-approval.
	humanOnly := func() {
		if (highRisk || side.risky) && outcome == core.OutcomeAsk {
			dec.Floor = true
			appr.spec.HumanOnly = true
			appr.spec.Reviewers = false
			appr.spec.AllowSelf = false
			// One request per passkey touch unless the settings let high-risk requests be approved in a group.
			appr.spec.OneTouch = p.perms.HighRiskTouch != HighRiskTouchGroup
		}
	}
	humanOnly()
	// The one relaxation: a top token on an op its connection lists in top_direct, called as the op (a raw request
	// matching the op's route is not).
	if highRisk && outcome == core.OutcomeAsk && preFloor != core.OutcomeDeny && !userAsk && !norm.unmatchedRaw &&
		d.Action == core.ActionCall && d.Tier == core.TierOp && d.Principal.Level == core.LevelTop && cc != nil && cc.topDirect[d.Op.ID] && !p.topDirectInert &&
		appr.spec.Min <= 1 {
		outcome = core.OutcomeAllow
		dec.Relaxed = true
		dec.Floor = true
		dec.Rules = append(preRules, "floor.top_direct")
		dec.Reasons = []string{"floor relaxed: a top token may call this op directly on this connection"}
		x.Floor = append(x.Floor, "relaxed for a top token (top_direct)")
	}

	// 6. Taint gate (taintgate.go).
	steering := p.perms.steering(entryKey(d.Connection))
	if c := d.Principal.Ceiling; c != nil { // the operator's to say, not the product's
		steering = SteeringAsk
		if c.SteeringOff {
			steering = SteeringOff
		}
	}
	outcome, gateAsks := taintGate(&d, norm, taint, steering, outcome, dec, &x.Explanation)
	appr.spec.Reviewers = appr.spec.Reviewers && !gateAsks
	if !side.covered {
		outcome = filesGate(p, &d, outcome, dec, &x.Explanation) // files.go: types, max_bytes and binary before any byte
	}
	outcome = ceilingGate(&d, cats, outcome, dec, &x.Explanation) // ceiling.go
	outcome = mayGate(&d, cats, outcome, dec, &x.Explanation)     // may.go
	// A high-risk call the settings allowed and a gate made ask is still a person's to decide.
	humanOnly()

	// 7. Hard invariants: only ever lower to deny.
	var hard []hardFinding
	if !side.covered {
		hard = hardInvariants(&d, norm, cc != nil)
	}
	for _, h := range hard {
		x.Hard = append(x.Hard, h.why)
		if outcome != core.OutcomeDeny || h.outside != "" { // the ceiling is named first: nothing below it would help
			outcome = core.OutcomeDeny
			dec.Relaxed = false
			dec.DenyCode = DenyPolicy
			if h.outside != "" {
				dec.DenyCode, dec.CeilingOut = DenyCeiling, h.outside
			}
			dec.Rules = []string{h.rule}
			dec.Reasons = []string{h.why}
		}
	}

	// 8. Approver sets that intersect to nobody.
	if outcome == core.OutcomeAsk && appr.empty {
		outcome = core.OutcomeDeny
		dec.DenyCode = DenyNoApprover
		dec.Reasons = append(dec.Reasons, "the approver sets of the asking rules intersect to nobody")
	}

	if outcome == core.OutcomeDeny && dec.DenyCode == "" {
		dec.DenyCode = DenyPolicy
	}
	if outcome == core.OutcomeAsk {
		dec.Approvers = appr.spec
	} else {
		dec.ExpiresIn = 0
	}

	dec.OwnersLimit = outcome == core.OutcomeDeny && ownersLimit(matched, dec.Rules)
	dec.OwnerCalls = dec.OwnersLimit && ownerCalls(d.Principal, d.Connection.Owner)

	// 9. Re-decide with the approval counted.
	dec.Outcome = outcome
	if dc.Approved && outcome == core.OutcomeAsk {
		countApproval(dec)
	}
	return x
}

// decisionBudget is CostLimitPerDecision; tests lower it to exercise exhaustion cheaply.
var decisionBudget = CostLimitPerDecision

type normalised struct {
	unmatchedRaw bool // a raw request no op route matched; its op is synthetic (kind raw)
	write        bool // the call writes: a write op, or an unrouted raw request that is not a read
}

// opKindRaw is the kind of the synthetic op of an unrouted raw request. No op matcher matches it (op rules speak
// about catalog ops), and the document can't name it, so only rules naming the raw tier apply.
const opKindRaw = "raw"

// normaliseDescriptor fills the op of raw and tier-2 requests: an unrouted raw request gets a synthetic op of kind
// raw (risk 1 for a GET/HEAD or GraphQL query, else the worst case: risk 4, destructive); a tier-2 request without
// an op is the worst case (write, risk 4, destructive). It copies the op, never changing the caller's. It reports
// false for a descriptor that can't be decided.
func normaliseDescriptor(d *core.Descriptor) (normalised, bool) {
	var n normalised
	if d.Action == "" {
		d.Action = core.ActionCall
	}
	switch d.Action {
	case core.ActionCall, core.ActionDetokenize, core.ActionRelease:
	default:
		return n, false
	}
	worst := func() *core.OpRef {
		return &core.OpRef{Kind: "write", Risk: 4, Effects: []string{"destructive"}, Wire: "multi"}
	}
	switch d.Tier {
	case core.TierOp:
		if d.Op == nil || d.Op.ID == "" {
			return n, false
		}
		op := *d.Op
		d.Op = &op
	case core.TierHTTP, core.TierGraphQL:
		if d.Op != nil && d.Op.ID != "" && d.Op.Known() {
			op := *d.Op
			d.Op = &op
			break
		}
		// An unknown request (31): the gateway's classification says read or write (a GET is a write on a connector
		// with classify.get_reads false); without one, the method or the operation type does.
		var read bool
		if d.Op != nil && d.Op.ClassifiedBy == manifest.ByDefault {
			read = d.Op.Kind == manifest.KindRead
		} else {
			read = (d.Tier == core.TierHTTP && d.HTTP != nil && isReadMethod(d.HTTP.Method)) ||
				(d.Tier == core.TierGraphQL && d.GraphQL != nil && d.GraphQL.Type == "query")
		}
		n.unmatchedRaw = true
		n.write = !read
		if read {
			d.Op = &core.OpRef{Kind: opKindRaw, Risk: 1, Effects: []string{}, Wire: "multi", ClassifiedBy: manifest.ByDefault}
		} else {
			d.Op = &core.OpRef{Kind: opKindRaw, Risk: 4, Effects: []string{"destructive"}, Wire: "multi",
				ClassifiedBy: manifest.ByDefault}
		}
		return n, true
	case core.TierMCP:
		// A tool call (31 Custom MCP servers): a tool a manifest or owner pattern classified, on its pinned
		// definition, is an action its categories reach; any other tool is an unknown write (MCP has no protocol
		// reads), decided by the unknown-requests setting.
		if d.MCP == nil {
			return n, false
		}
		if d.Op != nil && d.Op.ID != "" && d.Op.Known() {
			op := *d.Op
			d.Op = &op
			break
		}
		d.Op = worst()
		d.Op.ClassifiedBy = manifest.ByDefault
		n.unmatchedRaw, n.write = true, true
		return n, true
	default:
		return n, false
	}
	// An op with a kind or risk out of range is treated as the worst case of what it claims.
	if d.Op.Kind != "read" && d.Op.Kind != "write" {
		d.Op.Kind = "write"
	}
	if d.Op.Risk < 1 || d.Op.Risk > 4 {
		d.Op.Risk = 4
	}
	n.write = d.Op.Kind == "write"
	return n, true
}

// canonicalPath reports whether p is an absolute path without empty, "." or ".." segments, backslashes or
// percent-encoded separators and dots. Path globs are only as strong as the path they see, so the engine refuses
// a path the gateway should have normalised.
func canonicalPath(p string) bool {
	if !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\\?#") {
		return false
	}
	for _, seg := range strings.Split(p[1:], "/") {
		if seg == "." || seg == ".." {
			return false
		}
	}
	if strings.Contains(p[1:], "//") {
		return false
	}
	l := strings.ToLower(p)
	for _, enc := range []string{"%2f", "%5c", "%2e", "%00"} {
		if strings.Contains(l, enc) {
			return false
		}
	}
	return true
}

func isReadMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "GET", "HEAD":
		return true
	}
	return false
}

func hasString(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ownersLimit reports whether the first of rules, which the refusal names, is one of matched that a personal connection's
// owner set: a rule of their entry, or a value of its shortcut.
func ownersLimit(matched []*compiledRule, rules []string) bool {
	if len(rules) == 0 {
		return false
	}
	i := slices.IndexFunc(matched, func(r *compiledRule) bool { return r.id == rules[0] })
	return i >= 0 && (matched[i].owners || matched[i].scope != "" && strings.HasPrefix(matched[i].src.ID, ownerPrefix))
}

// ownerCalls reports whether p is owner in person: their own session or a device they signed in, not an agent or an app.
func ownerCalls(p core.Principal, owner core.UserID) bool {
	return owner != "" && string(p.Root()) == string(owner) && p.App == "" && (p.ID == p.Root() || p.ID.Kind() == ids.KindDevice)
}

// hardFinding is a hard limit that refuses the call; outside names what the ceiling of a managing app leaves out.
type hardFinding struct{ rule, why, outside string }

// hardInvariants are the checks in code that no policy can override (07 step 6). They belong to the call itself and are
// checked once, against the op it really calls, never against one that op covers:
//
//   - a policy entry, the connection's scope and owner, the token's level, connections and chain, the request path: they
//     don't depend on the op;
//   - access: read: the kind of the called op says whether the call writes, and the broker holds it to the same;
//   - the ceiling of the app that manages the workspace, likewise: a list of what may be called;
//   - the token's ops: a list of what may be called. A token for github.issue.list needn't name github.pull.list,
//     which that op covers, and one for github.pull.list alone doesn't get github.issue.list.
//
// A raw request with several candidates is checked against each, since any of them may be the op it calls.
func hardInvariants(d *core.Descriptor, norm normalised, hasEntry bool) []hardFinding {
	var found []hardFinding
	p := d.Principal
	if !hasEntry {
		// 07: "no connection without a policy"; a missing entry would leave the connection without its preset.
		found = append(found, hardFinding{"hard.no_connection_policy", "the connection has no entry in the policy", ""})
	}
	if d.Connection.Access == "read" && norm.write {
		found = append(found, hardFinding{"hard.access_read", "the connection is read-only (access: read)", ""})
	}
	if d.Connection.Scope == "personal" && (d.Connection.Owner == "" || string(d.Connection.Owner) != string(p.Root())) {
		found = append(found, hardFinding{"hard.personal_root", "a personal connection serves only chains rooted at its owner", ""})
	} else if d.Connection.Scope != "shared" && d.Connection.Scope != "personal" {
		found = append(found, hardFinding{"hard.connection_scope", "the connection scope is unknown", ""})
	}
	switch p.Level {
	case core.LevelStandard, core.LevelReviewer, core.LevelTop:
	case "":
		// Only web sessions (no token family) have no level; a token always carries one.
		if p.Family != "" {
			found = append(found, hardFinding{"hard.level", "the token has no level", ""})
		}
	default:
		found = append(found, hardFinding{"hard.level", "the token level is unknown", ""})
	}
	if d.Tier == core.TierHTTP && d.HTTP != nil && !canonicalPath(d.HTTP.Path) {
		found = append(found, hardFinding{"hard.http_path", "the request path is not in canonical form", ""})
	}
	if len(p.Chain.IDs) > maxChainDepth {
		found = append(found, hardFinding{"hard.chain_depth", "the delegation chain is deeper than 8", ""})
	}
	if p.Ceiling != nil {
		if out := p.Ceiling.Outside(*d); out != "" {
			found = append(found, hardFinding{"hard.app_ceiling", "outside the ceiling of the app that manages the workspace: " + out, out})
		}
	}
	if c := p.Constraints.Ops; len(c) > 0 {
		gs, err := compileGlobs(c, globID)
		if err != nil || d.Op.ID == "" || !gs.match(d.Op.ID) {
			found = append(found, hardFinding{"hard.constraints_ops", "the token's constraints don't include this op", ""})
		}
	}
	if c := p.Constraints.Connections; len(c) > 0 {
		if !hasString(c, string(d.Connection.ID)) {
			found = append(found, hardFinding{"hard.constraints_connections", "the token's constraints don't include this connection", ""})
		}
	}
	return found
}

type approverResult struct {
	spec    core.ApproverSpec
	empty   bool // explicit approver sets intersect to nobody
	expires time.Duration
}

// intersectApprovers intersects the approver specs of all matched asking rules (08 Who may decide): roles and users
// intersect, connection_owner, reviewers and allow_self must hold for every rule, min is the largest. A spec without
// roles, users or connection_owner is the default (the workspace owner) and constrains no human selector. The
// expiry is the shortest.
func intersectApprovers(matched []*compiledRule) approverResult {
	res := approverResult{expires: DefaultExpires}
	first := true
	explicitSeen := false
	var roles, users map[string]bool
	connOwner := true
	for _, r := range matched {
		if r.outcome != core.OutcomeAsk && r.outcome != core.OutcomeAskJudge {
			continue
		}
		s := r.approvers
		if r.expires < res.expires {
			res.expires = r.expires
		}
		if first {
			res.spec.Reviewers, res.spec.AllowSelf = s.Reviewers, s.AllowSelf
			first = false
		} else {
			res.spec.Reviewers = res.spec.Reviewers && s.Reviewers
			res.spec.AllowSelf = res.spec.AllowSelf && s.AllowSelf
		}
		res.spec.Min = max(res.spec.Min, s.Min)
		res.spec.KelsoPageOnly, res.spec.ClientStepUp = joinClientApproval(res.spec, s)
		if len(s.Roles) == 0 && len(s.Users) == 0 && !s.ConnectionOwner {
			continue
		}
		rs, us := map[string]bool{}, map[string]bool{}
		for _, x := range s.Roles {
			rs[x] = true
		}
		for _, x := range s.Users {
			us[string(x)] = true
		}
		if !explicitSeen {
			roles, users, connOwner = rs, us, s.ConnectionOwner
			explicitSeen = true
			continue
		}
		roles, users = intersect(roles, rs), intersect(users, us)
		connOwner = connOwner && s.ConnectionOwner
	}
	if explicitSeen {
		for x := range roles {
			res.spec.Roles = append(res.spec.Roles, x)
		}
		for x := range users {
			res.spec.Users = append(res.spec.Users, core.UserID(x))
		}
		slices.Sort(res.spec.Roles)
		slices.Sort(res.spec.Users)
		res.spec.ConnectionOwner = connOwner
		res.empty = len(roles) == 0 && len(users) == 0 && !connOwner
	}
	return res
}

// joinClientApproval combines what two asking specs ask of a client app's decision (35 Client approvals, Policy):
// kelso's page only if either says so; the step-up methods both accept (a spec without a list accepts any). Methods
// that intersect to none leave only kelso's page.
func joinClientApproval(a, b core.ApproverSpec) (bool, []string) {
	page := a.KelsoPageOnly || b.KelsoPageOnly
	var methods []string
	switch {
	case len(a.ClientStepUp) == 0:
		methods = slices.Clone(b.ClientStepUp)
	case len(b.ClientStepUp) == 0:
		methods = slices.Clone(a.ClientStepUp)
	default:
		for _, m := range a.ClientStepUp {
			if slices.Contains(b.ClientStepUp, m) {
				methods = append(methods, m)
			}
		}
		if len(methods) == 0 {
			page = true
		}
	}
	slices.Sort(methods)
	return page, slices.Compact(methods)
}

func intersect(a, b map[string]bool) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		if b[k] {
			out[k] = true
		}
	}
	return out
}
