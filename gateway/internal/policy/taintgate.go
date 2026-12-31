package policy

import "viakelso.com/kelso/gateway/internal/core"

// taintGate is step 6 of Evaluate (07 Taint gate): a tainted session's opaque writes (raw HTTP, GraphQL, tier 2) are
// denied, a public sink asks, and a highly tainted session's writes ask. In a highly tainted session every ask,
// ask_judge included, is NoBatch: the approver signs it alone, after its own preview (08 Approval fatigue). It returns
// the outcome, possibly raised, whether it asks itself, and records why in dec and x. Its ask is a person's to confirm,
// also when a rule that asks as well lets a reviewer agent do it: a rule must not weaken the protection.
//
// The gate is the protection against steering agents through other people's text (30 Protection against
// steering): with steering off for the call's connection (the default) it raises nothing, and what the permission
// settings and rules say decides; taint is still computed, kept on the decision and in the audit log, and the
// explanation says the gate was off. NoBatch for a highly tainted session holds either way: it doesn't raise the
// outcome, it keeps a tainted call out of a group.
//
// Every GraphQL write is opaque: a write on the GraphQL tier is denied in a tainted session whatever op it names.
// Whether a GraphQL call is a write is decided by normalise from GraphQL.Type ("query" is a read), so a mutation
// hidden in a document declared as a query is caught only if the descriptor's Type comes from the parsed document, not
// from the caller.
func taintGate(d *core.Descriptor, norm normalised, taint core.Taint, steering string, outcome core.Outcome,
	dec *core.Decision, x *core.Explanation) (out core.Outcome, asks bool) {
	if steering == SteeringOff && taint != core.TaintNone {
		x.Taint = append(x.Taint, "the protection against steering is off for this connection: taint raises nothing")
	}
	if steering != SteeringOff && outcome != core.OutcomeDeny && taint != core.TaintNone {
		write := norm.write
		publicSink := hasString(d.Op.Flow, "public_sink")
		taintRaise := func(rule, why string) {
			asks = true
			x.Taint = append(x.Taint, why)
			if outcome.Restrictiveness() < core.OutcomeAsk.Restrictiveness() {
				outcome = core.OutcomeAsk
				dec.Relaxed = false
				dec.Rules = []string{rule}
				dec.Reasons = []string{why}
			}
		}
		switch {
		case write && (d.Tier == core.TierHTTP || d.Tier == core.TierGraphQL || d.Tier == core.TierMCP):
			outcome = core.OutcomeDeny
			dec.Relaxed = false
			dec.DenyCode = DenyTaint
			dec.Rules = []string{"taint.opaque_write"}
			dec.Reasons = []string{"an opaque write after untrusted input is refused"}
			x.Taint = append(x.Taint, "tainted session, raw, GraphQL or tier-2 write: deny")
		case publicSink:
			taintRaise("taint.public_sink", "the session read untrusted content; a public sink needs approval")
		case taint == core.TaintHigh && write:
			taintRaise("taint.high_write", "the session is highly tainted; writes need approval")
		}
	}
	if taint == core.TaintHigh && (outcome == core.OutcomeAsk || outcome == core.OutcomeAskJudge) {
		dec.NoBatch = true
		x.Taint = append(x.Taint, "highly tainted session: no batch approval")
	}
	return outcome, asks
}
