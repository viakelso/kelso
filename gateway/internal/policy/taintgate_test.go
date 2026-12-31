package policy

import (
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/gateway/internal/core"
)

// TestTaintGateNoBatch: an ask in a highly tainted session can't be batched; a base taint or a clean session keeps its
// decision, without the flag.
func TestTaintGateNoBatch(t *testing.T) {
	p := mustPolicy(t, `{version: 1, permissions: {shortcut: trusted-writes, steering: ask}, rules: [{id: everything, match: {}, outcome: allow}]}`)
	askAll := mustPolicy(t, `{version: 1, permissions: {shortcut: trusted-writes, steering: ask}, rules: [{id: everything, match: {}, outcome: ask}]}`)
	sink := func(o ...func(*core.Descriptor)) core.Descriptor {
		return desc(append([]func(*core.Descriptor){op("slack.chat.post", "write", 3, "outward"), flow("public_sink")}, o...)...)
	}
	for _, c := range []struct {
		name    string
		p       *Policy
		d       core.Descriptor
		want    core.Outcome
		noBatch bool
	}{
		{"clean write", p, desc(write), core.OutcomeAllow, false},
		{"base sink asks, batchable by the gate", p, sink(taint(core.TaintBase)), core.OutcomeAsk, false},
		{"high write asks alone", p, desc(write, taint(core.TaintHigh)), core.OutcomeAsk, true},
		{"high sink asks alone", p, sink(taint(core.TaintHigh)), core.OutcomeAsk, true},
		{"high read is allowed", p, desc(taint(core.TaintHigh)), core.OutcomeAllow, false},
		{"a rule's ask in a high session", askAll, desc(taint(core.TaintHigh)), core.OutcomeAsk, true},
		{"a rule's ask in a clean session", askAll, desc(write), core.OutcomeAsk, false},
	} {
		got := decide(c.p, c.d)
		if got.Outcome != c.want || got.NoBatch != c.noBatch {
			t.Errorf("%s: %s no_batch=%v, want %s no_batch=%v", c.name, got.Outcome, got.NoBatch, c.want, c.noBatch)
		}
	}
}

// TestTaintGateNoBatchAskJudge: an ask_judge outcome in a highly tainted session is NoBatch too.
func TestTaintGateNoBatchAskJudge(t *testing.T) {
	for _, c := range []struct {
		taint core.Taint
		in    core.Outcome
		want  bool
	}{
		{core.TaintHigh, core.OutcomeAskJudge, true},
		{core.TaintHigh, core.OutcomeAsk, true},
		{core.TaintHigh, core.OutcomeAllow, false},
		{core.TaintHigh, core.OutcomeDeny, false},
		{core.TaintBase, core.OutcomeAskJudge, false},
	} {
		d := desc()
		var dec core.Decision
		var x core.Explanation
		out, _ := taintGate(&d, normalised{}, c.taint, SteeringAsk, c.in, &dec, &x)
		if out != c.in || dec.NoBatch != c.want {
			t.Errorf("%s %s: %s no_batch=%v, want no_batch=%v", c.taint, c.in, out, dec.NoBatch, c.want)
		}
	}
}

// TestTaintGateGraphQLWritesAreOpaque: a GraphQL mutation in a tainted session is denied as an opaque write even when a
// rule allows it, and a GraphQL query is not a write.
func TestTaintGateGraphQLWritesAreOpaque(t *testing.T) {
	p := mustPolicy(t, `{version: 1, permissions: {shortcut: trusted-writes, steering: ask, unknown: reads_ask}, rules: [{id: gql, match: {tier: [graphql]}, outcome: allow}]}`)
	for _, tt := range []core.Taint{core.TaintBase, core.TaintHigh} {
		if got := decide(p, desc(gql("mutation", "createIssue"), taint(tt))); got.Outcome != core.OutcomeDeny || got.DenyCode != DenyTaint {
			t.Errorf("%s graphql mutation: %+v", tt, got)
		}
	}
	if got := decide(p, desc(gql("query", "viewer"), taint(core.TaintHigh))); got.Outcome == core.OutcomeDeny {
		t.Errorf("tainted graphql query denied: %+v", got)
	}
}

// TestTaintGateMonotone: for any descriptor, a higher taint never gives a less restrictive outcome.
func TestTaintGateMonotone(t *testing.T) {
	p := mustPolicy(t, `{version: 1, permissions: {shortcut: trusted-writes, steering: ask, unknown: reads_ask}, rules: [{id: everything, match: {}, outcome: allow}, {id: raw, match: {tier: [http]}, outcome: allow}]}`)
	shapes := []func(*core.Descriptor){
		func(*core.Descriptor) {}, write, flow("public_sink"), raw("POST", "/x"), raw("GET", "/x"),
		gql("mutation", "m"), gql("query", "q"),
	}
	rapid.Check(t, func(rt *rapid.T) {
		i := rapid.IntRange(0, len(shapes)-1).Draw(rt, "shape")
		var last core.Outcome
		for k, tt := range []core.Taint{core.TaintNone, core.TaintBase, core.TaintHigh} {
			got := decide(p, desc(shapes[i], taint(tt)))
			if k > 0 && got.Outcome.Restrictiveness() < last.Restrictiveness() {
				rt.Fatalf("shape %d: %s at %s after %s", i, got.Outcome, tt, last)
			}
			last = got.Outcome
		}
	})
}
