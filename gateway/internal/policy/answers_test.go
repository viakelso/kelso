package policy

import (
	"fmt"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
)

// TestAnswersDontDecideTheWrite: for every write that answers with an item and doesn't cover its read, a rule on reading
// the item leaves the call and a raw request for it as they are. The pipeline leaves the item out of the answer.
func TestAnswersDontDecideTheWrite(t *testing.T) {
	ms := catalogManifests(t)
	ix, n := NewCoverIndex(ms...), 0
	for _, m := range ms {
		for _, op := range m.Ops {
			if op.AnswersWith == nil || slices.Contains(op.Covers, op.AnswersWith.Op) ||
				slices.ContainsFunc(op.CoversWhen, func(c manifest.CoversWhen) bool { return c.Op == op.AnswersWith.Op }) {
				continue
			}
			n++
			for _, outcome := range []core.Outcome{core.OutcomeDeny, core.OutcomeAsk} {
				p := coversPolicy(t, ix, fmt.Sprintf("version: 1\nconnections: { svc: {} }\npermissions: { shortcut: full-access }\n"+
					"rules: [ { id: r, match: { op: { id: [%s] } }, outcome: %s } ]\n", op.AnswersWith.Op, outcome))
				d := callOf(m.ID, coveredRef(op))
				if got := decide(p, d); slices.Contains(got.Rules, "r") {
					t.Errorf("%s with the read set to %s: %s by %v as %v", op.ID, outcome, got.Outcome, got.Rules, got.DecidedAs)
				}
				d.Tier, d.Op.ClassifiedBy = core.TierHTTP, manifest.ByOp
				d.HTTP = &core.HTTPRef{Method: "PATCH", Path: "/x"}
				if got := decide(p, d); slices.Contains(got.Rules, "r") {
					t.Errorf("raw %s with the read set to %s: %s by %v as %v", op.ID, outcome, got.Outcome, got.Rules, got.DecidedAs)
				}
			}
		}
	}
	if n == 0 {
		t.Fatal("no op has answers_with")
	}
}

// TestAnswersKeepDataRules: a data rule on the read holds for the answer of a write that shows its item.
func TestAnswersKeepDataRules(t *testing.T) {
	p := coversPolicy(t, NewCoverIndex(catalogManifests(t)...), `
version: 1
connections: { github-org: {} }
masking: { rules: [ { name: phones, match: { op: [github.issue.get], detector: phone }, action: mask } ] }
`)
	got := p.ExplainContent(desc(op("github.issue.close", "write", 2, "outward")))
	if len(got) != 1 || got[0].Name != "phones" {
		t.Fatalf("rules on the answer: %+v", got)
	}
}
