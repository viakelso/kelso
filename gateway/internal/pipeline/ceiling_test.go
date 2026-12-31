package pipeline_test

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/screen/markers"
)

// An app's ceiling lists what may be called. A read that belongs to a call on the list needs no place there: one a write
// makes as part of itself, and the item that its answer shows, of the operation or of a raw request on its route. What the
// ceiling says about reading holds for them all the same: a read it only asks for is left out of the answer. The lookup of
// a target is a read of its own (github.repo.get here), as it is for a token's operations.
func TestTheCeilingsListIsAboutTheCall(t *testing.T) {
	for _, read := range []core.Outcome{core.OutcomeAllow, core.OutcomeAsk} {
		w := newWorldOps(t, nil, []kit.AnyOp{mergeNoLookup(nil)})
		doc, err := policy.ParseDocument([]byte("version: 1\nconnections: { " + string(w.conn.Ref.ID) + ": {} }\npermissions: { shortcut: full-access }\n"))
		if err != nil {
			t.Fatal(err)
		}
		p, err := policy.Compile(doc)
		if err != nil {
			t.Fatal(err)
		}
		src := policy.NewStaticSource()
		src.Set(w.wsp, p)
		eng := policy.NewEngine(src)
		w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
			return eng.Decide(context.Background(), d, dc)
		}
		w.router.Func = okJSON(closedIssue)
		pr := w.principal(core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeHTTPRaw)
		pr.Ceiling = &core.AppCeiling{Scopes: pr.Scopes, Connectors: []string{"github"}, Operations: []string{"github.issue.close", "github.repo.get", "github.pull.merge"},
			RawHTTP: true, Read: read, Write: core.OutcomeAllow, Outward: core.OutcomeAllow, HighRisk: core.OutcomeAllow}
		answers := func(what string, out []byte, err error) {
			t.Helper()
			if err != nil || strings.Contains(string(out), "vault") != (read == core.OutcomeAllow) ||
				strings.Contains(string(out), markers.ReadNotAllowed) != (read == core.OutcomeAsk) {
				t.Errorf("%s with reading set to %s: %v %s", what, read, err, out)
			}
		}
		if read == core.OutcomeAllow { // a lookup runs only where reading is allowed outright
			resp, err := w.callAs(pr, "github.issue.close", `{"owner":"acme","name":"api","number":3,"reason":"completed"}`)
			answers("the operation", resp.Output, err)
		}
		resp, err := w.p.CallRaw(context.Background(), pipeline.RawCallRequest{Principal: pr, Connection: "work-github", Tier: core.TierHTTP,
			Input: reach.Input{Method: "PATCH", Path: "/repos/acme/api/issues/3", Body: []byte(`{"state":"closed"}`), ContentType: "application/json"}})
		answers("a raw request", resp.Output, err)

		answerPulls(w)
		if resp, err = w.callAs(pr, "github.pull.merge", mergeInput); err != nil || resp.Status != pipeline.StatusOK {
			t.Errorf("a write that reads first, with reading set to %s: %v %s", read, err, resp.Status)
		}

		sent := len(w.router.Requests)
		if _, err := w.callAs(pr, "github.issue.get", `{"owner":"acme","name":"api","number":3}`); kelso.CodeOf(err) != problem.CeilingDenied ||
			len(w.router.Requests) != sent {
			t.Errorf("reading the issue, which isn't on the list: %v", err)
		}
	}
}
