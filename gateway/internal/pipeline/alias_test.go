package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/manifest"
)

// slack.reaction.add takes the message as timestamp or as ts (an alias). The pipeline folds the alias before it
// describes the call, so both spellings are one call to policy (the same targets and arguments), to an approval (the
// same descriptor hash and summary), to the audit log and to the Idempotency-Key's hash; a rule on targets.timestamp
// can't be dodged by sending ts, and sending both is refused before policy sees anything.
func TestAnAliasIsOneCallToPolicyApprovalsAndAudit(t *testing.T) {
	mf, err := manifests.Get("slack", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: slack.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldReg(t, "slack", nil, reg)
	const ts = "1768469400.000100"
	var seen []core.Descriptor
	deny := ""
	ask := w.policy.Func
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		seen = append(seen, d)
		if deny != "" && len(d.Targets["timestamp"]) == 1 && d.Targets["timestamp"][0] == deny {
			return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-reactions-on-that-message"}}
		}
		if ask != nil {
			return ask(d, dc)
		}
		return (&fakes.PolicyEngine{}).Decide(context.Background(), d, dc)
	}
	call := func(in string) (pipeline.CallResponse, error) {
		return w.p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
			Op: "slack.reaction.add", Input: json.RawMessage(in)})
	}
	byName := `{"channel":"` + cfakes.SlackGeneral + `","timestamp":"` + ts + `","name":"eyes"}`
	byAlias := `{"channel":"` + cfakes.SlackGeneral + `","ts":"` + ts + `","name":"eyes"}`

	a, err := call(byName)
	if err != nil || a.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("by name: %v %+v", err, a)
	}
	b, err := call(byAlias)
	if err != nil || b.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("by alias: %v %+v", err, b)
	}
	if a.DH != b.DH {
		t.Error("the two spellings hash to different descriptors: an approval of one doesn't cover the other")
	}
	if len(seen) != 2 || !reflect.DeepEqual(seen[0].Targets, seen[1].Targets) || !reflect.DeepEqual(seen[0].Args, seen[1].Args) {
		t.Fatalf("policy saw %+v and %+v", seen[0], seen[1])
	}
	if _, has := seen[1].Args["ts"]; has || seen[1].Targets["timestamp"][0] != ts {
		t.Errorf("policy saw the alias: args %v targets %v", seen[1].Args, seen[1].Targets)
	}
	if a.Approval.Summary != b.Approval.Summary {
		t.Errorf("approval summaries %q and %q", a.Approval.Summary, b.Approval.Summary)
	}
	for _, e := range w.audit.Entries() {
		if raw, _ := json.Marshal(e.Fields); strings.Contains(string(raw), `"ts"`) {
			t.Errorf("audit entry %s records the alias: %s", e.Event, raw)
		}
	}
	canon := w.p.CanonicalCallInput(context.Background(), pipeline.CallRequest{Principal: w.principal(),
		Connection: "work-github", Op: "slack.reaction.add", Input: json.RawMessage(byAlias)})
	var cm map[string]any
	if err := json.Unmarshal(canon, &cm); err != nil || cm["timestamp"] != ts || cm["ts"] != nil {
		t.Errorf("the idempotency hash's input %s", canon)
	}

	// A rule on targets.timestamp holds for ts.
	deny = ts
	if _, err := call(byAlias); !isCode(err, problem.PolicyDenied) {
		t.Errorf("a deny on targets.timestamp, sent as ts: %v", err)
	}
	// Both names: refused before policy.
	n := len(seen)
	both := `{"channel":"` + cfakes.SlackGeneral + `","ts":"` + ts + `","timestamp":"1768469400.000200","name":"eyes"}`
	if _, err := call(both); !isCode(err, problem.InvalidInput) {
		t.Errorf("both names: %v", err)
	}
	if len(seen) != n {
		t.Error("policy saw a call that names the message twice")
	}
}

func isCode(err error, c problem.Code) bool {
	var ke *kelso.Error
	return errors.As(err, &ke) && ke.Code == c
}
