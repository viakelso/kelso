package pipeline_test

import (
	"context"
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/manifest"
)

// A dry run applies the op's own input checks a real call applies before it is held or sent (its preview's: a
// Telegram text with a bot command or a start link is refused), and answers their refusal as the real call does; a text
// they accept is a dry run. A dry run that policy denies stops at the decision, like the call.
func TestDryRunAppliesTheOpsTextChecks(t *testing.T) {
	mf, err := manifests.Get("telegram", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: telegram.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldReg(t, "telegram", nil, reg)
	outcome := core.OutcomeAsk
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		dec := (&fakes.PolicyEngine{}).Decide(context.Background(), d, dc)
		dec.Outcome = outcome
		return dec
	}
	call := func(text string, dry bool) (pipeline.CallResponse, error) {
		in, _ := json.Marshal(map[string]any{"chat_id": -1001000000042, "text": text})
		return w.p.Call(context.Background(), pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
			Op: "telegram.message.send", Input: in, DryRun: dry})
	}
	for _, o := range []core.Outcome{core.OutcomeAsk, core.OutcomeAllow} {
		outcome = o
		for _, text := range []string{"run /start now", "open https://t.me/somebot?start=x"} {
			if _, err := call(text, false); kelso.CodeOf(err) != problem.InvalidInput {
				t.Fatalf("%s: the real call: %v", o, err)
			}
			if resp, err := call(text, true); kelso.CodeOf(err) != problem.InvalidInput {
				t.Fatalf("%s %q: the dry run answered %+v, %v; want the real call's invalid_input", o, text, resp, err)
			}
		}
		resp, err := call("The deploy is green.", true)
		if err != nil || resp.Status != pipeline.StatusDryRun || resp.Decision.Outcome != o {
			t.Fatalf("%s: a fine text: %+v %v", o, resp, err)
		}
	}
	outcome = core.OutcomeDeny
	resp, err := call("run /start now", true)
	if err != nil || resp.Status != pipeline.StatusDryRun || resp.Decision.Outcome != core.OutcomeDeny {
		t.Fatalf("denied: %+v %v", resp, err)
	}
	if list, _, _ := w.approvals.List(context.Background(), w.principal(), core.ApprovalFilter{}); len(list) != 0 {
		t.Fatal("a dry run created an approval")
	}
}
