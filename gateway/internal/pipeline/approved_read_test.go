package pipeline_test

import (
	"fmt"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/manifest"
)

// A read that waits for an approval is held, and once approved it sends every request it needs: the one of a
// wire:single op, and the list and a request per message of a search. Nothing leaves before.
func TestApprovedReadSendsAllItsRequests(t *testing.T) {
	mf, err := manifests.Get("google", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	m.ProviderRules = nil // a service's rule begins on a day; this test holds on any
	reg, err := catalog.NewRegistry(catalog.Source{Connector: google.Connector(), Manifest: m, Digest: mf.Digest})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		op    string
		input map[string]any
		sent  int
	}{
		{"google.message.get", map[string]any{"id": "m1"}, 1},
		{"google.message.search", map[string]any{"q": "in:inbox"}, 4},
	} {
		t.Run(c.op, func(t *testing.T) {
			w := newWorldReg(t, "google", nil, reg)
			w.approvals.CountGrants = true
			w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"reads-ask"}}
			}
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				url := req.Exec.GetHttp().GetUrl()
				body := `{"messages":[{"id":"m1","threadId":"t"},{"id":"m2","threadId":"t"},{"id":"m3","threadId":"t"}]}`
				if i := strings.Index(url, "/messages/"); i >= 0 {
					id, _, _ := strings.Cut(url[i+len("/messages/"):], "?")
					body = fmt.Sprintf(`{"id":%q,"threadId":"t","internalDate":"1700000000000","payload":{"headers":[]}}`, id)
				}
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
					Http: &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(body)),
						Headers: []*brokerv1.Header{{Name: "Content-Type", Value: "application/json"}}}}, Body: []byte(body)}, nil
			}
			held, err := w.call(c.op, c.input)
			if err != nil || held.Status != pipeline.StatusApprovalRequired {
				t.Fatalf("held: %v %+v", err, held)
			}
			if n := len(w.router.Requests); n != 0 {
				t.Fatalf("%d requests left before the approval", n)
			}
			done, err := w.approveAndExecute(held.Approval.ID)
			if err != nil || done.Status != pipeline.StatusOK {
				t.Fatalf("approved: %v %+v", err, done)
			}
			if n := len(w.router.Requests); n != c.sent {
				t.Fatalf("sent %d requests, want %d", n, c.sent)
			}
		})
	}
}
