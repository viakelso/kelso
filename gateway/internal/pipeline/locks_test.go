package pipeline_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	cfakes "viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/manifest"
)

// fakeBroker sends each request to the fakes with credential as its Authorization header.
func fakeBroker(env *cfakes.Env, credential string) func(req core.ExecRequest) (core.ExecResult, error) {
	client := env.Client()
	return func(req core.ExecRequest) (core.ExecResult, error) {
		h := req.Exec.GetHttp()
		r, err := http.NewRequest(h.GetMethod(), h.GetUrl(), bytes.NewReader(req.Body))
		if err != nil {
			return core.ExecResult{}, err
		}
		for _, kv := range h.GetHeaders() {
			r.Header.Add(kv.GetName(), kv.GetValue())
		}
		r.Header.Set("Authorization", credential)
		resp, err := client.Do(r)
		if err != nil {
			return core.ExecResult{}, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		var hs []*brokerv1.Header
		for k, vs := range resp.Header {
			for _, v := range vs {
				hs = append(hs, &brokerv1.Header{Name: k, Value: v})
			}
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: uint32(resp.StatusCode), Headers: hs, BodySize: uint64(len(body))}}, Body: body}, nil
	}
}

// While a google.draft.send is approved and hasn't run, google.draft.update and google.draft.delete of that draft are
// refused with conflict, both when they are called (before the decision) and when an approval of them made earlier is
// executed; another draft is not locked, a send only pending locks nothing, and the lock is gone once the send has run.
func TestApprovedDraftSendLocksTheDraft(t *testing.T) {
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
	w := newWorldReg(t, "google", func(c *catalog.Connection) { c.AccountID = strings.ToLower(cfakes.GmailAddress) }, reg)
	env := cfakes.Start(t)
	w.router.Func = fakeBroker(env, "Bearer "+cfakes.GoogleToken)
	ctx := context.Background()
	call := func(op, in string) (pipeline.CallResponse, error) {
		return w.p.Call(ctx, pipeline.CallRequest{Principal: w.principal(), Connection: "work-github", Op: op, Input: []byte(in)})
	}
	held := func(op, in string) core.ApprovalID {
		t.Helper()
		resp, err := call(op, in)
		if err != nil || resp.Status != pipeline.StatusApprovalRequired || resp.Approval == nil {
			t.Fatalf("%s: %+v %v, want held", op, resp, err)
		}
		return resp.Approval.ID
	}
	approve := func(id core.ApprovalID) {
		t.Helper()
		other := w.principal()
		other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
		if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: "approve",
			Evidence: []byte{1}}); err != nil {
			t.Fatal(err)
		}
	}
	update := func(id string) string {
		return `{"id":"` + id + `","to":["bob@example.com"],"subject":"Re: Lunch","body":"ok"}`
	}
	notes := `{"id":"` + cfakes.GmailDraftNotes + `"}`

	send := held("google.draft.send", `{"id":"`+cfakes.GmailDraftNotes+`","version":"md5001","to":["ann@example.com"],"cc":["bob@example.com"],"bcc":["zoe@example.com"]}`)
	del := held("google.draft.delete", notes) // a pending send locks nothing
	approve(del)
	approve(send)
	for _, c := range []struct{ op, in string }{{"google.draft.update", update(cfakes.GmailDraftNotes)}, {"google.draft.delete", notes}} {
		if _, err := call(c.op, c.in); kelso.CodeOf(err) != problem.Conflict {
			t.Errorf("%s of a draft with an approved send: %v, want conflict", c.op, err)
		}
	}
	held("google.draft.update", update(cfakes.GmailDraftReply)) // another draft
	if _, err := w.p.ExecuteApproved(ctx, w.wsp, del); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("an approved delete run while the send is approved: %v, want conflict", err)
	}
	if _, err := w.p.ExecuteApproved(ctx, w.wsp, send); err != nil {
		t.Fatal(err)
	}
	if n := len(env.Gmail.Sent()); n != 1 {
		t.Fatalf("%d messages sent", n)
	}
	if _, err := call("google.draft.delete", notes); kelso.CodeOf(err) == problem.Conflict {
		t.Fatalf("the lock outlived the send: %v", err)
	}
}
