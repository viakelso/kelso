package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
)

// recordedWrites is a pipeline.WriteMarker that keeps what it was told.
type recordedWrites struct {
	calls []core.CallID
	descs []core.Descriptor
	err   error
}

func (r *recordedWrites) RecordWrite(_ context.Context, _ *store.Queries, call core.CallID, d core.Descriptor) error {
	r.calls, r.descs = append(r.calls, call), append(r.descs, d)
	return r.err
}

// withWrites is the world's pipeline with a write marker.
func withWrites(t *testing.T, w *world, m pipeline.WriteMarker) *pipeline.Pipeline {
	t.Helper()
	p, err := pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: w.cat, Runtime: w.rt, Planner: w.rt, Policy: w.policy,
		Approvals: w.approvals, Filter: w.filter, FieldMaps: w.cat, Audit: w.audit, Results: w.results,
		Tx:     func(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) },
		Writes: m})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestExecutedCallsReachTheWriteMarker: an approved write reaches the marker once, after it ran, with the
// requester's descriptor and the held call's id; a refused call never does; a marker failure fails the call's log.
func TestExecutedCallsReachTheWriteMarker(t *testing.T) {
	w := newWorld(t)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		body := []byte(`{"id":1,"body":"LGTM","user":{"login":"acme"},"html_url":"https://github.com/acme/api/issues/7#c1","created_at":"2026-01-01T00:00:00Z"}`)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: 201}}, Body: body}, nil
	}
	rec := &recordedWrites{}
	p := withWrites(t, w, rec)
	ctx := context.Background()
	in, _ := json.Marshal(map[string]any{"owner": "acme", "name": "api", "number": 7, "body": "LGTM"})
	resp, err := p.Call(ctx, pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
		Op: "github.issue.comment.create", Input: in})
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("call: %+v %v", resp, err)
	}
	if len(rec.calls) != 0 {
		t.Fatal("a held call was marked")
	}
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{resp.Approval.ID},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ExecuteApproved(ctx, w.wsp, resp.Approval.ID); err != nil {
		t.Fatal(err)
	}
	if len(rec.calls) != 1 || rec.calls[0] != resp.Call {
		t.Fatalf("marked %v, want [%s]", rec.calls, resp.Call)
	}
	d := rec.descs[0]
	if d.Op == nil || d.Op.ID != "github.issue.comment.create" || d.Op.Kind != "write" || d.Principal.ID != w.user ||
		d.Connection.ID != w.conn.Ref.ID || d.Args["owner"] != "acme" {
		t.Fatalf("descriptor %+v", d)
	}

	// A failing marker fails the call like a failing audit append: the caller gets internal with the call id.
	rec.err = errors.New("store down")
	w.router.Func = okRepo
	if _, err := p.Call(ctx, pipeline.CallRequest{Principal: w.principal(), Connection: "work-github",
		Op: "github.repo.get", Input: json.RawMessage(`{"owner":"acme","name":"api"}`)}); kelso.CodeOf(err) != problem.Internal {
		t.Fatalf("failing marker: %v", err)
	}
}
