package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
)

// scopedPolicy stands in for a policy that allows demo.file.download in project P1 only (a page-scoped allow of a
// block download) and has no rule for demo.file.info: every AuthorizeRead of the read op is refused, as a direct
// call of it would be. It records what it was asked.
type scopedPolicy struct {
	mu    sync.Mutex
	asked []string
}

func (s *scopedPolicy) AuthorizeRead(_ context.Context, _ core.Principal, _ core.ConnectionID, op string, _ int,
	in json.RawMessage) error {
	s.mu.Lock()
	s.asked = append(s.asked, op)
	s.mu.Unlock()
	var v struct{ Project string }
	if op == "demo.file.download" && json.Unmarshal(in, &v) == nil && v.Project == "P1" {
		return nil
	}
	return &kelso.Error{Code: problem.PolicyDenied, Rule: "default-deny"}
}

func (s *scopedPolicy) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.asked)
}

// TestDownloadReadsDecidedByDownload: a download op's declared reads at Run are decided by the download decision,
// through kit.Read and kit.ReadOp alike: an allow of the download covers its metadata read although the read op itself
// is not allowed, and the read is still audited under the read op id.
func TestDownloadReadsDecidedByDownload(t *testing.T) {
	keep := opruntime.FileItemScreenFunc(func(context.Context, core.Principal, core.ConnectionID, string, int,
		json.RawMessage) error {
		return nil
	})
	for name, items := range map[string]opruntime.FileItemScreen{"read": nil, "read-op": keep} {
		t.Run(name, func(t *testing.T) {
			pol := &scopedPolicy{}
			// Without Config.Files the metadata step runs in Run alone (download_describe.go).
			e := newDLEnv(t, dlOpts{noFiles: true, fileItems: items, authorize: pol})
			out, err := e.call(t, context.Background(), dlInput(""), "")
			if err != nil {
				t.Fatal(err)
			}
			if out.File.Name != "notes.txt" {
				t.Fatalf("output %+v", out)
			}
			if s := pol.seen(); len(s) != 0 {
				t.Fatalf("a read of the download asked the policy as %v", s)
			}
			var reads int
			for _, en := range e.audit.all() {
				if en.Event == opruntime.EventReadRefused {
					t.Fatalf("read refused: %+v", en.Fields)
				}
				if en.Event == opruntime.EventRead {
					reads++
					if en.Fields["op"] != "demo.file.info@1" {
						t.Fatalf("read audited as %v", en.Fields["op"])
					}
				}
			}
			if reads != 1 {
				t.Fatalf("%d reads audited", reads)
			}
		})
	}
}

// TestDownloadLookupReadsUnchanged: Describe's lookup reads (canonicalisers and the metadata step) are made before any
// decision on the download, so they are still decided as calls of their read op; the scoped policy refuses
// demo.file.info there, as it refuses a direct call of it.
func TestDownloadLookupReadsUnchanged(t *testing.T) {
	pol := &scopedPolicy{}
	e := newDLEnv(t, dlOpts{canon: true, authorize: pol})
	_, err := e.call(t, context.Background(), dlInput(""), "")
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		t.Fatalf("err %v", err)
	}
	if s := pol.seen(); !slices.Equal(s, []string{"demo.file.info"}) {
		t.Fatalf("policy asked %v", s)
	}
	if e.streams.sent() != 0 {
		t.Fatal("a refused lookup fetched")
	}
}

// dlPipeline is a dlEnv whose declared reads are decided by a real pipeline over policy pol, as the gateway wires
// them (AuthorizeRead, AuthorizeDownloadRead).
func dlPipeline(t *testing.T, pol func(core.Descriptor) core.Decision) (*dlEnv, *pipeline.Pipeline) {
	t.Helper()
	e, pl, _ := dlPipelineApprovals(t, pol)
	return e, pl
}

// dlPipelineApprovals is dlPipeline with its approval service.
func dlPipelineApprovals(t *testing.T, pol func(core.Descriptor) core.Decision) (*dlEnv, *pipeline.Pipeline, *fakes.ApprovalService) {
	t.Helper()
	var pl *pipeline.Pipeline
	as := &fakes.ApprovalService{}
	e := newDLEnv(t, dlOpts{
		authorize: opruntime.ReadAuthorizerFunc(func(ctx context.Context, p core.Principal, con core.ConnectionID,
			op string, v int, in json.RawMessage) error {
			return pl.AuthorizeRead(ctx, p, con, op, v, in)
		}),
		downloadReads: opruntime.DownloadReadAuthorizerFunc(func(ctx context.Context, p core.Principal,
			con core.ConnectionID, op string, v int, in json.RawMessage) error {
			return pl.AuthorizeDownloadRead(ctx, p, con, op, v, in)
		})})
	var err error
	pl, err = pipeline.New(pipeline.Config{Consents: fakes.NoConsents, Catalog: e.cat, Runtime: e.rt, Planner: e.rt,
		Policy:    &fakes.PolicyEngine{Func: func(d core.Descriptor, _ core.DecisionContext) core.Decision { return pol(d) }},
		Approvals: as, Filter: &fakes.ContentFilter{}, FieldMaps: e.cat, Audit: &fakes.AuditLog{},
		Results: pipeline.NewResults(nil, 0, 0),
		Tx:      func(_ context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error { return fn(nil) }})
	if err != nil {
		t.Fatal(err)
	}
	return e, pl, as
}

// projectScoped is a policy with one rule: outcome for demo.file.download in project P1 (a page-scoped rule on a
// block download). Everything else, demo.file.info included, is denied by default.
func projectScoped(outcome core.Outcome, seen *[]core.Descriptor) func(core.Descriptor) core.Decision {
	return func(d core.Descriptor) core.Decision {
		*seen = append(*seen, d)
		if d.Op != nil && d.Op.ID == "demo.file.download" && slices.Equal(d.Targets["project"], []string{"P1"}) {
			dec := core.Decision{Outcome: outcome, Rules: []string{"download-in-p1"}}
			if outcome == core.OutcomeAsk {
				dec.Approvers = core.ApproverSpec{Users: []core.UserID{"usr_b"}}
				dec.ExpiresIn = time.Hour
			}
			return dec
		}
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"default-deny"}, DenyCode: string(problem.PolicyDenied)}
	}
}

func dlCall(pl *pipeline.Pipeline, op string, in json.RawMessage) (pipeline.CallResponse, error) {
	return pl.Call(context.Background(), pipeline.CallRequest{Principal: reader, Connection: "demo", Op: op, Input: in})
}

// readsBy returns read.authorized_by of every declared read audited, and how many were refused.
func readsBy(e *dlEnv) (by []string, refused int) {
	for _, en := range e.audit.all() {
		if en.Fields["access"] != "fam_root" {
			refused = -1 // every entry of a declared read names the access it was made with
			return
		}
		switch en.Event {
		case opruntime.EventRead:
			r, _ := en.Fields["read"].(map[string]any)
			s, _ := r["authorized_by"].(string)
			if en.Fields["op"] != "demo.file.info@1" {
				s = "wrong op " + fmt.Sprint(en.Fields["op"])
			}
			by = append(by, s)
		case opruntime.EventReadRefused:
			refused++
		}
	}
	return by, refused
}

// TestDownloadPreDecisionAllow: a project-scoped allow of the download covers its metadata reads, in Describe (by the
// pre-decision) and in Run (by the call's decision), with the read op denied; a direct call of the read op stays
// refused under the same policy.
func TestDownloadPreDecisionAllow(t *testing.T) {
	var seen []core.Descriptor
	e, pl := dlPipeline(t, projectScoped(core.OutcomeAllow, &seen))
	res, err := dlCall(pl, "demo.file.download", dlInput(""))
	if err != nil {
		t.Fatal(err)
	}
	var out kit.FileResult
	if res.Status != pipeline.StatusOK || json.Unmarshal(res.Output, &out) != nil || out.File.Name != "notes.txt" {
		t.Fatalf("response %+v", res)
	}
	by, refused := readsBy(e)
	if refused != 0 || !slices.Equal(by, []string{opruntime.AuthorizedByDownloadPreDecision, opruntime.AuthorizedByDownload}) {
		t.Fatalf("reads %v, %d refused", by, refused)
	}
	// The pre-decision saw the download with deliver metadata and no file metadata; the decision saw the file.
	var pre, full int
	for _, d := range seen {
		if d.Op == nil || d.Op.ID != "demo.file.download" || d.File == nil {
			continue
		}
		switch {
		case d.File.Deliver == kit.DeliverMetadata && d.File.Name == "" && d.File.Type == "":
			pre++
		case d.File.Name == "notes.txt":
			full++
		}
	}
	if pre != 1 || full != 1 {
		t.Fatalf("pre-decisions %d, decisions %d", pre, full)
	}
	if _, err := dlCall(pl, "demo.file.info", json.RawMessage(`{"id":"F1"}`)); kelso.CodeOf(err) != problem.PolicyDenied {
		t.Fatalf("direct call of the read op: %v", err)
	}
}

// TestDownloadPreDecisionDeny: a deny of the download refuses its metadata read before it is sent.
func TestDownloadPreDecisionDeny(t *testing.T) {
	var seen []core.Descriptor
	e, pl := dlPipeline(t, projectScoped(core.OutcomeDeny, &seen))
	if _, err := dlCall(pl, "demo.file.download", dlInput("")); err == nil {
		t.Fatal("a denied download ran")
	}
	if by, refused := readsBy(e); len(by) != 0 || refused != 1 {
		t.Fatalf("reads %v, %d refused", by, refused)
	}
	if len(e.router.Requests) != 0 {
		t.Fatal("the refused metadata read was sent")
	}
}

// TestDownloadPreDecisionAsk: an ask on the download lets Describe fill the descriptor (the metadata read is
// permitted), and the call then waits for approval with no file step.
func TestDownloadPreDecisionAsk(t *testing.T) {
	var seen []core.Descriptor
	e, pl := dlPipeline(t, projectScoped(core.OutcomeAsk, &seen))
	res, err := dlCall(pl, "demo.file.download", dlInput("handle"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("status %s", res.Status)
	}
	if by, refused := readsBy(e); refused != 0 || !slices.Equal(by, []string{opruntime.AuthorizedByDownloadPreDecision}) {
		t.Fatalf("reads %v, %d refused", by, refused)
	}
	last := seen[len(seen)-1]
	if last.File == nil || last.File.Name != "notes.txt" || last.File.Deliver != kit.DeliverHandle {
		t.Fatalf("held descriptor file %+v", last.File)
	}
	if e.streams.sent() != 0 || len(e.handles.specs) != 0 {
		t.Fatal("a held download ran its file step")
	}
}

// An approved download runs only on the file the approver saw: the execution runs Describe's metadata step again, and a
// file whose declared type, size or class changed under the same bind is refused with file_changed before any file
// step.
func TestDownloadApprovedFileChanged(t *testing.T) {
	for name, change := range map[string]func(*fileInfo){
		"none": func(*fileInfo) {},
		"size": func(f *fileInfo) { f.Size = 6 },
		"type": func(f *fileInfo) { f.Type = "application/pdf" },
	} {
		t.Run(name, func(t *testing.T) {
			var seen []core.Descriptor
			e, pl, as := dlPipelineApprovals(t, projectScoped(core.OutcomeAsk, &seen))
			res, err := dlCall(pl, "demo.file.download", dlInput("handle"))
			if err != nil || res.Status != pipeline.StatusApprovalRequired {
				t.Fatalf("hold: %+v %v", res, err)
			}
			approver := reader
			approver.ID, approver.Chain = "usr_b", core.Chain{IDs: []core.PrincipalID{"usr_b"}}
			if _, err := as.Decide(context.Background(), approver, core.DecisionInput{IDs: []core.ApprovalID{res.Approval.ID},
				Verdict: "approve", Evidence: []byte{1}}); err != nil {
				t.Fatal(err)
			}
			change(&e.info)
			_, err = pl.ExecuteApproved(context.Background(), reader.Workspace, res.Approval.ID)
			if changed := kelso.CodeOf(err) == problem.FileChanged; changed != (name != "none") {
				t.Fatalf("execution: %v", err)
			}
			if e.streams.sent() != 0 {
				t.Fatal("a file step was sent")
			}
		})
	}
}
