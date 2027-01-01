package pipeline_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

// holdInternal holds and approves an internal op, of what cameBy says or of no service, and returns its approval id.
func holdInternal(t *testing.T, w *world, op string, cameBy ...core.Origin) core.ApprovalID {
	t.Helper()
	ctx := context.Background()
	d := core.Descriptor{Workspace: w.wsp, Tier: core.TierOp, Action: core.ActionRelease, Principal: w.principal(),
		Connection: w.conn.Ref, Op: &core.OpRef{ID: op, Version: 1, Kind: "write"}}
	a, err := w.approvals.Hold(ctx, core.HoldRequest{Origin: append(cameBy, core.OfNoService())[0], Call: core.CallID(ids.New(ids.PrefixCall)), Descriptor: d,
		Decision: core.Decision{Outcome: core.OutcomeAsk}, Input: []byte(`{"withheld":"w_x"}`)})
	if err != nil {
		t.Fatal(err)
	}
	approver := w.principal()
	approver.ID, approver.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(ctx, approver, core.DecisionInput{IDs: []core.ApprovalID{a.ID}, Verdict: "approve",
		Evidence: []byte{1}}); err != nil {
		t.Fatal(err)
	}
	return a.ID
}

// An approved kelso.* op runs inside the gateway through InternalOps, never at a broker, and its result reaches
// the requester's wait once.
func TestApprovedInternalOp(t *testing.T) {
	ran := 0
	w, p, _ := screenWorld(t, func(c *pipeline.Config) {
		c.InternalOps = core.InternalOps{"kelso.content.release@1": fakes.InternalOp(func(a core.Approval) ([]byte, error) {
			ran++
			return []byte(`{"released":1}`), nil
		})}
	})
	id := holdInternal(t, w, "kelso.content.release")
	resp, err := p.ExecuteApproved(context.Background(), w.wsp, id)
	if err != nil {
		t.Fatal(err)
	}
	if ran != 1 || resp.Internal == nil || string(resp.Internal.Result) != `{"released":1}` || len(w.router.Requests) != 0 {
		t.Fatalf("ran %d, %+v, %d broker requests", ran, resp.Internal, len(w.router.Requests))
	}
	if a, _ := w.approvals.Get(context.Background(), w.wsp, id); a.Status != core.ApprovalExecuted {
		t.Fatalf("status %s", a.Status)
	}
	if _, err := p.ExecuteApproved(context.Background(), w.wsp, id); kelso.CodeOf(err) != problem.ApprovalClosed || ran != 1 {
		t.Fatalf("second execution: %v (ran %d)", err, ran)
	}
}

// finishing calls ended when an approval's own end is there, before its caller knows.
type finishing struct {
	core.ApprovalService
	ended func(core.ApprovalID)
}

func (f finishing) Finish(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) error {
	err := f.ApprovalService.Finish(ctx, wsp, id, r)
	f.ended(id)
	return err
}

// The approval of an internal op ends by itself, with no call's entry. Its result, which may be told only once, isn't there
// yet when the end can first be read, so until then who reads it hears that the op still executes.
func TestInternalOpsEndIsToldWithItsResult(t *testing.T) {
	var w *world
	results, ended := pipeline.NewResults(nil, 0, 0), 0
	w, p, _ := screenWorld(t, func(c *pipeline.Config) {
		c.Results = results
		c.Approvals = finishing{c.Approvals, func(id core.ApprovalID) {
			if ended++; !results.Recording(w.wsp, id) {
				t.Error("who reads the end now hears that no result comes with it")
			}
		}}
		c.InternalOps = core.InternalOps{"kelso.content.release@1": fakes.InternalOp(func(core.Approval) ([]byte, error) {
			return []byte(`{"released":1}`), nil
		})}
	})
	id := holdInternal(t, w, "kelso.content.release")
	if _, err := p.ExecuteApproved(context.Background(), w.wsp, id); err != nil || ended != 1 {
		t.Fatalf("%v, ended %d times", err, ended)
	}
	if _, _, ok := results.Take(w.wsp, id); !ok || results.Recording(w.wsp, id) {
		t.Error("the result isn't told after the op")
	}
}

// An internal op this gateway doesn't know, or one that fails, fails the approval closed.
func TestApprovedInternalOpFailsClosed(t *testing.T) {
	w, p, _ := screenWorld(t, func(c *pipeline.Config) {
		c.InternalOps = core.InternalOps{"kelso.broken.op@1": fakes.InternalOp(func(core.Approval) ([]byte, error) {
			return nil, errors.New("boom")
		})}
	})
	for _, op := range []string{"kelso.content.release", "kelso.broken.op"} {
		id := holdInternal(t, w, op)
		if _, err := p.ExecuteApproved(context.Background(), w.wsp, id); err == nil {
			t.Fatalf("%s: executed", op)
		}
		if a, _ := w.approvals.Get(context.Background(), w.wsp, id); a.Status != core.ApprovalFailed {
			t.Fatalf("%s: status %s", op, a.Status)
		}
	}
}
