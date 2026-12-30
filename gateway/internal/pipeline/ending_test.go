package pipeline_test

import (
	"context"
	"errors"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
)

var errCommit = errors.New("the connection broke at the commit")

// txWorld gives a pipeline transactions that can fail: what an approval's end and an entry do in one takes effect when
// it commits.
type txWorld struct {
	core.ApprovalService
	log     core.AuditLog
	open    bool
	writes  []func()
	commits [][]string // what each committed transaction holds, in order
	holds   []string
	// commit, when set, decides how a transaction that ends an approval commits: whether it takes effect, and what its
	// caller is told.
	commit func() (done bool, err error)
	read   func() // called when an approval's end is there, before its caller knows
}

func (x *txWorld) tx(ctx context.Context, _ core.WorkspaceID, fn func(q *store.Queries) error) error {
	x.open, x.writes, x.holds = true, nil, nil
	err := fn(nil)
	x.open = false
	if err != nil {
		return err
	}
	done := true
	if x.commit != nil && len(x.writes) > 0 {
		done, err = x.commit()
	}
	if done {
		for _, w := range x.writes {
			w()
		}
		x.commits = append(x.commits, x.holds)
		if x.read != nil && len(x.writes) > 0 {
			x.read()
		}
	}
	return err
}

func (x *txWorld) FinishIn(ctx context.Context, _ *store.Queries, wsp core.WorkspaceID, id core.ApprovalID, r core.ExecutionResult) (func(context.Context), error) {
	a, err := x.Get(ctx, wsp, id)
	if err != nil {
		return nil, err
	}
	if !x.open {
		return nil, errors.New("the approval ends outside the call's transaction")
	}
	if a.Status != core.ApprovalExecuting {
		return nil, nil
	}
	x.holds = append(x.holds, "approval "+string(r.Status))
	x.writes = append(x.writes, func() { _ = x.Finish(ctx, wsp, id, r) })
	return func(context.Context) {}, nil
}

func (x *txWorld) Append(_ context.Context, _ *store.Queries, e core.AuditEntry) error {
	x.holds = append(x.holds, e.Event)
	return nil
}

func (x *txWorld) Checkpoint(ctx context.Context, wsp core.WorkspaceID) (core.Checkpoint, error) {
	return x.log.Checkpoint(ctx, wsp)
}

func (x *txWorld) Verify(ctx context.Context, wsp core.WorkspaceID, from, to uint64) (core.VerifyReport, error) {
	return x.log.Verify(ctx, wsp, from, to)
}

// An approval ends in the transaction of its call's entry, once, however many declared reads the call made. A result is
// handed out only beside the end it belongs to: not when the transaction failed, not when it is unknown whether it did,
// and not when the approval was taken for lost meanwhile. The call runs once in every case.
func TestApprovalEndsWithItsCallsEntry(t *testing.T) {
	for name, tc := range map[string]struct {
		commit func() (bool, error)
		lost   bool // the approval becomes unknown while the call runs
		status core.ApprovalStatus
		result bool // the success is handed out
		last   []string
	}{
		"committed":                {status: core.ApprovalExecuted, result: true, last: []string{"approval executed", "call.completed"}},
		"rolled back":              {commit: func() (bool, error) { return false, errCommit }, status: core.ApprovalUnknown},
		"committed, answer lost":   {commit: func() (bool, error) { return true, errCommit }, status: core.ApprovalExecuted, last: []string{"approval executed", "call.completed"}},
		"taken for lost meanwhile": {lost: true, status: core.ApprovalUnknown, last: []string{"call.completed"}},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if d.Op == nil || d.Op.ID != "github.issue.comment.create" {
					return allowAll(d, dc) // the write's own lookup
				}
				return core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"ask"}}
			}
			x := &txWorld{ApprovalService: w.approvals, log: w.audit, commit: tc.commit}
			p := w.with(func(c *pipeline.Config) { c.Tx, c.Approvals, c.Audit = x.tx, x, x })
			resp, err := w.callOn(p, "github.issue.comment.create", commentIn)
			if err != nil || resp.Approval == nil {
				t.Fatalf("not held: %+v %v", resp, err)
			}
			ctx, id := context.Background(), resp.Approval.ID
			other := w.principal()
			other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
			if _, err := w.approvals.Decide(ctx, other, core.DecisionInput{IDs: []core.ApprovalID{id}, Verdict: "approve",
				Evidence: []byte{1}}); err != nil {
				t.Fatal(err)
			}
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if tc.lost {
					if err := w.approvals.Finish(ctx, w.wsp, id, core.ExecutionResult{Status: core.ApprovalUnknown}); err != nil {
						t.Error(err)
					}
				}
				return okComment(req)
			}
			early := false
			x.read = func() { _, _, early = w.results.Take(w.wsp, id) }
			_, _ = p.ExecuteApproved(ctx, w.wsp, id)

			if a, err := w.approvals.Get(ctx, w.wsp, id); err != nil || a.Status != tc.status {
				t.Errorf("approval %s %v, want %s", a.Status, err, tc.status)
			}
			if early {
				t.Error("the result was there before the call's end was known to be recorded")
			}
			got, rerr, ok := w.results.Take(w.wsp, id)
			if success := ok && rerr == nil; success != tc.result {
				t.Errorf("result %+v %v %v, want it handed out: %v", got, rerr, ok, tc.result)
			}
			if ok && rerr != nil && kelso.CodeOf(rerr) != problem.UnknownOutcome {
				t.Errorf("a waiter is told %v, want unknown_outcome", rerr)
			}
			if tc.last != nil {
				if last := x.commits[len(x.commits)-1]; len(last) != len(tc.last) || last[0] != tc.last[0] || last[len(last)-1] != tc.last[len(tc.last)-1] {
					t.Errorf("the last transaction holds %q, want %q", last, tc.last)
				}
			}
			if len(w.router.Requests) != 1 {
				t.Errorf("sent %d times", len(w.router.Requests))
			}
		})
	}
}
