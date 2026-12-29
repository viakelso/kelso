package pipeline_test

import (
	"context"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// activityLog is a pipeline.ActivityRecorder that keeps what it is told.
type activityLog struct {
	mu     sync.Mutex
	ok     []core.ConnectionID
	failed []store.ConnectionActivityErrorParams
}

func (a *activityLog) CallOK(_ context.Context, _ *store.Queries, _ core.WorkspaceID, con core.ConnectionID, _ time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.ok = append(a.ok, con)
	return nil
}

func (a *activityLog) CallFailed(_ context.Context, _ *store.Queries, p store.ConnectionActivityErrorParams) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failed = append(a.failed, p)
	return nil
}

// TestCallActivity: the connection's health view learns each call's outcome from the pipeline, in the audit
// entry's transaction: a completed call, a failure once execution started (with its code, safe detail, broker
// refusal, op and call id, and a rate limit's retry time), and the policy refusals an owner can fix; never a
// refusal that says nothing about the connection (bad input).
func TestCallActivity(t *testing.T) {
	refuse := func(code string, retryMs uint32) func(core.ExecRequest) (core.ExecResult, error) {
		return func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_REFUSED, Refusal: code, RetryAfterMs: retryMs}}, nil
		}
	}
	for _, tc := range []struct {
		name    string
		in      any
		prep    func(w *world)
		ok      bool
		code    problem.Code
		refusal string
		limited bool
	}{
		{name: "completed", in: repoIn, prep: func(w *world) { w.router.Func = okRepo }, ok: true},
		{name: "invalid input is not the connection's", in: map[string]any{"owner": "ACME!"}},
		{name: "policy denies", in: repoIn, prep: func(w *world) {
			w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
				return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"no-github"}, DenyCode: "policy_denied"}
			}
		}, code: problem.PolicyDenied},
		{name: "ceiling refuses", in: repoIn, prep: func(w *world) { w.router.Func = refuse(grant.RefusalCeilingDenied, 0) },
			code: problem.BrokerRefused, refusal: grant.RefusalCeilingDenied},
		{name: "rate limited", in: repoIn, prep: func(w *world) { w.router.Func = refuse(grant.RefusalRateLimited, 30000) },
			code: problem.RateLimited, refusal: grant.RefusalRateLimited, limited: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			if tc.prep != nil {
				tc.prep(w)
			}
			_, err := w.call("github.repo.get", tc.in)
			a := w.activity
			switch {
			case tc.ok:
				if err != nil || len(a.ok) != 1 || a.ok[0] != w.conn.Ref.ID || len(a.failed) != 0 {
					t.Fatalf("err %v, activity %+v", err, a)
				}
			case tc.code == "":
				if len(a.ok)+len(a.failed) != 0 {
					t.Fatalf("activity %+v", a)
				}
			default:
				if len(a.ok) != 0 || len(a.failed) != 1 {
					t.Fatalf("activity %+v", a)
				}
				f := a.failed[0]
				if f.WorkspaceID != string(w.wsp) || f.ConnectionID != string(w.conn.Ref.ID) || f.Code != string(tc.code) ||
					f.Refusal != tc.refusal || f.Op != "github.repo.get@1" || f.Call == "" {
					t.Fatalf("failure %+v", f)
				}
				if (f.RateLimitedUntil != nil) != tc.limited {
					t.Fatalf("rate_limited_until %v", f.RateLimitedUntil)
				}
				// The audit entry of the same call names the same call id.
				es := w.audit.Entries()
				if len(es) != 1 || es[0].Fields["call"] != f.Call {
					t.Fatalf("audit %+v", es)
				}
			}
		})
	}
}
