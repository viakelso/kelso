package pipeline

import (
	"context"
	"reflect"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Waited is what the answer to a wait for an approval is prepared from. Whoever renders it or fetches something for it
// does so by its access, whose Principal is also the one in the context it gets.
type Waited struct {
	core.ApprovalAccess // the caller's, as it stood when the preparation began
	Approval            core.Approval
	HasResult           bool // Principal may have the result of the approved call (Results.Look), which is then set
	Result
}

// Result is how an approved call ended: Response, or Err.
type Result struct {
	Response CallResponse
	Err      error
	Once     bool // it is handed out once: who does so uses it up first (Results.Use)
}

// ResultStore keeps the results of approved calls. *Results implements it.
type ResultStore interface {
	Look(ctx context.Context, wsp core.WorkspaceID, p core.Principal, a core.Approval) (Result, bool)
	Use(wsp core.WorkspaceID, id core.ApprovalID) bool
}

// waitTries is how often AnswerWait prepares an answer whose caller's access keeps changing.
const waitTries = 3

// AnswerWait waits for approval id as p and returns the answer that prepare makes of what p may see by then. It is the only
// way to such an answer, for REST and MCP: what a preparation reads or fetches takes time, so the approval is read and the
// access checked once more, last, and the answer goes out only when p would be shown the very same approval with the same
// access. All of the approval is compared, so that whatever narrows it (a data rule, a grant, a role) or moves it on counts
// without being named here; nothing in it changes by the mere passing of time. Otherwise the answer is prepared again,
// a few times and within the caller's timeout, and then the answer is transient. A result that is handed out once is used
// up only after that check, and never by a preparation.
func AnswerWait[T any](ctx context.Context, approvals core.ApprovalService, results ResultStore, p core.Principal, id core.ApprovalID,
	timeout time.Duration, prepare func(context.Context, Waited) (T, error)) (T, error) {
	var none T
	deadline := time.Now().Add(timeout)
	a, access, err := approvals.Wait(ctx, p, id, timeout)
	if err != nil {
		return none, err
	}
	for try := 1; ; try++ {
		p = access.Principal
		w := Waited{ApprovalAccess: access, Approval: a}
		pctx := core.WithPrincipal(ctx, p)
		ready := a.Status == core.ApprovalExecuted || a.Status == core.ApprovalFailed || a.Status == core.ApprovalUnknown
		if a.ServiceCall {
			ready = a.ServiceStatus == "completed" || a.ServiceStatus == "refused" || a.ServiceStatus == "unknown"
		}
		if ready && results != nil {
			w.Result, w.HasResult = results.Look(pctx, p.Workspace, p, a)
		}
		out, perr := prepare(pctx, w)
		var now core.ApprovalAccess
		if a, now, err = approvals.Wait(ctx, p, id, 0); err != nil {
			return none, err
		}
		same := access.Same(now) && reflect.DeepEqual(w.Approval, a)
		access = now
		switch {
		case same && perr != nil:
			return none, perr
		case same && (!w.Once || results.Use(p.Workspace, id)):
			return out, nil
		case try >= waitTries || !same && !time.Now().Before(deadline):
			return none, kelso.New(problem.Transient, "the approval or the access changed while the answer was prepared; wait for the approval again")
		}
	}
}
