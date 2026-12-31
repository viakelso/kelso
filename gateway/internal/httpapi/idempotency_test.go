package httpapi_test

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/pkg/grant"
)

// idemWorld is the API world with idempotency keys over a real store, and a broker that counts what it is sent.
type idemWorld struct {
	*world
	sends    atomic.Int32
	keys     *idempotency.Keys
	idem     *fakes.Clock
	approval approvalNow
	watches  *flakyWatches
	subs     *fakes.Subscriptions
	fix      *team.T
	second   *callstart.Records // another gateway's on the database
	uses     atomic.Int32       // what httpapi.Config.Used was told
}

// approvalNow is the approval service with the outcome a test gives every approval.
type approvalNow struct {
	core.ApprovalService
	status core.ApprovalStatus
	result *core.ExecutionResult
}

func (a *approvalNow) Get(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.Approval, error) {
	got, err := a.ApprovalService.Get(ctx, wsp, id)
	if a.status != "" {
		got.Status, got.Result = a.status, a.result
	}
	return got, err
}

// flakyWatches is the watch service whose next creation fails after it committed, when failAfter is set.
type flakyWatches struct {
	fakes.Watches
	failAfter bool
}

func (f *flakyWatches) Create(ctx context.Context, p core.Principal, r core.WatchRequest) (core.Watch, error) {
	w, err := f.Watches.Create(ctx, p, r)
	if err == nil && f.failAfter {
		f.failAfter = false
		return core.Watch{}, context.Canceled
	}
	return w, err
}

func newIdemWorld(t *testing.T) *idemWorld { return newIdemWorldKeeping(t, 0) }

// newIdemWorldKeeping is newIdemWorld with keys kept for retention.
func newIdemWorldKeeping(t *testing.T, retention time.Duration) *idemWorld {
	t.Helper()
	return newIdemWorldOps(t, retention)
}

// newIdemWorldOps is newIdemWorldKeeping with GitHub ops replaced by stand-ins.
func newIdemWorldOps(t *testing.T, retention time.Duration, ops ...kit.AnyOp) *idemWorld {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	w := &idemWorld{idem: fakes.NewClock(time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)),
		watches: &flakyWatches{Watches: fakes.Watches{Tx: st.WithWorkspace}}, subs: &fakes.Subscriptions{Tx: st.WithWorkspace}}
	if w.keys, err = idempotency.New(st.WithWorkspace, w.idem, retention); err != nil {
		t.Fatal(err)
	}
	idn, err := store.OpenIdentity(ctx, db.IdentityDSN, db.IdentitySchema, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	w.world = newWorldPipeline(t, ops, func(c *pipeline.Config) {
		gateway := func() *callstart.Records {
			l := idn.NewLease()
			if _, err := l.Hold(ctx); err != nil {
				t.Fatal(err)
			}
			r, err := callstart.New(callstart.Config{Store: st, Lease: l, Audit: c.Audit, Approvals: c.Approvals, Keys: w.keys})
			if err != nil {
				t.Fatal(err)
			}
			return r
		}
		c.Starts, w.second = gateway(), gateway()
	}, func(cfg *httpapi.Config) {
		w.approval.ApprovalService = cfg.Approvals
		cfg.Idempotency, cfg.Approvals, cfg.Watches, cfg.Subscriptions = w.keys, &w.approval, w.watches, w.subs
		cfg.Used = func(context.Context, core.Principal) { w.uses.Add(1) }
	})
	w.tx, w.fix = st.WithWorkspace, team.New(t, db)
	seed := "-- +goose Up\nINSERT INTO workspaces (workspace_id, name, slug) VALUES ('" + string(w.wsp) +
		"', 'Test', 'test');\n"
	if err := testkit.Seed(ctx, db.Admin, fstest.MapFS{"seed.sql": {Data: []byte(seed)}}); err != nil {
		t.Fatal(err)
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"writes"}}
	}
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		w.sends.Add(1)
		return okComment(req)
	}
	return w
}

const commentPath = "/v1/connections/work-github/ops/github.issue.comment.create"

func comment(body string) map[string]any {
	return map[string]any{"owner": "acme", "name": "api", "number": 7, "body": body}
}

// A retried at_most_once write with the same Idempotency-Key is never sent twice: the retry gets the first call's
// id, status and decision back (no output, which kelso doesn't keep), marked Idempotent-Replayed, and a body whose
// members are reordered is the same request. The same key with another body is a conflict; another user's same
// key is their own.
func TestIdempotentWriteIsSentOnce(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k1")
	var first gen.CallResult
	r.json(&first)
	if r.code != http.StatusOK || first.Data == nil || r.h.Get(httpapi.ReplayedHeader) != "" {
		t.Fatalf("first: %d %v %s", r.code, r.h, r.body)
	}
	retry := w.send(me, http.MethodPost, commentPath,
		`{"body":"LGTM","number":7,"name":"api","owner":"acme"}`, "Idempotency-Key", "k1", "Content-Type", "application/json")
	var again gen.CallResult
	retry.json(&again)
	if retry.code != http.StatusOK || retry.h.Get(httpapi.ReplayedHeader) != "true" || again.Call != first.Call ||
		again.Status != first.Status || again.Decision.Outcome != first.Decision.Outcome || again.Data != nil {
		t.Fatalf("retry: %d %v %s", retry.code, retry.h, retry.body)
	}
	if n := w.sends.Load(); n != 1 {
		t.Fatalf("sent %d times", n)
	}
	if r := w.send(me, http.MethodPost, commentPath, comment("something else"), "Idempotency-Key", "k1"); r.code != http.StatusConflict ||
		r.problem()["code"] != string(problem.Conflict) {
		t.Fatalf("another request under the key: %d %s", r.code, r.body)
	}
	other := me
	other.ID = core.PrincipalID(ids.New(ids.PrefixUser))
	other.Chain = core.Chain{IDs: []core.PrincipalID{other.ID}}
	if r := w.send(other, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k1"); r.code != http.StatusOK ||
		r.h.Get(httpapi.ReplayedHeader) != "" {
		t.Fatalf("another root's key: %d %v %s", r.code, r.h, r.body)
	}
	if n := w.sends.Load(); n != 2 {
		t.Fatalf("sent %d times", n)
	}
	if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", ""); r.code != http.StatusBadRequest {
		t.Fatalf("empty key: %d %s", r.code, r.body)
	}
}

// Keys are scoped to the calling principal, not the chain root: two apps of one user, and an app and its user,
// sending the same key and body each run their own call, and none replays another's outcome.
func TestIdempotencyKeysArePerPrincipal(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	app1, app2 := me, me
	app1.App, app1.ClientID = "app_one", "client_one"
	app2.App, app2.ClientID = "app_two", "client_two"
	calls := map[string]bool{}
	for i, p := range []core.Principal{me, app1, app2} {
		r := w.send(p, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "shared")
		var res gen.CallResult
		r.json(&res)
		if r.code != http.StatusOK || r.h.Get(httpapi.ReplayedHeader) != "" || calls[res.Call] {
			t.Fatalf("principal %d: %d %v %s", i, r.code, r.h, r.body)
		}
		calls[res.Call] = true
	}
	if n := w.sends.Load(); n != 3 {
		t.Fatalf("sent %d times", n)
	}
	// Each one's retry replays its own call.
	r := w.send(app2, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "shared")
	var res gen.CallResult
	r.json(&res)
	if r.h.Get(httpapi.ReplayedHeader) != "true" || !calls[res.Call] || w.sends.Load() != 3 {
		t.Fatalf("app retry: %d %v %s", r.code, r.h, r.body)
	}
}

// A refusal once a request has reached a broker (its grant was issued: the broker refused it as rate limited, or
// its store was unavailable) keeps the key: in an op of several requests an earlier one may have written, so the
// retry replays the problem and sends nothing again. Before anything was sent the same kind of refusal frees it
// (TestIdempotentKeyFreedWhenNothingWasSent).
func TestIdempotentRefusalAfterSendingKeepsTheKey(t *testing.T) {
	for refusal, code := range map[string]problem.Code{
		grant.RefusalRateLimited:      problem.RateLimited,
		grant.RefusalStoreUnavailable: problem.BrokerStoreUnavailable,
	} {
		t.Run(refusal, func(t *testing.T) {
			w := newIdemWorld(t)
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				w.sends.Add(1)
				// A wait beyond what a run paces (opruntime's maxPaceWait), so the rate refusal reaches the caller
				// after one send rather than being retried inside the run.
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
					Status: brokerv1.ExecResult_REFUSED, Refusal: refusal, RetryAfterMs: 60000}}, nil
			}
			me := w.principal()
			for i, replayed := range []string{"", "true"} {
				r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-later")
				if r.problem()["code"] != string(code) || r.h.Get(httpapi.ReplayedHeader) != replayed {
					t.Fatalf("try %d: %d %v %s", i, r.code, r.h, r.body)
				}
			}
			if n := w.sends.Load(); n != 1 {
				t.Fatalf("sent %d times", n)
			}
		})
	}
}

// A client that goes away: before anything was sent the key is freed and its retry runs; once the request has
// gone to the broker the key is kept and its retry sends nothing again.
func TestIdempotentClientGoneAway(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	w.reqCtx = gone
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-before")
	w.reqCtx = nil
	if n := w.sends.Load(); n != 0 {
		t.Fatalf("sent %d times with the client gone", n)
	}
	if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-before"); r.code != http.StatusOK ||
		r.h.Get(httpapi.ReplayedHeader) != "" {
		t.Fatalf("retry after going away before sending: %d %v %s", r.code, r.h, r.body)
	}

	during, cancel := context.WithCancel(context.Background())
	w.reqCtx = during
	w.router.Func = func(core.ExecRequest) (core.ExecResult, error) {
		w.sends.Add(1)
		cancel() // the client goes away while the request is at the broker
		return core.ExecResult{}, context.Canceled
	}
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-during")
	w.reqCtx = nil
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		w.sends.Add(1)
		return okComment(req)
	}
	if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-during"); r.h.Get(httpapi.ReplayedHeader) != "true" {
		t.Fatalf("retry after going away while sending: %d %v %s", r.code, r.h, r.body)
	}
	if n := w.sends.Load(); n != 2 {
		t.Fatalf("sent %d times", n)
	}
}

// An at_most_once write whose outcome is unknown stays unknown on a retry with its key: nothing is sent again.
func TestIdempotentUnknownOutcomeIsNotResent(t *testing.T) {
	w := newIdemWorld(t)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		w.sends.Add(1)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_UNKNOWN_OUTCOME}}, nil
	}
	me := w.principal()
	for i, replayed := range []string{"", "true"} {
		r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-unknown")
		if r.problem()["code"] != string(problem.UnknownOutcome) || r.h.Get(httpapi.ReplayedHeader) != replayed {
			t.Fatalf("try %d: %d %v %s", i, r.code, r.h, r.body)
		}
	}
	if n := w.sends.Load(); n != 1 {
		t.Fatalf("sent %d times", n)
	}
}

// A refusal before anything is sent that may pass later (no broker: the op's target lookup can't run, so the
// call is target_unresolved) frees the key: the retry runs.
func TestIdempotentKeyFreedWhenNothingWasSent(t *testing.T) {
	w := newIdemWorld(t)
	broker := w.router.Broker
	w.router.Broker = ""
	me := w.principal()
	if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k2"); r.code < 400 ||
		w.sends.Load() != 0 {
		t.Fatalf("no broker: %d %s", r.code, r.body)
	}
	w.router.Broker = broker
	if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k2"); r.code != http.StatusOK ||
		r.h.Get(httpapi.ReplayedHeader) != "" {
		t.Fatalf("retry: %d %v %s", r.code, r.h, r.body)
	}
	if n := w.sends.Load(); n != 1 {
		t.Fatalf("sent %d times", n)
	}
}

// A refusal before anything was sent that depends on state (here the policy) isn't pinned: once the policy
// allows the call, a retry with the same key runs it.
func TestIdempotentRefusalIsRedecided(t *testing.T) {
	w := newIdemWorld(t)
	allow := w.policy.Func
	w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
		if d.Op != nil && d.Op.Kind != "write" {
			return allow(d, dc) // the op's target lookup
		}
		return core.Decision{Outcome: core.OutcomeDeny, Rules: []string{"read-only"}, DenyCode: string(problem.PolicyDenied)}
	}
	me := w.principal()
	if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-deny"); r.problem()["code"] != string(problem.PolicyDenied) {
		t.Fatalf("denied: %d %s", r.code, r.body)
	} else if by, _ := r.problem()["decided_by"].(map[string]any); by["layer"] != "workspace" || by["rule"] != "read-only" ||
		by["changed_by"] != "workspace_admin" || r.problem()["detail"] != "read-only" {
		t.Errorf("the refusal's place: %s", r.body)
	}
	w.policy.Func = allow
	if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-deny"); r.code != http.StatusOK ||
		r.h.Get(httpapi.ReplayedHeader) != "" {
		t.Fatalf("after the policy changed: %d %v %s", r.code, r.h, r.body)
	}
}

// A held call retried with its key follows its approval: the same 202 while it is open, then the call's outcome as the
// approval wait reports it (unknown_outcome included), with nothing sent.
func TestIdempotentHeldCallReturnsItsOutcomeOnceSettled(t *testing.T) {
	w := newIdemWorld(t)
	w.policy.Func = nil // writes ask
	me := w.principal()
	var held gen.ApprovalRequired
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-held").json(&held)
	for _, c := range []struct {
		approval core.ApprovalStatus
		result   string
		status   int
		code     problem.Code // "": no problem
	}{
		{core.ApprovalPending, "", http.StatusAccepted, ""},
		{core.ApprovalApproved, "", http.StatusAccepted, ""},
		{core.ApprovalExecuting, "", http.StatusAccepted, ""},
		{core.ApprovalUnknown, string(problem.UnknownOutcome), http.StatusBadGateway, problem.UnknownOutcome},
		{core.ApprovalUnknown, "", http.StatusBadGateway, problem.UnknownOutcome},
		{core.ApprovalFailed, string(problem.NotFound), http.StatusNotFound, problem.NotFound},
		{core.ApprovalFailed, "", http.StatusInternalServerError, problem.Internal},
		{core.ApprovalDenied, "", http.StatusConflict, problem.ApprovalClosed},
		{core.ApprovalCancelled, "", http.StatusConflict, problem.ApprovalClosed},
		{core.ApprovalFailed, string(problem.UserDisabled), http.StatusForbidden, problem.UserDisabled},
		{core.ApprovalExpired, "", http.StatusGone, problem.ApprovalExpired},
		{core.ApprovalExecuted, "", http.StatusOK, ""},
	} {
		w.approval.status, w.approval.result = c.approval, &core.ExecutionResult{Status: c.approval, Code: c.result}
		r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-held")
		if r.code != c.status || r.h.Get(httpapi.ReplayedHeader) != "true" {
			t.Errorf("%s: %d %v %s", c.approval, r.code, r.h, r.body)
			continue
		}
		switch {
		case c.code != "":
			if p := r.problem(); p["code"] != string(c.code) || p["approval"] != held.Approval.Id || p["call"] != deref(held.Call) {
				t.Errorf("%s: %s", c.approval, r.body)
			} else if _, says := p["can_pass"]; says { // the approval is over, whatever ended it
				t.Errorf("%s says it can pass: %s", c.approval, r.body)
			}
		case c.status == http.StatusOK:
			var res gen.CallResult
			r.json(&res)
			if res.Call != deref(held.Call) || res.Status != gen.CallResultStatusOk || res.Data != nil ||
				res.Decision.Outcome != gen.CallDecisionOutcomeAllow || deref(res.Decision.DescriptorHash) == "" {
				t.Errorf("%s: %s", c.approval, r.body)
			}
		}
		// Another request under the key is still a conflict, never this call's outcome.
		if r := w.send(me, http.MethodPost, commentPath, comment("other"), "Idempotency-Key", "k-held"); r.problem()["code"] != string(problem.Conflict) {
			t.Errorf("%s, another request: %d %s", c.approval, r.code, r.body)
		}
	}
	if w.sends.Load() != 0 {
		t.Fatal("a retry ran the held call")
	}
}

// After the approved call ran, a retry with its key gets what the approval wait gives while the gateway holds it: the
// result with its data, or the problem of a write whose answer was lost. The write is sent once.
func TestIdempotentHeldCallAfterItRan(t *testing.T) {
	for _, lost := range []bool{false, true} {
		w := newIdemWorld(t)
		w.policy.Func = nil // writes ask
		if lost {
			w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				w.sends.Add(1)
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
					Status: brokerv1.ExecResult_UNKNOWN_OUTCOME}}, nil
			}
		}
		me := w.principal()
		var held gen.ApprovalRequired
		w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-ran").json(&held)
		id := held.Approval.Id
		var st gen.ApprovalStatement
		w.send(me, http.MethodPost, "/v1/approvals/statements", map[string]any{"approvals": []string{id}}).json(&st)
		if r := w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve",
			"challenge_id": st.ChallengeId, "credential": assertionJSON()}); r.code != http.StatusOK {
			t.Fatalf("decide: %d %s", r.code, r.body)
		}
		w.send(me, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil)
		r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-ran")
		if r.h.Get(httpapi.ReplayedHeader) != "true" {
			t.Fatalf("lost %v: not a replay: %d %s", lost, r.code, r.body)
		}
		if lost {
			if p := r.problem(); r.code != http.StatusBadGateway || p["code"] != string(problem.UnknownOutcome) ||
				p["call"] != deref(held.Call) || p["approval"] != id {
				t.Fatalf("lost: %d %s", r.code, r.body)
			}
		} else {
			var res gen.CallResult
			r.json(&res)
			if r.code != http.StatusOK || res.Call != deref(held.Call) || res.Data == nil {
				t.Fatalf("ran: %d %s", r.code, r.body)
			}
			// Once the gateway no longer holds the result, a repeat answers the same without its data.
			w.clock.Advance(pipeline.DefaultResultTTL + time.Second)
			r = w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-ran")
			var later gen.CallResult
			r.json(&later)
			if r.code != http.StatusOK || later.Data != nil || later.Call != res.Call || later.Status != res.Status ||
				later.Decision.Outcome != gen.CallDecisionOutcomeAllow || !reflect.DeepEqual(later.Decision, res.Decision) {
				t.Fatalf("after the result expired: %d %s, before %+v", r.code, r.body, res.Decision)
			}
		}
		if n := w.sends.Load(); n != 1 {
			t.Fatalf("lost %v: sent %d times", lost, n)
		}
	}
}

// A held call retried with its key gets the same approval back, with its wait URL.
func TestIdempotentHeldCallReturnsTheApproval(t *testing.T) {
	w := newIdemWorld(t)
	w.policy.Func = nil // writes ask
	me := w.principal()
	var a, b gen.ApprovalRequired
	r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k3")
	r.json(&a)
	r2 := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k3")
	r2.json(&b)
	if r.code != http.StatusAccepted || r2.code != http.StatusAccepted || a.Approval.Id != b.Approval.Id ||
		r2.h.Get(httpapi.ReplayedHeader) != "true" || r2.h.Get("Location") != a.Approval.WaitUrl {
		t.Fatalf("held: %d %s / %d %v %s", r.code, r.body, r2.code, r2.h, r2.body)
	}
}

// On POST /v1/ops/{op} the request hash binds the chosen account: a retry that resolves to the same account
// replays, one that would resolve to another is a conflict, never a replay of the first or a send on the other.
func TestIdempotentCallOpAnyBindsTheAccount(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	const path = "/v1/ops/github.issue.comment.create"
	body := func(connection string) map[string]any { return callAny(comment("LGTM"), connection) }
	r := w.send(me, http.MethodPost, path, body(""), "Idempotency-Key", "k-acct")
	wantAccount(t, r, "github@work-github", gen.Only)
	sent := len(w.router.Requests)

	// The same account, now named: a replay, nothing sent again.
	r = w.send(me, http.MethodPost, path, body("work-github"), "Idempotency-Key", "k-acct")
	if r.code != http.StatusOK || r.h.Get(httpapi.ReplayedHeader) != "true" || len(w.router.Requests) != sent {
		t.Fatalf("same account: %d %s", r.code, r.body)
	}
	wantAccount(t, r, "github@work-github", gen.Explicit)
	// A second account: the unnamed retry is ambiguous, never a silent replay or switch, and naming the other
	// account under the same key is a conflict.
	w.addConnection("oss", "")
	r = w.send(me, http.MethodPost, path, body(""), "Idempotency-Key", "k-acct")
	wantChoices(t, r, problem.AccountAmbiguous, "github@oss", "github@work-github")
	r = w.send(me, http.MethodPost, path, body("oss"), "Idempotency-Key", "k-acct")
	if r.code != http.StatusConflict || r.problem()["code"] != string(problem.Conflict) || len(w.router.Requests) != sent {
		t.Fatalf("other account under the same key: %d %s", r.code, r.body)
	}
}

// lookup is GET /v1/idempotency-key for p.
func (w *idemWorld) lookup(p core.Principal, key string) (gen.IdempotencyOutcome, resp) {
	w.t.Helper()
	r := w.send(p, http.MethodGet, "/v1/idempotency-key", nil, "Idempotency-Key", key)
	var o gen.IdempotencyOutcome
	if r.code == http.StatusOK {
		r.json(&o)
	}
	return o, r
}

func (w *idemWorld) wantNotFound(p core.Principal, key string) {
	w.t.Helper()
	if _, r := w.lookup(p, key); r.code != http.StatusNotFound || r.problem()["code"] != string(problem.NotFound) {
		w.t.Fatalf("lookup %q: %d %s", key, r.code, r.body)
	}
}

// A lookup answers with the call's id and status and runs nothing; a key never used, freed by a refusal, past the
// retention, or of another principal (the user, their app, another app) is not_found.
func TestIdempotencyLookup(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	app, app2 := me, me
	app.App, app.ClientID = "app_one", "client_one"
	app2.App, app2.ClientID = "app_two", "client_two"
	w.wantNotFound(app, "k1")
	var res gen.CallResult
	w.send(app, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k1").json(&res)
	sent := len(w.router.Requests)
	o, r := w.lookup(app, "k1")
	if r.code != http.StatusOK || o.State != gen.IdempotencyOutcomeStateDone || deref(o.Call) != res.Call || res.Call == "" ||
		o.Status == nil || *o.Status != gen.IdempotencyOutcomeStatusOk || o.Code != nil || o.Approval != nil {
		t.Fatalf("done: %d %s", r.code, r.body)
	}
	if r.h.Get("Cache-Control") != "no-store" {
		t.Fatalf("cacheable: %v", r.h)
	}
	w.wantNotFound(me, "k1")
	w.wantNotFound(app2, "k1")
	if len(w.router.Requests) != sent {
		t.Fatal("a lookup reached the broker")
	}

	allow := w.policy.Func
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny, DenyCode: string(problem.PolicyDenied)}
	}
	w.send(app, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-refused")
	w.policy.Func = allow
	w.wantNotFound(app, "k-refused")

	for _, key := range []string{"", "with space"} {
		if _, r := w.lookup(app, key); r.code != http.StatusBadRequest {
			t.Fatalf("key %q: %d %s", key, r.code, r.body)
		}
	}
	if r := w.send(app, http.MethodGet, "/v1/idempotency-key", nil); r.code != http.StatusBadRequest {
		t.Fatalf("no key: %d %s", r.code, r.body)
	}
	// Like the call, it takes ops:read or ops:write.
	for scope, want := range map[string]int{core.ScopeOpsRead: 200, core.ScopeOpsWrite: 200, core.ScopeEventsRead: 403} {
		p := app
		p.Scopes = []string{scope}
		if _, r := w.lookup(p, "k1"); r.code != want {
			t.Fatalf("%s: %d %s", scope, r.code, r.body)
		}
	}
	w.idem.Advance(idempotency.DefaultRetention)
	w.wantNotFound(app, "k1")
}

// At the shortest retention, a call that runs for much longer (a long upload) stays in_progress, and a retry is a
// conflict, never a second send. Its outcome is then kept for the whole retention.
func TestIdempotencyLongRunningCall(t *testing.T) {
	w := newIdemWorldKeeping(t, idempotency.MinRetention)
	me := w.principal()
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		w.sends.Add(1)
		for range 4 {
			if o, r := w.lookup(me, "k-run"); o.State != gen.IdempotencyOutcomeStateInProgress {
				t.Errorf("running: %d %s", r.code, r.body)
			}
			if r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-run"); r.code != http.StatusConflict {
				t.Errorf("retry while running: %d %s", r.code, r.body)
			}
			w.idem.Advance(idempotency.MinRetention)
			if _, err := w.keys.Sweep(context.Background(), w.wsp); err != nil {
				t.Error(err)
			}
		}
		return okComment(req)
	}
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-run")
	w.idem.Advance(idempotency.MinRetention - time.Second)
	if o, r := w.lookup(me, "k-run"); o.State != gen.IdempotencyOutcomeStateDone {
		t.Fatalf("finished: %d %s", r.code, r.body)
	}
	if n := w.sends.Load(); n != 1 {
		t.Fatalf("sent %d times", n)
	}
	w.idem.Advance(time.Second)
	w.wantNotFound(me, "k-run")
}

// A write whose answer was lost is unknown_outcome with its call id; one refused once a request may have been sent
// is done, failed, with the problem's code.
func TestIdempotencyLookupFailures(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_UNKNOWN_OUTCOME}}, nil
	}
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-unknown")
	if o, r := w.lookup(me, "k-unknown"); o.State != gen.IdempotencyOutcomeStateUnknownOutcome || deref(o.Call) == "" || o.Status != nil {
		t.Fatalf("unknown: %d %s", r.code, r.body)
	}
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalStoreUnavailable}}, nil
	}
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-failed")
	if o, r := w.lookup(me, "k-failed"); o.State != gen.IdempotencyOutcomeStateDone || deref(o.Call) == "" || o.Status == nil ||
		*o.Status != gen.IdempotencyOutcomeStatusFailed || deref(o.Code) != string(problem.BrokerStoreUnavailable) {
		t.Fatalf("failed: %d %s", r.code, r.body)
	}
}

// A client that lost the answer to a write learns from the lookup whether the service was reached, as the answer said.
func TestLookupSaysWhetherTheServiceWasReached(t *testing.T) {
	for name, tc := range map[string]struct {
		answer func(core.ExecRequest) (core.ExecResult, error)
		want   string
	}{
		"refused by the broker without proof": {func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalStoreUnavailable}}, nil
		}, "unknown"},
		"refused by the service": {func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
				Http: &brokerv1.HttpResponse{Status: http.StatusUnprocessableEntity}}, Body: []byte(`{}`)}, nil
		}, "unknown"},
		"answer lost": {func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_UNKNOWN_OUTCOME}}, nil
		}, "unknown"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newIdemWorld(t)
			me := w.principal()
			w.router.Func = tc.answer
			lost := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k").problem()
			if lost["reached_service"] != tc.want {
				t.Fatalf("the answer says %v, want %s", lost["reached_service"], tc.want)
			}
			if o, r := w.lookup(me, "k"); o.ReachedService == nil || string(*o.ReachedService) != tc.want {
				t.Fatalf("the lookup doesn't say %s: %d %s", tc.want, r.code, r.body)
			}
		})
	}
	w := newIdemWorld(t)
	me := w.principal()
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-ok")
	if o, r := w.lookup(me, "k-ok"); o.State != gen.IdempotencyOutcomeStateDone || o.ReachedService != nil {
		t.Errorf("ran: %s", r.body)
	}
	// The gateway stopped during the call.
	if _, err := w.keys.Begin(context.Background(), w.wsp, idempotency.Scope(me), "k-lost", [32]byte{}); err != nil {
		t.Fatal(err)
	}
	if o, r := w.lookup(me, "k-lost"); o.State != gen.IdempotencyOutcomeStateInProgress || o.ReachedService != nil {
		t.Errorf("running: %s", r.body)
	}
	w.idem.Advance(idempotency.Stale)
	if o, r := w.lookup(me, "k-lost"); o.State != gen.IdempotencyOutcomeStateUnknownOutcome || o.ReachedService == nil ||
		*o.ReachedService != gen.IdempotencyOutcomeReachedServiceUnknown {
		t.Errorf("lost: %s", r.body)
	}
	// Nothing was sent: the key is free again.
	w.router.Func = func(core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
	}
	if p := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-unsent").problem(); p["reached_service"] != "no" {
		t.Errorf("no broker: %v", p)
	}
	w.wantNotFound(me, "k-unsent")
}

// An approved call that failed says it too, while the gateway keeps its error, and unknown from then on.
func TestLookupOfAFailedApproval(t *testing.T) {
	w := newIdemWorld(t)
	w.policy.Func = nil // writes ask
	w.router.Func = func(core.ExecRequest) (core.ExecResult, error) {
		return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
	}
	me := w.principal()
	var held gen.ApprovalRequired
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k").json(&held)
	id := held.Approval.Id
	var st gen.ApprovalStatement
	w.send(me, http.MethodPost, "/v1/approvals/statements", map[string]any{"approvals": []string{id}}).json(&st)
	if r := w.send(me, http.MethodPost, "/v1/approvals/"+id+"/decision", map[string]any{"verdict": "approve",
		"challenge_id": st.ChallengeId, "credential": assertionJSON()}); r.code != http.StatusOK {
		t.Fatalf("decide: %d %s", r.code, r.body)
	}
	w.send(me, http.MethodGet, "/v1/approvals/"+id+"/wait?timeout=5", nil) // its answer is lost
	for _, want := range []string{"no", "unknown"} {
		o, r := w.lookup(me, "k")
		if o.Status == nil || *o.Status != gen.IdempotencyOutcomeStatusFailed || o.ReachedService == nil || string(*o.ReachedService) != want {
			t.Fatalf("want failed and %s: %d %s", want, r.code, r.body)
		}
		w.clock.Advance(pipeline.DefaultResultTTL + time.Second)
	}
}

// A held call's lookup names the pending approval, and follows it once it is decided.
func TestIdempotencyLookupHeld(t *testing.T) {
	w := newIdemWorld(t)
	w.policy.Func = nil // writes ask
	me := w.principal()
	var held gen.ApprovalRequired
	w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-held").json(&held)
	for _, c := range []struct {
		approval core.ApprovalStatus // "": as it is, pending
		result   string
		state    gen.IdempotencyOutcomeState
		status   gen.IdempotencyOutcomeStatus
		reached  string
	}{
		{"", "", gen.IdempotencyOutcomeStateHeld, "", ""},
		{core.ApprovalApproved, "", gen.IdempotencyOutcomeStateHeld, "", ""},
		{core.ApprovalExecuting, "", gen.IdempotencyOutcomeStateInProgress, "", ""},
		{core.ApprovalExecuted, "", gen.IdempotencyOutcomeStateDone, gen.IdempotencyOutcomeStatusOk, ""},
		{core.ApprovalFailed, string(problem.Transient), gen.IdempotencyOutcomeStateDone, gen.IdempotencyOutcomeStatusFailed, "unknown"},
		{core.ApprovalDenied, "", gen.IdempotencyOutcomeStateDone, gen.IdempotencyOutcomeStatusDenied, "no"},
		{core.ApprovalExpired, "", gen.IdempotencyOutcomeStateDone, gen.IdempotencyOutcomeStatusExpired, "no"},
		{core.ApprovalCancelled, "", gen.IdempotencyOutcomeStateDone, gen.IdempotencyOutcomeStatusCancelled, "no"},
		{core.ApprovalUnknown, string(problem.UnknownOutcome), gen.IdempotencyOutcomeStateUnknownOutcome, "", "unknown"},
	} {
		w.approval.status, w.approval.result = c.approval, &core.ExecutionResult{Status: c.approval, Code: c.result}
		o, r := w.lookup(me, "k-held")
		var status gen.IdempotencyOutcomeStatus
		if o.Status != nil {
			status = *o.Status
		}
		reached := ""
		if o.ReachedService != nil {
			reached = string(*o.ReachedService)
		}
		if reached != c.reached {
			t.Errorf("approval %q: reached_service %q, want %q", c.approval, reached, c.reached)
		}
		code := c.result
		if c.state != gen.IdempotencyOutcomeStateDone {
			code = ""
		}
		if o.State != c.state || status != c.status || deref(o.Code) != code || deref(o.Approval) != held.Approval.Id ||
			held.Approval.Id == "" || deref(o.Call) != deref(held.Call) {
			t.Errorf("approval %q: %d %s", c.approval, r.code, r.body)
		}
	}
	if w.sends.Load() != 0 {
		t.Fatal("a lookup ran the held call")
	}
}

// Creating a watch or a subscription honours the key as a call does: a retry gets the same one as it is now, another
// body is a conflict, another principal's key is their own, a refusal frees the key, and the key of a deleted one
// never creates a second. The lookup names what was created.
func TestIdempotentCreations(t *testing.T) {
	watch := func(kind string) map[string]any {
		return map[string]any{"connection": "work-github", "kind": kind, "events": []string{"issue.updated"},
			"subscription": "sub_x", "args": map[string]any{"b": 1, "a": 2}}
	}
	for _, c := range []struct {
		path          string
		body, another map[string]any
		reordered     string
		refused       map[string]any
		named         func(gen.IdempotencyOutcome) string
		scope         string
	}{
		{"/v1/watches", watch("github.issue.changed"), watch("github.pr.changed"),
			`{"args":{"a":2,"b":1},"events":["issue.updated"],"subscription":"sub_x","kind":"github.issue.changed","connection":"work-github"}`,
			watch(""), func(o gen.IdempotencyOutcome) string { return deref(o.Watch) }, core.ScopeEventsWatch},
		{"/v1/subscriptions", map[string]any{"name": "board", "ttl_s": 7200}, map[string]any{"name": "other", "ttl_s": 7200},
			`{"ttl_s":7200,"name":"board"}`, map[string]any{"content": "none"},
			func(o gen.IdempotencyOutcome) string { return deref(o.Subscription) }, core.ScopeEventsRead},
	} {
		t.Run(c.path, func(t *testing.T) {
			w := newIdemWorld(t)
			me := w.principal(core.ScopeEventsRead, core.ScopeEventsWatch) // no ops scope: the lookup takes the creation's
			app := me
			app.App, app.ClientID = "app_one", "client_one"
			create := func(p core.Principal, body any, key string) (string, resp) {
				t.Helper()
				r := w.send(p, http.MethodPost, c.path, body, "Idempotency-Key", key, "Content-Type", "application/json")
				var got struct{ ID string }
				if r.code == http.StatusCreated {
					r.json(&got)
				}
				return got.ID, r
			}
			first, r := create(me, c.body, "k1")
			if first == "" || r.h.Get(httpapi.ReplayedHeader) != "" {
				t.Fatalf("first: %d %v %s", r.code, r.h, r.body)
			}
			if again, r := create(me, c.reordered, "k1"); again != first || r.h.Get(httpapi.ReplayedHeader) != "true" {
				t.Fatalf("retry: %d %v %s", r.code, r.h, r.body)
			}
			if _, r := create(me, c.another, "k1"); r.code != http.StatusConflict {
				t.Fatalf("another body: %d %s", r.code, r.body)
			}
			if other, r := create(app, c.body, "k1"); other == "" || other == first {
				t.Fatalf("the user's app: %d %s", r.code, r.body)
			}
			if o, r := w.lookup(me, "k1"); o.State != gen.IdempotencyOutcomeStateDone || c.named(o) != first {
				t.Fatalf("lookup: %d %s", r.code, r.body)
			}
			// Another scope than the creation's own doesn't read it.
			for _, scope := range []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeEventsRead, core.ScopeEventsWatch} {
				p := me
				p.Scopes = []string{scope}
				want := http.StatusForbidden
				if scope == c.scope {
					want = http.StatusOK
				}
				if _, r := w.lookup(p, "k1"); r.code != want {
					t.Fatalf("lookup with %s: %d %s", scope, r.code, r.body)
				}
			}
			if _, r := create(me, c.refused, "k-refused"); r.code < 400 {
				t.Fatalf("refused: %d %s", r.code, r.body)
			}
			if id, r := create(me, c.body, "k-refused"); id == "" || id == first {
				t.Fatalf("after a refusal: %d %s", r.code, r.body)
			}
			if r := w.send(me, http.MethodDelete, c.path+"/"+first, nil); r.code != http.StatusNoContent {
				t.Fatalf("delete: %d %s", r.code, r.body)
			}
			if _, r := create(me, c.body, "k1"); r.code != http.StatusNotFound {
				t.Fatalf("retry after the delete: %d %s", r.code, r.body)
			}
		})
	}
}

// Concurrent creations with one key create one watch: every other request gets it back or a conflict.
func TestIdempotentConcurrentCreations(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal(core.ScopeEventsRead, core.ScopeEventsWatch)
	body := map[string]any{"connection": "work-github", "kind": "github.issue.changed", "events": []string{"issue.updated"},
		"subscription": "sub_x"}
	id := oneCreated(t, func() resp { return w.send(me, http.MethodPost, "/v1/watches", body, "Idempotency-Key", "k1") })
	page, err := w.watches.List(context.Background(), me, core.WatchFilter{})
	if err != nil || len(page.Items) != 1 || string(page.Items[0].ID) != id {
		t.Fatalf("watches: %+v %v", page.Items, err)
	}
}

// oneCreated sends create many times at once and returns the one id created: exactly one response is a first one, and
// the others are its replay or a conflict.
func oneCreated(t *testing.T, create func() resp) string {
	t.Helper()
	res := make(chan resp)
	const n = 8
	for range n {
		go func() { res <- create() }()
	}
	first, replayed := "", []string{}
	for range n {
		r := <-res
		var got struct{ ID string }
		switch r.code {
		case http.StatusCreated:
			r.json(&got)
			if r.h.Get(httpapi.ReplayedHeader) == "true" {
				replayed = append(replayed, got.ID)
			} else if first == "" {
				first = got.ID
			} else {
				t.Errorf("created twice: %s, %s", first, got.ID)
			}
		case http.StatusConflict:
		default:
			t.Errorf("create: %d %s", r.code, r.body)
		}
	}
	for _, id := range replayed {
		if id != first {
			t.Errorf("replayed %s, created %s", id, first)
		}
	}
	if first == "" {
		t.Fatal("none created")
	}
	return first
}

// A creation that committed and then failed (the client went away, a read after the commit) keeps its key: the retry
// gets the watch that exists, never a second one.
func TestIdempotentCreationFailingAfterItsCommit(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal(core.ScopeEventsRead, core.ScopeEventsWatch)
	body := map[string]any{"connection": "work-github", "kind": "github.issue.changed", "events": []string{"issue.updated"},
		"subscription": "sub_x"}
	w.watches.failAfter = true
	if r := w.send(me, http.MethodPost, "/v1/watches", body, "Idempotency-Key", "k1"); r.code == http.StatusCreated {
		t.Fatalf("first: %d %s", r.code, r.body)
	}
	r := w.send(me, http.MethodPost, "/v1/watches", body, "Idempotency-Key", "k1")
	page, err := w.watches.List(context.Background(), me, core.WatchFilter{})
	if err != nil || r.code != http.StatusCreated || r.h.Get(httpapi.ReplayedHeader) != "true" || len(page.Items) != 1 {
		t.Fatalf("retry: %d %v %s; %d watches", r.code, r.h, r.body, len(page.Items))
	}
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// A write that kelso broke off after the service answered its first request keeps its key as unknown_outcome: a replayed
// definite failure would send the caller off to write again under another key.
func TestIdempotentWriteBrokenOffIsUnknown(t *testing.T) {
	op := github.IssueCommentCreate
	once := op.Run
	op.Run = func(ctx kit.Ctx, in github.IssueCommentCreateIn) (github.Comment, error) {
		if _, err := once(ctx, in); err != nil {
			return github.Comment{}, err
		}
		return once(ctx, in)
	}
	w := newIdemWorldOps(t, 0, &op)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		w.sends.Add(1)
		w.signBroken.Store(true) // the second request can't be signed
		return okComment(req)
	}
	me := w.principal()
	for i, replayed := range []string{"", "true"} {
		r := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k-broken-off")
		if r.problem()["code"] != string(problem.UnknownOutcome) || r.h.Get(httpapi.ReplayedHeader) != replayed {
			t.Fatalf("try %d: %d %v %s", i, r.code, r.h, r.body)
		}
		w.signBroken.Store(false) // the key is readable again: the retry still sends nothing
	}
	if n := w.sends.Load(); n != 1 {
		t.Fatalf("sent %d times", n)
	}
}

// The outcome under a key is recorded with the call's entry. When that transaction fails the caller of a write hears
// unknown_outcome, and so does every retry: nothing is sent again.
func TestIdempotencyKeyEndsWithTheCallsEntry(t *testing.T) {
	t.Run("a named connection", func(t *testing.T) { keyEndsWithTheCallsEntry(t, commentPath) })
	t.Run("the gateway's choice", func(t *testing.T) { keyEndsWithTheCallsEntry(t, "/v1/ops/github.issue.comment.create") })
}

func keyEndsWithTheCallsEntry(t *testing.T, call string) {
	t.Helper()
	w := newIdemWorld(t)
	me, real := w.principal(), w.tx
	path, in := "/v1/idempotency-key", comment("LGTM")
	if call != commentPath {
		in = callAny(in, "")
	}
	var inTx string
	w.tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		return real(ctx, wsp, func(q *store.Queries) error {
			err := fn(q)
			row, gerr := q.IdempotencyGet(ctx, string(wsp), idempotency.Scope(me), "k1")
			if err == nil && gerr == nil && row.ResponseStatus != nil {
				inTx = fmt.Sprint(*row.ResponseStatus)
			}
			return err
		})
	}
	if r := w.send(me, http.MethodPost, call, in, "Idempotency-Key", "k1"); r.code != http.StatusOK || inTx != "200" {
		t.Fatalf("%d %s; the entry's transaction holds outcome %q", r.code, r.body, inTx)
	}

	w.tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		return real(ctx, wsp, func(q *store.Queries) error { return cmp.Or(fn(q), errors.New("no commit")) })
	}
	for i := range 2 {
		r := w.send(me, http.MethodPost, call, in, "Idempotency-Key", "k2")
		if r.problem()["code"] != string(problem.UnknownOutcome) || r.problem()["reached_service"] == "no" {
			t.Fatalf("try %d: %d %s", i, r.code, r.body)
		}
	}
	if r := w.send(me, http.MethodGet, path, nil, "Idempotency-Key", "k2"); !strings.Contains(string(r.body), `"unknown_outcome"`) {
		t.Fatalf("lookup: %d %s", r.code, r.body)
	}
	if n := w.sends.Load(); n != 2 {
		t.Fatalf("sent %d times, want once per key", n)
	}
}

// A refused call frees its key with its entry. When it isn't known whether that took effect, the key isn't freed again: a
// retry that took it meanwhile would lose it, and a third request would send the write a second time.
func TestIdempotencyKeyIsNotFreedTwice(t *testing.T) {
	w := newIdemWorld(t)
	me, real, broker := w.principal(), w.tx, w.router.Broker
	sending, answer, second := make(chan struct{}), make(chan struct{}), make(chan resp, 1)
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if w.sends.Add(1) == 1 {
			close(sending)
			<-answer
		}
		return okComment(req)
	}
	send := func() resp {
		return w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k1")
	}
	var once atomic.Bool
	w.tx = func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error {
		if err := real(ctx, wsp, fn); err != nil || !once.CompareAndSwap(false, true) {
			return err
		}
		w.router.Broker = broker
		go func() { second <- send() }()
		select {
		case <-sending:
		case r := <-second:
			t.Errorf("the retry wasn't sent: %d %s", r.code, r.body)
			close(sending)
		}
		return errors.New("the answer to the commit was lost")
	}
	w.router.Broker = ""
	if r := send(); r.code < 400 {
		t.Fatalf("no broker: %d %s", r.code, r.body)
	}
	if r := send(); r.code != http.StatusConflict {
		t.Errorf("a third request while the retry runs: %d %s", r.code, r.body)
	}
	close(answer)
	if r := <-second; r.code != http.StatusOK || w.sends.Load() != 1 {
		t.Fatalf("the retry: %d %s, sent %d times", r.code, r.body, w.sends.Load())
	}
}

// Another gateway ended a write that was taken for lost. Its caller hears unknown_outcome, and so does a retry with the
// same key, with the call's id: the write isn't sent again.
func TestIdempotencyKeyOfALostCall(t *testing.T) {
	w := newIdemWorld(t)
	me := w.principal()
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		w.sends.Add(1)
		w.fix.Exec(`UPDATE ` + w.fix.Ident("gateway_leases") + ` SET until = clock_timestamp()`)
		if n, err := w.second.Recover(t.Context(), w.wsp); err != nil || n != 1 {
			t.Errorf("the other gateway ended %d calls: %v", n, err)
		}
		// The first gateway may never come back to say so itself.
		if r := w.send(me, http.MethodGet, "/v1/idempotency-key", nil, "Idempotency-Key", "k1"); !strings.Contains(string(r.body), `"unknown_outcome"`) {
			t.Errorf("lookup before the first gateway is back: %d %s", r.code, r.body)
		}
		return okComment(req)
	}
	first := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k1")
	retry := w.send(me, http.MethodPost, commentPath, comment("LGTM"), "Idempotency-Key", "k1")
	for name, r := range map[string]resp{"the caller": first, "a retry": retry} {
		if p := r.problem(); p["code"] != string(problem.UnknownOutcome) || p["reached_service"] != "unknown" || p["call"] == nil || p["call"] != first.problem()["call"] {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if retry.h.Get(httpapi.ReplayedHeader) != "true" || w.sends.Load() != 1 {
		t.Errorf("replayed %q, sent %d times", retry.h.Get(httpapi.ReplayedHeader), w.sends.Load())
	}
	if r := w.send(me, http.MethodGet, "/v1/idempotency-key", nil, "Idempotency-Key", "k1"); !strings.Contains(string(r.body), `"unknown_outcome"`) {
		t.Errorf("lookup: %d %s", r.code, r.body)
	}
}
