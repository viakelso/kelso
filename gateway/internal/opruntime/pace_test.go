package opruntime_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// An op run of many requests (google.message.search reads every listed message) can outrun the connection's ceiling
// rate (5 rps, burst 20 by default): the broker then refuses a request mid-run with rate_limited, which would fail the
// whole call. A request the broker refuses for the rate, with a short wait, was never sent: the run waits that long and
// sends it again under a new grant, so the run keeps to the ceiling's pace.
func TestRunPacesOnBrokerRateRefusal(t *testing.T) {
	e := newEnv(t)
	ok := e.receiptFor(nil)
	var n, gids atomic.Int32
	seen := map[string]bool{}
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		g, _ := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
			Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: e.gpub}}})
		if !seen[string(g.Gid)] {
			seen[string(g.Gid)] = true
			gids.Add(1)
		}
		if n.Add(1) <= 2 { // two refusals in a row, then the request fits
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 5}}, nil
		}
		return ok(req)
	}
	if _, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 3 || gids.Load() != 3 {
		t.Fatalf("sent %d, grants %d: want the refused request sent again under a fresh grant", n.Load(), gids.Load())
	}
}

// A wait longer than a run should hold its request (a rate group's long refusal) is the caller's: rate_limited with
// the wait, nothing sent again.
func TestRunDoesNotPaceLongWaits(t *testing.T) {
	e := newEnv(t)
	var n atomic.Int32
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		n.Add(1)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 60000}}, nil
	}
	_, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
	if kelso.CodeOf(err) != problem.RateLimited || n.Load() != 1 {
		t.Fatalf("err %v, sent %d", err, n.Load())
	}
}

// A burst of 26 reads on one Jira connection. The ceiling serves 4 at a time (concurrency 4), and the broker refuses
// the rest with a short busy wait; a call queued behind the others waits longer than 8 such waits. A busy refusal is
// paced for as long as the request's and the run's pace budget allows, not a fixed number of times.
func TestRunPacesBehindABusyConnection(t *testing.T) {
	e := newEnv(t)
	ok := e.receiptFor(nil)
	var n atomic.Int32
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if n.Add(1) <= 20 { // twenty busy refusals in a row: the other calls hold the connection's slots
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 1}}, nil
		}
		return ok(req)
	}
	if _, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 21 {
		t.Fatalf("sent %d, want 21", n.Load())
	}
}

// The gateway's own in-flight limit on the broker's tunnel refuses before anything is sent: it is paced too.
func TestRunPacesOnTheGatewayInflightLimit(t *testing.T) {
	e := newEnv(t)
	ok := e.receiptFor(nil)
	var n atomic.Int32
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		if n.Add(1) <= 3 {
			return core.ExecResult{}, &kelso.Error{Code: problem.RateLimited, Detail: "the broker is at its in-flight limit",
				RetryAfter: time.Millisecond}
		}
		return ok(req)
	}
	if _, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`); err != nil {
		t.Fatal(err)
	}
	if n.Load() != 4 {
		t.Fatalf("sent %d, want 4", n.Load())
	}
}

// A rate group's refusal carries its bucket's real wait, longer than the busy wait: paced for the whole budget, a
// drained group would never refuse a caller (conformance TestPollBudgets). It is sent again at most 8 times.
func TestRunPacesARateRefusalOnlyAFewTimes(t *testing.T) {
	e := newEnv(t)
	var n atomic.Int32
	e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		n.Add(1)
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
			Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 300}}, nil
	}
	_, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
	if kelso.CodeOf(err) != problem.RateLimited || n.Load() != 9 {
		t.Fatalf("err %v, sent %d, want 9", err, n.Load())
	}
}

// 06 Held requests, the http path: an approved run's request refused rate_limited gives its grant back only when the
// frame proves it (no receipt: the broker's unsigned busy refusal; a receipt: signed by the broker for this grant and
// request, out "refused", ref rate_limited). A receipt of an earlier attempt (another grant), one for another request,
// or one that says the request ran keeps the grant counted, and the paced retry then needs a grant of its own.
func TestApprovedRunReturnsOnlyAProvedRefusal(t *testing.T) {
	for name, tc := range map[string]struct {
		receipt  bool
		mutate   func(*grant.Receipt)
		earlier  bool // the refusal carries the receipt the broker signed for the previous attempt's grant
		returned bool
	}{
		"unsigned busy":   {returned: true},
		"signed":          {receipt: true, returned: true},
		"earlier attempt": {receipt: true, earlier: true},
		"other request":   {receipt: true, mutate: func(r *grant.Receipt) { r.RH = make([]byte, 32) }},
		"ran":             {receipt: true, mutate: func(r *grant.Receipt) { r.Out, r.Ref = "ok", "" }},
	} {
		t.Run(name, func(t *testing.T) {
			st := &statement{n: 3}
			var kept []string
			e := newEnvWith(t, func(c *opruntime.Config) {
				c.Approvals = st
				c.OnGrantKept = func(_ core.WorkspaceID, _ core.BrokerID, _ core.CallID, refusal string, err error) {
					kept = append(kept, refusal+": "+err.Error())
				}
			})
			ok := e.receiptFor(nil)
			var n atomic.Int32
			var prev []byte // the receipt signed for the previous attempt's grant
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				k := n.Add(1)
				if k > 2 {
					return ok(req)
				}
				res := &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
					Refusal: grant.RefusalRateLimited, RetryAfterMs: 5}
				if tc.receipt {
					signed := e.refusalReceipt(t, req, grant.RefusalRateLimited, tc.mutate)
					res.Receipt = signed
					if tc.earlier && k == 2 {
						res.Receipt = prev
					}
					prev = signed
				}
				return core.ExecResult{Result: res}, nil
			}
			if _, err := e.runApproved(t, "github.repo.get", `{"owner":"acme","name":"api"}`); err != nil {
				t.Fatal(err)
			}
			want := 2 // both refusals
			if tc.earlier {
				want = 1 // the first refusal's own receipt proves it; the second's is the first grant's
			} else if !tc.returned {
				want = 0
			}
			if st.used != 3 || st.returned != want || len(kept) != 2-want {
				t.Fatalf("%d used, %d returned, want %d (kept %v)", st.used, st.returned, want, kept)
			}
		})
	}
}

// RunResult.NothingSent is a promise to the caller: true only when every grant of the run was refused by the router
// before sending, or by the broker with a refusal that sends nothing and is proved. Anything else may have run.
func TestNothingSentOnlyWhenCertain(t *testing.T) {
	refused := func(code string) func(*env, core.ExecRequest) (core.ExecResult, error) {
		return func(_ *env, req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_REFUSED, Refusal: code, RetryAfterMs: 60000}}, nil
		}
	}
	signedAs := func(code string, mutate func(*grant.Receipt)) func(*env, core.ExecRequest) (core.ExecResult, error) {
		return func(e *env, req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
				Refusal: code, RetryAfterMs: 60000, Receipt: e.refusalReceipt(t, req, code, mutate)}}, nil
		}
	}
	signed := func(mutate func(*grant.Receipt)) func(*env, core.ExecRequest) (core.ExecResult, error) {
		return signedAs(grant.RefusalRateLimited, mutate)
	}
	status := func(st brokerv1.ExecResult_Status) func(*env, core.ExecRequest) (core.ExecResult, error) {
		return func(_ *env, req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: st}}, nil
		}
	}
	for name, tc := range map[string]struct {
		answer func(*env, core.ExecRequest) (core.ExecResult, error)
		want   bool
	}{
		"no broker": {func(*env, core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "")
		}, true},
		"rate refusal":               {refused(grant.RefusalRateLimited), true},
		"signed rate refusal":        {signed(nil), true},
		"receipt says it ran":        {signed(func(r *grant.Receipt) { r.Out, r.Ref = "ok", "" }), false},
		"unproved unreachable":       {refused(grant.RefusalEndpointUnreachable), false},
		"unproved ceiling":           {refused(grant.RefusalCeilingDenied), false},
		"ceiling":                    {signedAs(grant.RefusalCeilingDenied, nil), true},
		"credential moved":           {signedAs(grant.RefusalCredentialMoved, nil), true},
		"receipt of another refusal": {signedAs(grant.RefusalCeilingDenied, func(r *grant.Receipt) { r.Ref = grant.RefusalAccountMismatch }), false},
		"answer of another account":  {signedAs(grant.RefusalAccountMismatch, nil), false},
		"failed":                     {status(brokerv1.ExecResult_FAILED), false},
		"unknown":                    {status(brokerv1.ExecResult_UNKNOWN_OUTCOME), false},
		"no result":                  {func(*env, core.ExecRequest) (core.ExecResult, error) { return core.ExecResult{}, nil }, false},
		"timeout": {func(*env, core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{}, context.DeadlineExceeded
		}, false},
		"caller gone while it runs": {func(*env, core.ExecRequest) (core.ExecResult, error) { return core.ExecResult{}, context.Canceled }, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) { return tc.answer(e, req) }
			res, err := e.run(t, "github.repo.get", `{"owner":"acme","name":"api"}`)
			if err == nil || res.NothingSent != tc.want {
				t.Fatalf("nothing sent %v, want %v (%v)", res.NothingSent, tc.want, err)
			}
		})
	}
}

// Once one request of a call went out, a later one that is refused before sending doesn't make it a call that sent nothing.
// The call's declared read doesn't count. A refusal other than for the rate doesn't go back to the approval's statement.
func TestARefusalAfterARequestIsNotNothingSent(t *testing.T) {
	for name, c := range map[string]struct {
		from int // the first request that is refused; 0 is the declared read
		want bool
	}{"the first of its own": {1, true}, "the second": {2, false}} {
		t.Run(name, func(t *testing.T) {
			e := newMailEnv(t, mailc.Connector(), mailServer(250))
			answer, n := e.router.Func, 0
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if n++; n > c.from {
					return e.refusal(req, grant.RefusalCeilingDenied, "", true)
				}
				return answer(req)
			}
			res, err := e.runApproved(t, "mail.message.trash", `{"id":"INBOX/9/4"}`)
			if kelso.CodeOf(err) != problem.BrokerRefused || res.NothingSent != c.want || n != c.from+1 {
				t.Fatalf("nothing sent %v, want %v (%v after %d requests)", res.NothingSent, c.want, err, n)
			}
			if e.approvals.used != c.from || e.approvals.returned != 0 {
				t.Fatalf("%d grants counted, %d returned", e.approvals.used, e.approvals.returned)
			}
		})
	}
}

// A call of a service's MCP tool is a session: a refusal about its credential can follow the session's first request, so it
// doesn't say that nothing was sent. One from before the session does.
func TestNothingSentInAnMCPSession(t *testing.T) {
	for code, want := range map[string]bool{grant.RefusalCredentialMoved: false, grant.RefusalCeilingDenied: true} {
		t.Run(code, func(t *testing.T) {
			e := newEnv(t)
			ah := make([]byte, 32)
			e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
				if req.Exec.GetMcp() == nil {
					t.Error("not an MCP action")
				}
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
					Refusal: code, RefusalDetail: "it was entered for a.example",
					Receipt: e.refusalReceipt(t, req, code, func(r *grant.Receipt) { r.RH = ah })}}, nil
			}
			res, err := e.rt.Run(t.Context(), core.RunRequest{Call: "call_1", DH: [32]byte{1},
				Decision: core.Decision{Outcome: core.OutcomeAllow, Rules: []string{"r"}},
				Descriptor: core.Descriptor{Workspace: "wsp_t", Principal: principal, Tier: core.TierMCP,
					Connection: core.ConnectionRef{ID: "con_gh", Label: "gh", Connector: "github", Scope: "shared"},
					Op:         &core.OpRef{ID: "github.mcp.write", Version: 1, Kind: "write"},
					MCP:        &core.MCPRef{Server: "github", Tool: "create_issue", Class: "write"}},
				MCP: &core.MCPCall{Server: "github", Tool: "create_issue", Arguments: json.RawMessage(`{}`), TDH: make([]byte, 32), AH: ah}})
			if kelso.CodeOf(err) != problem.BrokerRefused || res.NothingSent != want {
				t.Fatalf("nothing sent %v, want %v (%v)", res.NothingSent, want, err)
			}
			// The text doesn't claim it either.
			if code == grant.RefusalCredentialMoved && (!strings.Contains(err.Error(), "a.example") || strings.Contains(err.Error(), "Nothing was sent")) {
				t.Errorf("%v", err)
			}
		})
	}
}

// oneOp makes op the only one of the runtime's github connector.
func oneOp(t *testing.T, op kit.AnyOp) func(*opruntime.Config) {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	id := op.Definition().ID
	m.Ops, m.Watches = slices.DeleteFunc(m.Ops, func(o manifest.Op) bool { return o.ID != id }), nil
	reg, err := catalog.NewRegistry(catalog.Source{Connector: kit.Connector{ID: "github", Major: 1, Ops: []kit.AnyOp{op}}, Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	return func(c *opruntime.Config) { c.Registry = reg }
}

// A long read starts no request after its window (kit.StartLimiter). A refused request whose wait would end after it is
// given back at once, marked so that op code can end its page, and the caller still sees rate_limited with the wait.
func TestRunStartsNothingLate(t *testing.T) {
	for _, late := range []bool{true, false} {
		var n atomic.Int32
		var got error
		op := kit.Op[struct{}, struct{}]{ID: "github.user.get", Version: 1, Title: "T", Summary: "S",
			Run: func(ctx kit.Ctx, _ struct{}) (struct{}, error) {
				by := time.Now().Add(time.Minute)
				if late {
					by = time.Now().Add(500 * time.Millisecond)
				}
				ctx.(kit.StartLimiter).StartBy(by)
				_, got = ctx.DoRaw(ctx.Request("GET", "/user"))
				return struct{}{}, got
			}}
		e := newEnvWith(t, oneOp(t, op))
		ok := e.receiptFor(nil)
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			if n.Add(1) == 1 {
				return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
					Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalRateLimited, RetryAfterMs: 1000}}, nil
			}
			return ok(req)
		}
		_, err := e.run(t, "github.user.get", `{}`)
		if !late {
			if err != nil || n.Load() != 2 {
				t.Fatalf("within the window: %v, sent %d", err, n.Load())
			}
			continue
		}
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter != time.Second || n.Load() != 1 ||
			!errors.Is(got, kit.ErrRateBudget) || !kit.IsRateLimited(got) {
			t.Fatalf("past the window: %v (op code: %v), sent %d", err, got, n.Load())
		}
	}
}

// Op code can tell an answer over the response limit from any other unknown outcome, and ask for less.
func TestRunMarksATooLargeAnswer(t *testing.T) {
	var got error
	op := kit.Op[struct{}, struct{}]{ID: "github.user.get", Version: 1, Title: "T", Summary: "S",
		Run: func(ctx kit.Ctx, _ struct{}) (struct{}, error) {
			_, got = ctx.DoRaw(ctx.Request("GET", "/user"))
			return struct{}{}, got
		}}
	for refusal, want := range map[string]bool{grant.RefusalResponseTooLarge: true, "tunnel_dropped": false} {
		e := newEnvWith(t, oneOp(t, op))
		e.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(),
				Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: refusal}}, nil
		}
		_, err := e.run(t, "github.user.get", `{}`)
		var ke *kelso.Error
		if errors.Is(got, kit.ErrResponseTooLarge) != want || !errors.As(err, &ke) || ke.Code != problem.UnknownOutcome || ke.Refusal != refusal {
			t.Errorf("%s: op code got %v, the caller %v", refusal, got, err)
		}
	}
}
