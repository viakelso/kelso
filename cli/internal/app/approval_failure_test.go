package app

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
)

// Approvals wait and show say why an approved call failed (the result code and reason the
// gateway keeps on the approval), not only "failed", even when the wait doesn't carry the call's problem.
func TestApprovalFailureReason(t *testing.T) {
	h := newHarness(t)
	h.login()
	const apr = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	a := approval(apr, "Upload report.pdf")
	a.Status = gen.ApprovalStatusFailed
	code, reason := "broker_refused", "ceiling_denied: the broker's ceiling for this connection doesn't allow uploads"
	a.ResultCode, a.ResultSummary = &code, &reason
	h.g.WaitResult[apr] = gen.ApprovalWait{Approval: *a}
	h.g.Approvals[apr] = a
	r := h.run("approvals", "wait", apr)
	if want := clierr.FromProblem(&kelso.Problem{Code: code}).Exit; r.code != want {
		t.Errorf("exit %d, want %d", r.code, want)
	}
	if !strings.Contains(r.err, code) || !strings.Contains(r.err, "ceiling_denied") {
		t.Errorf("wait stderr lacks the code and reason: %q", r.err)
	}
	if !strings.Contains(r.err, clierr.CheckFirst) {
		t.Errorf("wait stderr doesn't say to check the service first: %q", r.err)
	}
	no := gen.ProblemReachedServiceNo
	h.g.WaitResult[apr] = gen.ApprovalWait{Approval: *a, Problem: &gen.Problem{Code: gen.ErrorCode(code), ReachedService: &no}}
	if r := h.run("approvals", "wait", apr); strings.Contains(r.err, clierr.CheckFirst) {
		t.Errorf("wait warns of a call that was never sent: %q", r.err)
	}
	r = h.run("approvals", "show", apr)
	if m := r.json(t); m["result_code"] != code || m["result_summary"] != reason {
		t.Errorf("show: %s", r.out)
	}
	r = h.run("approvals", "show", apr, "--plain")
	if !strings.Contains(r.out, code) || !strings.Contains(r.out, "ceiling_denied") {
		t.Errorf("show --plain: %s", r.out)
	}
}

// A call that a service's question held has its own outcome, whatever became of the question, and says so without guessing.
func TestQuestionedCallOutcome(t *testing.T) {
	h := newHarness(t)
	h.login()
	const apr = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	kind := gen.ApprovalKindService
	detail := "The access was removed. No response to the service's question was sent, so the call stopped there."
	for _, tc := range []struct {
		status  gen.ApprovalStatus
		service gen.ApprovalServiceStatus
		exit    int
		says    string
	}{
		{gen.ApprovalStatusDenied, gen.ApprovalServiceStatusCompleted, 0, ""},
		{gen.ApprovalStatusCancelled, gen.ApprovalServiceStatusRefused, clierr.ExitOther, detail},
		{gen.ApprovalStatusExpired, gen.ApprovalServiceStatusUnknown, clierr.ExitUnknownOutcome, detail},
	} {
		a := approval(apr, "Send the message")
		a.Kind, a.Status, a.ServiceStatus = &kind, tc.status, &tc.service
		w := gen.ApprovalWait{}
		if tc.says != "" {
			a.ServiceDetail = &detail
		} else {
			w.Result = &gen.CallResult{Call: "call_1", Status: gen.CallResultStatusOk, Data: map[string]any{"said": "no"}}
		}
		w.Approval = *a
		h.g.WaitResult[apr] = w
		r := h.run("approvals", "wait", apr)
		if r.code != tc.exit || !strings.Contains(r.err, tc.says) || strings.Contains(r.err, clierr.CheckFirst) {
			t.Errorf("%s, %s: exit %d: %s", tc.status, tc.service, r.code, r.err)
		}
	}
}

// kelso approvals wait --json prints exactly one JSON document on stdout on every terminal path, and an
// executed approval's document carries the call's result (the object the held write made); diagnostics go to stderr.
func TestApprovalsWaitOneDocument(t *testing.T) {
	h := newHarness(t)
	h.login()
	const apr = "apr_bbbbbbbbbbbbbbbbbbbbbbbbbb"
	for _, c := range []struct {
		status gen.ApprovalStatus
		result bool
		exit   int
	}{
		{gen.ApprovalStatusExecuted, true, 0},
		{gen.ApprovalStatusExecuted, false, 0},
		{gen.ApprovalStatusDenied, false, 4},
		{gen.ApprovalStatusExpired, false, 4},
		{gen.ApprovalStatusCancelled, false, 4},
	} {
		a := approval(apr, "Post a message")
		a.Status = c.status
		w := gen.ApprovalWait{Approval: *a}
		if c.result {
			w.Result = &gen.CallResult{Call: "call_1", Status: gen.CallResultStatusOk, Data: map[string]any{"ts": "1765.0001"}}
		}
		h.g.WaitResult[apr] = w
		h.g.Approvals[apr] = a
		for _, args := range [][]string{{"approvals", "wait", apr, "--json"}, {"approvals", "wait", apr}} {
			r := h.run(args...)
			dec := json.NewDecoder(strings.NewReader(r.out))
			var doc map[string]any
			if r.code != c.exit || dec.Decode(&doc) != nil || dec.More() {
				t.Errorf("%s %v: exit %d, want %d and one JSON document on stdout:\n%s", c.status, args, r.code, c.exit, r.out)
				continue
			}
			res, _ := doc["result"].(map[string]any)
			if c.result && (res == nil || !strings.Contains(r.out, "1765.0001")) {
				t.Errorf("%s %v: no result: %s", c.status, args, r.out)
			}
			if !c.result && c.status == gen.ApprovalStatusExecuted && !strings.Contains(r.err, "or it is not yours to read") {
				t.Errorf("%s %v: no note on the missing result: %s", c.status, args, r.err)
			}
		}
	}
}
