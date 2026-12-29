package pipeline_test

import (
	"context"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/pkg/grant"
)

// A write's declared reads are authorized as part of the write (opruntime write_reads.go). These tests use a stand-in
// github.pull.merge without the repo_id lookup: that lookup is Describe's, before the write's decision, and stays
// decided as the requester's own read.

const wrHead = "1111111111111111111111111111111111111111"

// mergeNoLookup is github.pull.merge with its repository targets only (no repo_id lookup at Describe). preview, when
// set, replaces its Preview.
func mergeNoLookup(preview func(kit.Ctx, github.PullMergeIn) (kit.Preview, error)) kit.Op[github.PullMergeIn, github.Merged] {
	m := github.PullMerge
	m.Targets = kit.Targets{"owner": github.CanonicalOwner, "name": github.CanonicalName, "repo": github.CanonicalRepo}
	m.RuleFields = func(in github.PullMergeIn) map[string][]string {
		return map[string][]string{"repo": {in.Owner + "/" + in.Name}}
	}
	if preview != nil {
		m.Preview = preview
	}
	return m
}

// answerPulls makes the world's GitHub answer the pull request acme/api#3 (and acme/other#3) and its merge.
func answerPulls(w *world) {
	w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
		h := req.Exec.GetHttp()
		status, body := 404, `{"message":"Not Found"}`
		switch {
		case h.GetMethod() == "GET" && strings.HasSuffix(h.GetUrl(), "/pulls/3"):
			status, body = 200, `{"number":3,"title":"Add retry","state":"open","draft":false,"merged":false,"mergeable":true,`+
				`"head":{"ref":"retry","sha":"`+wrHead+`"},"base":{"ref":"main"},"user":{"login":"octo"},"commits":2}`
		case h.GetMethod() == "PUT" && h.GetUrl() == "https://api.github.com/repos/acme/api/pulls/3/merge":
			status, body = 200, `{"sha":"f00dfeedf00dfeedf00dfeedf00dfeedf00dfeed","merged":true}`
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http: &brokerv1.HttpResponse{Status: uint32(status)}}, Body: []byte(body)}, nil
	}
}

// writeOnly is a token for the merge alone: ops:write, no ops:read, its op constraints naming github.pull.merge.
func (w *world) writeOnly() core.Principal {
	p := w.principal(core.ScopeOpsWrite)
	p.Constraints.Ops = []string{"github.pull.merge"}
	return p
}

func (w *world) callAs(p core.Principal, op string, input string) (pipeline.CallResponse, error) {
	return w.p.Call(context.Background(), pipeline.CallRequest{Principal: p, Connection: "work-github", Op: op,
		Input: []byte(input)})
}

// approveAndExecute approves a held call as another user and executes it.
func (w *world) approveAndExecute(id core.ApprovalID) (pipeline.CallResponse, error) {
	w.t.Helper()
	other := w.principal()
	other.ID, other.Chain.IDs = "usr_approver", []core.PrincipalID{"usr_approver"}
	if _, err := w.approvals.Decide(context.Background(), other, core.DecisionInput{IDs: []core.ApprovalID{id},
		Verdict: "approve", Evidence: []byte{1}}); err != nil {
		w.t.Fatal(err)
	}
	return w.p.ExecuteApproved(context.Background(), w.wsp, id)
}

// readEntries returns the audit entries of declared reads (call.read and call.read_refused).
func (w *world) readEntries() []core.AuditEntry {
	var out []core.AuditEntry
	for _, e := range w.audit.Entries() {
		if e.Event == opruntime.EventRead || e.Event == opruntime.EventReadRefused {
			out = append(out, e)
		}
	}
	return out
}

const mergeInput = `{"owner":"acme","name":"api","number":3,"base":"main","sha":"` + wrHead + `"}`

// A token limited to the write (ops:write, constraints naming the merge only) holds, previews, approves and runs it:
// the merge's reads of github.pull.get on its own pull request are authorized as part of the merge, each sent on a
// read grant of github.pull.get and audited under the call with read.authorized_by write_pre_decision.
func TestWriteOnlyTokenRunsTheWritesReads(t *testing.T) {
	w := newWorldOps(t, nil, []kit.AnyOp{mergeNoLookup(nil)})
	answerPulls(w)
	resp, err := w.callAs(w.writeOnly(), "github.pull.merge", mergeInput)
	if err != nil || resp.Status != pipeline.StatusApprovalRequired || resp.Approval == nil {
		t.Fatalf("held: %v %+v", err, resp)
	}
	a, err := w.approvals.Get(context.Background(), w.wsp, resp.Approval.ID)
	if err != nil || !strings.Contains(a.Preview.Text, `"Add retry"`) {
		t.Fatalf("preview %+v %v", a.Preview, err)
	}
	done, err := w.approveAndExecute(resp.Approval.ID)
	if err != nil || done.Status != pipeline.StatusOK || !strings.Contains(string(done.Output), `"merged":true`) {
		t.Fatalf("executed: %v %s %s", err, done.Status, done.Output)
	}
	ks := grant.Keyset{V: 1, Wsp: string(w.wsp), Keys: []grant.KeysetKey{{Kid: w.signer.kid, Alg: grant.AlgEd25519, Pub: w.pub}}}
	var ops []string
	for _, r := range w.router.Requests {
		g, err := grant.Verify(r.Exec.GetGrant(), ks)
		if err != nil {
			t.Fatal(err)
		}
		ops = append(ops, g.Act.Op+" "+g.Cls.Kind)
	}
	if strings.Join(ops, ",") != "github.pull.get@1 read,github.pull.get@1 read,github.pull.get@1 read,github.pull.merge@1 write" {
		t.Fatalf("sent %v", ops)
	}
	var purposes []string
	for _, e := range w.readEntries() {
		r := e.Fields["read"].(map[string]any)
		if e.Event != opruntime.EventRead || e.Fields["call"] != string(resp.Call) || r["authorized_by"] != opruntime.AuthorizedByWrite {
			t.Fatalf("read entry %s %v", e.Event, e.Fields)
		}
		purposes = append(purposes, r["purpose"].(string))
	}
	if strings.Join(purposes, ",") != "plan,preview,check" {
		t.Fatalf("reads %v", purposes)
	}
}

// A read the write's target doesn't bind (another repository's pull request) is not covered by the write: it is
// decided as the requester's own read, so the write-only token can't make it (ops:read) and the call fails; a token
// with ops:read makes it, audited without write_pre_decision.
func TestUnboundWriteReadIsTheRequestersOwn(t *testing.T) {
	merge := mergeNoLookup(func(ctx kit.Ctx, in github.PullMergeIn) (kit.Preview, error) {
		var p github.Pull
		ref := github.IssueRef{RepoRef: github.RepoRef{Owner: "acme", Name: "other"}, Number: 3}
		err := kit.ReadOp(ctx, github.PullGet.ID, github.PullIn{IssueRef: ref, View: kit.View{Fields: kit.FieldsStandard}}, &p)
		return kit.Preview{Text: p.Title}, err
	})
	w := newWorldOps(t, nil, []kit.AnyOp{merge})
	answerPulls(w)
	if _, err := w.callAs(w.writeOnly(), "github.pull.merge", mergeInput); err == nil {
		t.Fatal("an unbound read ran on the write-only token")
	}
	var reasons []string
	for _, e := range w.readEntries() {
		if e.Event == opruntime.EventReadRefused {
			reasons = append(reasons, e.Fields["refusal"].(map[string]any)["reason"].(string))
		}
	}
	if !strings.Contains(strings.Join(reasons, ","), "scope") {
		t.Fatalf("refusals %v", reasons)
	}

	w = newWorldOps(t, nil, []kit.AnyOp{merge})
	answerPulls(w)
	resp, err := w.callAs(w.principal(), "github.pull.merge", mergeInput)
	if err != nil || resp.Status != pipeline.StatusApprovalRequired {
		t.Fatalf("own read: %v %+v", err, resp)
	}
	for _, e := range w.readEntries() {
		r := e.Fields["read"].(map[string]any)
		if r["purpose"] == opruntime.PurposePreview && r["authorized_by"] != nil {
			t.Fatalf("unbound read authorized by %v", r["authorized_by"])
		}
	}
}

// Policy on the read op is the write's pre-decision: ask on github.pull.get permits the merge's bound reads (held
// and run, even on a write-only token), and deny refuses the merge with policy_denied before anything is sent, the
// refusal audited with the read op's rule.
func TestWriteReadsFollowTheReadOpsPolicy(t *testing.T) {
	for _, c := range []struct {
		name string
		read core.Outcome
	}{{"ask", core.OutcomeAsk}, {"deny", core.OutcomeDeny}} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorldOps(t, nil, []kit.AnyOp{mergeNoLookup(nil)})
			answerPulls(w)
			w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
				if d.Op != nil && d.Op.ID == "github.pull.get" {
					return core.Decision{Outcome: c.read, Rules: []string{"pulls-" + c.name}}
				}
				dec := core.Decision{Outcome: core.OutcomeAsk, Rules: []string{"writes-ask"},
					Approvers: core.ApproverSpec{Users: []core.UserID{core.UserID(d.Principal.Root())}}, ExpiresIn: time.Hour}
				if dc.Approved {
					dec.Outcome = core.OutcomeAllow
				}
				return dec
			}
			resp, err := w.callAs(w.writeOnly(), "github.pull.merge", mergeInput)
			if c.read == core.OutcomeDeny {
				if kelso.CodeOf(err) != problem.PolicyDenied || len(w.router.Requests) != 0 {
					t.Fatalf("denied read: %v, %d sent", err, len(w.router.Requests))
				}
				es := w.readEntries()
				if len(es) == 0 || es[0].Event != opruntime.EventReadRefused ||
					es[0].Fields["refusal"].(map[string]any)["rule"] != "pulls-deny" {
					t.Fatalf("refusal entries %v", es)
				}
				return
			}
			if err != nil || resp.Status != pipeline.StatusApprovalRequired {
				t.Fatalf("held: %v %+v", err, resp)
			}
			done, err := w.approveAndExecute(resp.Approval.ID)
			if err != nil || done.Status != pipeline.StatusOK {
				t.Fatalf("executed: %v %s", err, done.Status)
			}
		})
	}
}
