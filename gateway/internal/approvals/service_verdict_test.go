package approvals_test

import (
	"context"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/mcpwire"
)

// A person who chooses a response has approved nothing: what they sign, the record and the log call it an answer and say which.
func TestTheChosenResponseIsRecordedAsAnAnswer(t *testing.T) {
	w, h := serviceWorld(t)
	client := newClientApp(w)
	w.svc = w.service(approvals.Config{Clients: client.reg, QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }})
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	one := 1
	chosen := []mcpwire.Answer{{Action: "accept", Choice: &one}}
	signed, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, chosen)
	if err != nil {
		t.Fatal(err)
	}
	st, err := evidence.DecodeStatement(signed.Statement)
	if err != nil || st.Dec != evidence.DecisionAnswer || !slices.Equal(st.ServiceAnswers(), []string{"choice 2"}) {
		t.Fatal("the signed words don't name the choice", st.Dec, st.Bind, err)
	}

	in := w.evidence(w.owner, w.ownerKey, signed, []core.ApprovalID{a.ID}, webauthntest.Options{})
	in.Verdict = approvals.VerdictApprove
	if _, err = w.svc.Decide(w.ctx, w.owner, in); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatal("an answer was taken for an approval", err)
	}
	app := client.inbox(w.ownerID, "owner")
	byApp, err := w.svc.ServiceClientStatement(w.ctx, app, a.ID, chosen)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.svc.ClientDecide(w.ctx, app, a.ID, client.sign(w.ownerID, byApp, "approve", nil)); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatal("an app's answer was taken for an approval", err)
	}

	in.Verdict = approvals.VerdictAnswer
	if _, err = w.svc.Decide(w.ctx, w.owner, in); err != nil {
		t.Fatal(err)
	}
	entries := w.audit.Entries()
	i := slices.IndexFunc(entries, func(e core.AuditEntry) bool {
		return e.Event == approvals.EventDecided && e.Fields["approval"] == string(a.ID)
	})
	if i < 0 || entries[i].Fields["decision"] != "answer" {
		t.Fatal("the log calls the answer something else")
	}
	person, err := w.svc.View(w.ctx, w.owner, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d := person.Approval.Decisions; person.Approval.Status != core.ApprovalApproved || len(d) != 1 || d[0].Verdict != "answer" || len(d[0].Answers) != 1 || d[0].Answers[0].Choice == nil || *d[0].Answers[0].Choice != one {
		t.Fatalf("the person can't see what was chosen: %+v", d)
	}
	agent, err := w.svc.View(w.ctx, w.agent, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if d := agent.Approval.Decisions; len(d) != 1 || d[0].Answers != nil {
		t.Fatalf("the agent is told the choice: %+v", d)
	}
	for _, by := range []core.Principal{w.owner, w.agent} {
		list, _, err := w.svc.List(w.ctx, by, core.ApprovalFilter{})
		if err != nil || len(list) != 1 || len(list[0].Approval.Decisions) != 1 {
			t.Fatal("the answered question is not listed", err)
		}
		if d := list[0].Approval.Decisions[0]; by.ID == w.agent.ID && d.Answers != nil || by.ID == w.owner.ID && (len(d.Answers) != 1 || d.Answers[0].Choice == nil || *d.Answers[0].Choice != one) {
			t.Fatalf("the list shows %s the choice %+v", by.ID, d.Answers)
		}
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	if cl.Refusal != nil {
		t.Fatal("the answer doesn't count", cl.Refusal)
	}
}

// Only a service's question is answered.
func TestAnOrdinaryApprovalIsNotAnswered(t *testing.T) {
	w := newWorld(t)
	a := w.hold(w.comment("exact"))
	in, _, err := w.sign(w.owner, w.ownerKey, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	in.Verdict = approvals.VerdictAnswer
	if _, err := w.svc.Decide(w.ctx, w.owner, in); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatal("an ordinary approval was answered", err)
	}
	in.Verdict = approvals.VerdictApprove
	if _, err := w.svc.Decide(w.ctx, w.owner, in); err != nil {
		t.Fatal(err)
	}
}
