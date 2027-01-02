package approvals_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/callstart"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/mcpwire"
)

func serviceWorld(t *testing.T) (*world, core.HoldRequest) {
	t.Helper()
	w := newWorld(t)
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeAllow}
	}
	w.svc = w.service(approvals.Config{QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }})
	h := w.holdRequest(w.comment("private input"))
	h.Summary = "The service asks for a person's response"
	h.Preview.Text = ""
	h.Preview.After = ""
	h.Preview.RiskNotes = nil
	h.Service = &core.ServiceHold{Question: core.ServiceQuestion{Broker: broker, Slot: "default", Pending: mcpwire.Pending{
		V: 1, Continuation: strings.Repeat("12", 16), QuestionDigest: strings.Repeat("34", 32), Deadline: w.clock.Now().Add(7 * 24 * time.Hour).UnixMilli(),
		Questions: []mcpwire.Question{{Message: "A private service question", Choices: []mcpwire.Choice{{Label: "Same answer", Lifetime: "once"}, {Label: "Same answer", Lifetime: "once"}, {Label: "Remember", Lifetime: "unknown"}}}},
	}}, Payload: []byte(`{"journal":"private state"}`)}
	return w, h
}

func TestServiceQuestionsBindEachTabsExactChoiceAndClaimOnce(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if a.ExpiresAt.UnixMilli() != h.Service.Question.Pending.Deadline {
		t.Fatal("service expiration was replaced by kelso's ordinary limit")
	}
	if _, err = w.svc.Statement(w.ctx, w.owner, []core.ApprovalID{a.ID}); err == nil {
		t.Fatal("service question prepared without an explicit response")
	}
	zero, one := 0, 1
	first, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &one}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, first, []core.ApprovalID{a.ID}, webauthntest.Options{}))
	if err != nil {
		t.Fatal(err)
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	reply, err := mcpwire.ReadReply(cl.Reply)
	if err != nil || len(reply.Answers) != 1 || reply.Answers[0].Choice == nil || *reply.Answers[0].Choice != 0 {
		t.Fatal("a later tab replaced the confirmed choice", err)
	}
	if !bytes.Equal(cl.Payload, h.Service.Payload) {
		t.Fatal("sealed operation journal changed")
	}
	_, err = w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.ApprovalClosed)
	if err := w.svc.UseGrant(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, w.svc.UseGrant(w.ctx, w.wsp, a.ID), problem.ApprovalClosed)
}

func TestAServiceRefusalNeedsNoPasskeyAndNeverSelectsAServiceChoice(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	a, err = w.deny(w.owner, a.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != core.ApprovalDenied {
		t.Fatal("the person's refusal changed into an approval")
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	reply, err := mcpwire.ReadReply(cl.Reply)
	if err != nil || len(reply.Answers) != 1 || reply.Answers[0].Action != "decline" || reply.Answers[0].Choice != nil {
		t.Fatal("refusal selected or invented a service choice", err)
	}
	if err := w.svc.UseGrant(w.ctx, w.wsp, a.ID); err != nil {
		t.Fatal(err)
	}
	wantCode(t, w.svc.UseGrant(w.ctx, w.wsp, a.ID), problem.ApprovalClosed)
}

func TestAServiceResultSurvivesRestartOnlyForTheRequestingAgent(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	final := json.RawMessage(`{"known":"private result"}`)
	err = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		return w.svc.EndServiceCallIn(w.ctx, q, w.wsp, h.Call, cl.Version, cl.Executor, h.Origin, "completed", "", "", final)
	})
	if err != nil {
		t.Fatal(err)
	}
	restarted := w.service(approvals.Config{})
	a, err = restarted.Get(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, person := range []core.Principal{w.owner, w.alice, w.dev} {
		got, found, err := restarted.StoredServiceResult(w.ctx, person, a)
		if err != nil || found || len(got.Payload) != 0 {
			t.Fatal("a principal other than the requesting agent loaded the result", err)
		}
	}
	got, found, err := restarted.StoredServiceResult(w.ctx, w.agent, a)
	if err != nil || !found || !bytes.Equal(got.Payload, final) {
		t.Fatal("requester lost the sealed result after restart", err)
	}
	clear(got.Payload)
	w.clock.Advance(24*time.Hour + time.Second)
	_, _, err = restarted.StoredServiceResult(w.ctx, w.agent, a)
	wantCode(t, err, problem.NotFound)
}

func TestAnUnknownLifetimeServiceChoiceNeedsConnectionSettingsPermission(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	remember := 2
	_, err = w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &remember}})
	wantCode(t, err, problem.InsufficientScope)
	w.svc = w.service(approvals.Config{QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }, MayChangeConnection: func(context.Context, core.Principal, core.ConnectionID) error { return nil }})
	if _, err = w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &remember}}); err != nil {
		t.Fatal(err)
	}
}

func TestAServiceQuestionKeepsAndResumesItsOriginalCallRecord(t *testing.T) {
	w, h := serviceWorld(t)
	lease := w.idn.NewLease()
	w.svc = w.service(approvals.Config{Lease: lease})
	keys, err := idempotency.New(w.store.WithWorkspace, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	records, err := callstart.New(callstart.Config{Store: w.store, Lease: lease, Audit: w.audit, Approvals: w.svc, Keys: keys, Clock: w.clock})
	if err != nil {
		t.Fatal(err)
	}
	c := callstart.Call{ID: h.Call, Principal: w.agent, Connection: h.Descriptor.Connection, Op: "github.issue.comment.create@1", Tier: "op", Decision: core.Decision{Outcome: core.OutcomeAllow}}
	original := records.Open(c)
	if err := original.Grant(w.ctx, broker, []byte("first request")); err != nil {
		t.Fatal(err)
	}
	entry := original.EntryID()
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	original.Suspend()
	original.Close()
	if n, err := records.Recover(w.ctx, w.wsp); err != nil || n != 0 {
		t.Fatal("waiting service call was recorded as lost", n, err)
	}
	if _, err = w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	resumed, err := records.Resume(w.ctx, c, entry)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.EntryID() != entry {
		t.Fatal("the resumed call replaced its audit id")
	}
	if err := original.Grant(w.ctx, broker, []byte("old caller")); err == nil {
		t.Fatal("the suspended executor sent again")
	}
	if err := resumed.Grant(w.ctx, broker, []byte("service response")); err != nil {
		t.Fatal(err)
	}
	err = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		owned, e := resumed.EndIn(w.ctx, q)
		if e == nil && !owned {
			t.Fatal("lost the original record")
		}
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
	resumed.Ended()
	resumed.Close()
}

func TestAChangedPolicyEndsAClaimedServiceResponseWithoutPermissionToSend(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	choice := 0
	st, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &choice}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, st, []core.ApprovalID{a.ID}, webauthntest.Options{})); err != nil {
		t.Fatal(err)
	}
	w.policy.Func = func(core.Descriptor, core.DecisionContext) core.Decision {
		return core.Decision{Outcome: core.OutcomeDeny}
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	if cl.Refusal == nil || len(cl.Payload) == 0 || cl.Version == 0 {
		t.Fatal("the refusal lost the interrupted call's durable end")
	}
	if len(w.broker.Requests) != 0 {
		t.Fatal("service response sent after policy withdrawal")
	}
}

func TestAServiceResponseIsRecoveredOnlyAfterItsExecutorEnds(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	original, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(original.Payload)
	defer clear(original.Reply)
	second := w.service(approvals.Config{})
	_, err = second.ClaimServiceWork(w.ctx, w.wsp, a.ID)
	wantCode(t, err, problem.ApprovalClosed)
	w.leasesEnd()
	recovered, err := second.ClaimServiceWork(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(recovered.Payload)
	defer clear(recovered.Reply)
	if !recovered.Recover || recovered.Executor == original.Executor || !bytes.Equal(recovered.Reply, original.Reply) || recovered.Version <= original.Version {
		t.Fatal("recovery lost the exact response or kept its dead owner")
	}
	if _, err = w.svc.SaveServiceCall(w.ctx, w.wsp, h.Call, original.Version, original.Executor, h.Origin, original.Payload); err == nil {
		t.Fatal("old executor changed a recovered call")
	}
}

func TestAnExpiredUnansweredServiceQuestionIsEndedWithoutInventingAResponse(t *testing.T) {
	w, h := serviceWorld(t)
	h.Service.Question.Pending.Deadline = w.clock.Now().Add(time.Minute).UnixMilli()
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	w.clock.Advance(2 * time.Minute)
	if _, err := w.svc.Sweep(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	ids, _, err := w.svc.ServiceWork(w.ctx, w.wsp, "")
	if err != nil || len(ids) != 1 || ids[0] != a.ID {
		t.Fatal("ended question was not found by recovery", err)
	}
	cl, err := w.svc.ClaimServiceWork(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	if cl.Refusal == nil || !cl.Settled || cl.Recover || len(cl.Reply) != 0 {
		t.Fatal("expiry manufactured a service response")
	}
}

func TestAnAuthorizedOutsideAppAnswersTheExactServiceChoice(t *testing.T) {
	for _, verdict := range []string{"answer", "reject"} {
		t.Run(verdict, func(t *testing.T) {
			w, h := serviceWorld(t)
			client := newClientApp(w)
			w.svc = w.service(approvals.Config{Clients: client.reg, QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }})
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			p := client.inbox(w.ownerID, "owner")
			one := 1
			st, err := w.svc.ServiceClientStatement(w.ctx, p, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &one}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.svc.ClientDecide(w.ctx, p, a.ID, client.sign(w.ownerID, st, verdict, nil)); err != nil {
				t.Fatal(err)
			}
			claimed, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(claimed.Payload)
			defer clear(claimed.Reply)
			reply, err := mcpwire.ReadReply(claimed.Reply)
			if err != nil || len(reply.Answers) != 1 {
				t.Fatal("the client decision lost its bound response", err)
			}
			answer := reply.Answers[0]
			if verdict == "answer" && (answer.Action != "accept" || answer.Choice == nil || *answer.Choice != one) {
				t.Fatal("client selection was replaced")
			}
			if verdict == "reject" && (answer.Action != "decline" || answer.Choice != nil || !claimed.Declined) {
				t.Fatal("client rejection did not become the protocol refusal")
			}
		})
	}
}

func TestAnAgentCannotAnswerAServiceQuestionEvenWithAnApprovalScope(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	agent := w.agent
	agent.Level = core.LevelTop
	agent.Scopes = append(agent.Scopes, core.ScopeApprovalsDecide, core.ScopeApprovalsReadAll)
	zero := 0
	if _, err = w.svc.ServiceStatement(w.ctx, agent, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}}); err == nil {
		t.Fatal("an agent prepared a service answer")
	}
	if _, err = w.deny(agent, a.ID, ""); err == nil {
		t.Fatal("an agent sent a protocol refusal")
	}
}

func TestALastingServiceAnswerLosesItsAuthorityWhenConnectionSettingsAccessIsWithdrawn(t *testing.T) {
	w, h := serviceWorld(t)
	mayChange := true
	w.svc = w.service(approvals.Config{QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }, MayChangeConnection: func(context.Context, core.Principal, core.ConnectionID) error {
		if !mayChange {
			return kelso.New(problem.InsufficientScope, "connection settings permission is required")
		}
		return nil
	}})
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	remember := 2
	st, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &remember}})
	if err != nil {
		t.Fatal(err)
	}
	decision := w.evidence(w.owner, w.ownerKey, st, []core.ApprovalID{a.ID}, webauthntest.Options{})
	mayChange = false
	if _, err = w.svc.Decide(w.ctx, w.owner, decision); err == nil {
		t.Fatal("a lasting response kept authority after settings access ended")
	}
	a, err = w.svc.Get(w.ctx, w.wsp, a.ID)
	if err != nil || a.Status != core.ApprovalPending {
		t.Fatal("a refused response changed the human verdict", err)
	}
}

func TestAnOversizedRetainedServiceResultDoesNotChangeTheKnownOutcomeAndExpiresAfterTheEnd(t *testing.T) {
	w, h := serviceWorld(t)
	w.svc = w.service(approvals.Config{ServiceRetention: time.Second})
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	w.clock.Advance(2 * time.Second)
	if err := w.svc.SweepServiceQuestions(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	rows := 0
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		v, e := q.ServiceQuestionCallGet(w.ctx, string(w.wsp), string(h.Call))
		rows = len(v)
		return e
	}); err != nil || rows != 1 {
		t.Fatal("a live executor lost its private journal", err)
	}
	payload, _ := json.Marshal(strings.Repeat("x", approvals.MaxServiceResultBytes))
	defer clear(payload)
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		return w.svc.EndServiceCallIn(w.ctx, q, w.wsp, h.Call, cl.Version, cl.Executor, h.Origin, "completed", "", "", payload)
	}); err != nil {
		t.Fatal(err)
	}
	a, err = w.svc.Get(w.ctx, w.wsp, a.ID)
	if err != nil || a.ServiceStatus != "completed" {
		t.Fatal("result size changed a known completed outcome", err)
	}
	result, found, err := w.svc.StoredServiceResult(w.ctx, w.agent, a)
	if err != nil || !found || result.Status != "completed" || !bytes.Contains(result.Payload, []byte("service_question_result_max_bytes")) {
		t.Fatal("oversized result did not name its retention limit", err)
	}
	clear(result.Payload)
	w.clock.Advance(2 * time.Second)
	if err := w.svc.SweepServiceQuestions(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if _, _, err := w.svc.StoredServiceResult(w.ctx, w.agent, a); kelso.CodeOf(err) != problem.NotFound {
		t.Fatal("terminal private result outlived its operator retention", err)
	}
}

func TestAServiceAnswerStillNeedsItsPersonWhenKelsoPolicyAllowsTheCall(t *testing.T) {
	for _, change := range []string{"role removed", "membership ended"} {
		t.Run(change, func(t *testing.T) {
			w, h := serviceWorld(t)
			h.Decision.Approvers = core.ApproverSpec{Roles: []string{"approver"}}
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			zero := 0
			st, err := w.svc.ServiceStatement(w.ctx, w.alice, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.svc.Decide(w.ctx, w.alice, w.evidence(w.alice, w.aliceKey, st, []core.ApprovalID{a.ID}, webauthntest.Options{})); err != nil {
				t.Fatal(err)
			}
			if change == "role removed" {
				w.exec(fmt.Sprintf(`DELETE FROM role_bindings WHERE workspace_id = '%s' AND user_id = '%s'`, w.wsp, w.aliceID))
			} else {
				w.exec(fmt.Sprintf(`UPDATE users SET status = 'disabled' WHERE workspace_id = '%s' AND id = '%s'`, w.wsp, w.aliceID))
			}
			cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(cl.Payload)
			defer clear(cl.Reply)
			if kelso.CodeOf(cl.Refusal) != problem.PolicyDenied {
				t.Fatal("a no-longer-eligible person's response could be sent", cl.Refusal)
			}
			if said := core.Unanswered(cl.Refusal, false).Error(); !strings.Contains(said, "The person who answered is no longer eligible to decide this service question. No response") {
				t.Fatal("nobody reads why", said)
			}
		})
	}
}

func TestTheActualServiceDecidersSettingsRightStillHoldsAtEveryDispatch(t *testing.T) {
	for _, outside := range []bool{false, true} {
		for _, phase := range []string{"claim", "again"} {
			for _, choice := range []string{"lasting", "once", "decline"} {
				t.Run(fmt.Sprintf("outside app %v %s %s", outside, phase, choice), func(t *testing.T) {
					w, h := serviceWorld(t)
					mayChange := true
					h.Decision.Approvers = core.ApproverSpec{Users: []core.UserID{w.aliceID}}
					var client *clientApp
					person := w.alice
					var clients core.ClientDecisions
					if outside {
						client = newClientApp(w)
						clients = client.reg
						person = client.inbox(w.aliceID, "approver")
					}
					w.svc = w.service(approvals.Config{Clients: clients, QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }, MayChangeConnection: func(_ context.Context, p core.Principal, _ core.ConnectionID) error {
						if p.Root() != core.PrincipalID(w.aliceID) || outside && p.App != string(client.app.App) {
							t.Fatal("settings check used somebody other than the actual decider")
						}
						if !mayChange {
							return kelso.New(problem.InsufficientScope, "connection settings permission is required")
						}
						return nil
					}})
					a, err := w.svc.Hold(w.ctx, h)
					if err != nil {
						t.Fatal(err)
					}
					if choice == "decline" {
						if outside {
							zero := 0
							st, e := w.svc.ServiceClientStatement(w.ctx, person, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
							if e != nil {
								t.Fatal(e)
							}
							_, err = w.svc.ClientDecide(w.ctx, person, a.ID, client.sign(w.aliceID, st, "reject", nil))
						} else {
							_, err = w.deny(person, a.ID, "")
						}
					} else {
						ordinal := 0
						if choice == "lasting" {
							ordinal = 2
						}
						answers := []mcpwire.Answer{{Action: "accept", Choice: &ordinal}}
						if outside {
							st, e := w.svc.ServiceClientStatement(w.ctx, person, a.ID, answers)
							if e != nil {
								t.Fatal(e)
							}
							_, err = w.svc.ClientDecide(w.ctx, person, a.ID, client.sign(w.aliceID, st, "answer", nil))
						} else {
							st, e := w.svc.ServiceStatement(w.ctx, person, a.ID, answers)
							if e != nil {
								t.Fatal(e)
							}
							_, err = w.svc.Decide(w.ctx, person, w.evidence(person, w.aliceKey, st, []core.ApprovalID{a.ID}, webauthntest.Options{}))
						}
					}
					if err != nil {
						t.Fatal(err)
					}
					if phase == "claim" {
						mayChange = false
					}
					claimed, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
					defer clear(claimed.Payload)
					defer clear(claimed.Reply)
					if err == nil {
						err = claimed.Refusal
					}
					if phase == "again" {
						if err != nil {
							t.Fatal(err)
						}
						mayChange = false
						_, err = claimed.Again(w.ctx, nil)
					}
					if choice == "lasting" {
						wantCode(t, err, problem.InsufficientScope)
					} else if err != nil {
						t.Fatal("one-time or refusal lost its ordinary eligibility", err)
					}
				})
			}
		}
	}
}

func TestAStoppedServiceRunCanRecoverBeforeItsProcessLeaseEnds(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	zero := 0
	statement, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, statement, []core.ApprovalID{a.ID}, webauthntest.Options{})); err != nil {
		t.Fatal(err)
	}
	first, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(first.Payload)
	defer clear(first.Reply)
	// The final journal save may commit without returning its new version to the stopped run.
	if _, err = w.svc.SaveServiceCall(w.ctx, w.wsp, h.Call, first.Version, first.Executor, h.Origin, first.Payload); err != nil {
		t.Fatal(err)
	}
	failed, cancel := context.WithCancel(w.ctx)
	cancel()
	if err = w.svc.ReleaseServiceCall(failed, w.wsp, h.Call, first.Version, first.Executor); err == nil {
		t.Fatal("cancelled handoff write unexpectedly succeeded")
	}
	left, err := w.svc.LeftOver(w.ctx, []core.WorkspaceID{w.wsp})
	if err != nil || len(left) != 1 || left[0] != w.wsp {
		t.Fatal("a pending handoff was hidden by its live process lease", err)
	}
	ids, _, err := w.svc.ServiceWork(w.ctx, w.wsp, "")
	if err != nil || len(ids) != 1 || ids[0] != a.ID {
		t.Fatal("recovery discovery did not retry the handoff", err)
	}
	recovered, err := w.svc.ClaimServiceWork(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal("live process prevented one stopped call from recovering", err)
	}
	defer clear(recovered.Payload)
	defer clear(recovered.Reply)
	if !recovered.Recover || recovered.Executor != first.Executor {
		t.Fatal("recovery required another process or reset the dispatch intent")
	}
	if err = w.svc.ReleaseServiceCall(w.ctx, w.wsp, h.Call, first.Version, first.Executor); err != nil {
		t.Fatal(err)
	}
	ids, _, err = w.svc.ServiceWork(w.ctx, w.wsp, "")
	if err != nil || len(ids) != 0 {
		t.Fatal("a delayed handoff released the newer live run", err)
	}
	if _, err = w.svc.SaveServiceCall(w.ctx, w.wsp, h.Call, recovered.Version, recovered.Executor, h.Origin, recovered.Payload); err != nil {
		t.Fatal("stale handoff changed the new owner's journal", err)
	}
}

func TestALastingServiceAnswerUsesTheDecidersCurrentRoleScopes(t *testing.T) {
	w, h := serviceWorld(t)
	w.owner.Scopes = []string{core.ScopeAdminConnections}
	h.Decision.Approvers = core.ApproverSpec{Users: []core.UserID{w.ownerID}}
	w.svc = w.service(approvals.Config{QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil }, MayChangeConnection: func(_ context.Context, p core.Principal, _ core.ConnectionID) error {
		if !p.HasScope(core.ScopeAdminConnections) {
			return kelso.New(problem.InsufficientScope, "connection settings permission is required")
		}
		return nil
	}})
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	remember := 2
	st, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &remember}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, st, []core.ApprovalID{a.ID}, webauthntest.Options{})); err != nil {
		t.Fatal(err)
	}
	w.exec(fmt.Sprintf(`UPDATE role_bindings SET role_id=(SELECT id FROM roles WHERE workspace_id='%[1]s' AND name='approver') WHERE workspace_id='%[1]s' AND user_id='%[2]s' AND scope='workspace'`, w.wsp, w.ownerID))
	claimed, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	defer clear(claimed.Payload)
	defer clear(claimed.Reply)
	if err == nil {
		err = claimed.Refusal
	}
	wantCode(t, err, problem.InsufficientScope)
}

func TestServiceQuestionMaintenanceRetriesAStoppedRunsHandoff(t *testing.T) {
	w, h := serviceWorld(t)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	claimed, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil || claimed.Refusal != nil {
		t.Fatal("service refusal could not be claimed", err, claimed.Refusal)
	}
	defer clear(claimed.Payload)
	defer clear(claimed.Reply)
	failed, cancel := context.WithCancel(w.ctx)
	cancel()
	if err := w.svc.ReleaseServiceCall(failed, w.wsp, h.Call, claimed.Version, claimed.Executor); err == nil {
		t.Fatal("cancelled handoff unexpectedly succeeded")
	}
	if err := w.svc.SweepServiceQuestions(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	open, err := w.store.OpenExecutions(w.ctx, []core.WorkspaceID{w.wsp})
	if err != nil {
		t.Fatal(err)
	}
	for _, call := range open {
		if call.Executor == nil {
			return
		}
	}
	t.Fatal("local maintenance left a stopped run with its live executor")
}
