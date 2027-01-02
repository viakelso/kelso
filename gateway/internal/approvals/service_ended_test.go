package approvals_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/mcpwire"
)

func liveServiceWorld(t *testing.T, run int64) (*world, core.HoldRequest) {
	t.Helper()
	w, h := serviceWorld(t)
	w.brokerRun(run)
	h.Service.Question.Pending.Live = true
	h.Service.Question.Run = run
	return w, h
}

// brokerRun makes the connection's broker one the gateway has seen start run times.
func (w *world) brokerRun(run int64) { w.brokerRunOf(broker, run) }

func (w *world) brokerRunOf(broker core.BrokerID, run int64) {
	w.exec(fmt.Sprintf(`INSERT INTO brokers (workspace_id,id,group_id,identity_pub,sealing_pub,sealing_pub_sig,status,sas,join_token_id,runs)
 SELECT workspace_id,'%[1]s',broker_group_id,'\x00','\x00','\x00','active','test','join_%[1]s',%[2]d FROM connections WHERE workspace_id='%[3]s' AND id='%[4]s'`, broker, run, w.wsp, w.con))
}

func TestALiveEndNoticeClosesOnlyItsQuestion(t *testing.T) {
	for _, reason := range []brokerv1.ServiceQuestionEnd_Reason{brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED, brokerv1.ServiceQuestionEnd_STREAM_LOST, brokerv1.ServiceQuestionEnd_SESSION_GONE} {
		t.Run(reason.String(), func(t *testing.T) {
			w, h := liveServiceWorld(t, 2)
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			notice := &brokerv1.ServiceQuestionEnd{Continuation: h.Service.Question.Pending.Continuation, Reason: reason}
			for _, bad := range []struct {
				run    int64
				notice *brokerv1.ServiceQuestionEnd
			}{
				{1, notice}, {2, &brokerv1.ServiceQuestionEnd{Continuation: strings.Repeat("ab", 16), Reason: reason}},
				{2, &brokerv1.ServiceQuestionEnd{Continuation: notice.Continuation, Reason: brokerv1.ServiceQuestionEnd_Reason(99)}},
			} {
				if err := w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, bad.run, bad.notice); err != nil {
					t.Fatal(err)
				}
				current, err := w.svc.Get(w.ctx, w.wsp, a.ID)
				if err != nil || current.Status != core.ApprovalPending {
					t.Fatal("another run or question closed this approval", err)
				}
			}
			if err := w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, 2, notice); err != nil {
				t.Fatal(err)
			}
			a, err = w.svc.Get(w.ctx, w.wsp, a.ID)
			want := "no longer waits"
			if reason == brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED {
				want = "withdrew"
			}
			if err != nil || a.Status != core.ApprovalUnknown || a.Result == nil || a.Result.Code != core.ServiceQuestionEndedCode || !strings.Contains(a.Result.Summary, want) {
				t.Fatal("ended question remained answerable, or lost its reason", err, a.Status, a.Result)
			}
			zero := 0
			if _, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}}); kelso.CodeOf(err) != problem.ApprovalClosed {
				t.Fatal("a person could still answer the ended question", err)
			}
			if _, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID); err == nil {
				t.Fatal("ended question could be dispatched")
			}
			entries := len(w.audit.Entries())
			if err := w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, 2, notice); err != nil || len(w.audit.Entries()) != entries {
				t.Fatal("a duplicate notice changed a closed question", err)
			}
		})
	}
}

// Once an answer has its executor, the executor alone finds out what became of it: the answer may have been on its way
// before the question ended.
func TestAnEndWhileAnAnswerIsOnItsWayLeavesTheCallToItsExecutor(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart ", restart), func(t *testing.T) {
			w, h := liveServiceWorld(t, 1)
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.deny(w.owner, a.ID, ""); err != nil {
				t.Fatal(err)
			}
			cl, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
			if err != nil || !cl.Live {
				t.Fatal("the claim lost the question's kind", err)
			}
			defer clear(cl.Payload)
			defer clear(cl.Reply)
			if restart {
				w.exec(fmt.Sprintf("UPDATE brokers SET runs = 2 WHERE workspace_id = '%s' AND id = '%s'", w.wsp, broker))
				err = w.svc.ServiceBrokerRun(w.ctx, w.wsp, broker, 2)
			} else {
				err = w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, 1, &brokerv1.ServiceQuestionEnd{Continuation: h.Service.Question.Pending.Continuation, Reason: brokerv1.ServiceQuestionEnd_STREAM_LOST})
			}
			if err != nil {
				t.Fatal(err)
			}
			err = w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
				return w.svc.EndServiceCallIn(w.ctx, q, w.wsp, h.Call, cl.Version, cl.Executor, h.Origin, "completed", "", "", []byte(`{"v":1}`))
			})
			if err != nil {
				t.Fatal("the executor lost the call it was answering", err)
			}
		})
	}
}

func TestANewBrokerRunEndsOnlyEarlierPendingLiveQuestions(t *testing.T) {
	for _, live := range []bool{false, true} {
		t.Run(fmt.Sprint(live), func(t *testing.T) {
			w, h := liveServiceWorld(t, 1)
			if !live {
				h.Service.Question.Pending.Live = false
				h.Service.Question.Run = 0
			}
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			if err := w.svc.ServiceBrokerRun(w.ctx, w.wsp, broker, 1); err != nil {
				t.Fatal(err)
			}
			current, err := w.svc.Get(w.ctx, w.wsp, a.ID)
			if err != nil || current.Status != core.ApprovalPending {
				t.Fatal("same-run reconnect ended a question", err)
			}
			w.exec(fmt.Sprintf("UPDATE brokers SET runs = 2 WHERE workspace_id = '%s' AND id = '%s'", w.wsp, broker))
			if err := w.svc.ServiceBrokerRun(w.ctx, w.wsp, broker, 1); err != nil {
				t.Fatal(err)
			}
			current, err = w.svc.Get(w.ctx, w.wsp, a.ID)
			if err != nil || current.Status != core.ApprovalPending {
				t.Fatal("an earlier run changed a question", err)
			}
			if err := w.svc.ServiceBrokerRun(w.ctx, w.wsp, broker, 2); err != nil {
				t.Fatal(err)
			}
			current, err = w.svc.Get(w.ctx, w.wsp, a.ID)
			want := core.ApprovalPending
			if live {
				want = core.ApprovalUnknown
			}
			if err != nil || current.Status != want {
				t.Fatal("broker restart lost its question kind", err)
			}
		})
	}
}

func TestAnEarlierRunCannotPublishANewLiveQuestion(t *testing.T) {
	w, h := liveServiceWorld(t, 2)
	h.Service.Question.Run = 1
	if _, err := w.svc.Hold(w.ctx, h); err == nil {
		t.Fatal("an earlier broker run published a live question")
	}
}

// A broker speaks only for its own questions, even when another one counted as many runs and knows the identifier.
func TestABrokerCannotEndAnotherBrokersQuestion(t *testing.T) {
	w, h := liveServiceWorld(t, 2)
	const other = core.BrokerID("brk_other")
	w.brokerRunOf(other, 2)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	notice := &brokerv1.ServiceQuestionEnd{Continuation: h.Service.Question.Pending.Continuation, Reason: brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED}
	if err := w.svc.ServiceQuestionEnded(w.ctx, w.wsp, other, 2, notice); err != nil {
		t.Fatal(err)
	}
	w.exec(fmt.Sprintf("UPDATE brokers SET runs = 3 WHERE workspace_id = '%s' AND id = '%s'", w.wsp, other))
	if err := w.svc.ServiceBrokerRun(w.ctx, w.wsp, other, 3); err != nil {
		t.Fatal(err)
	}
	if current, err := w.svc.Get(w.ctx, w.wsp, a.ID); err != nil || current.Status != core.ApprovalPending {
		t.Fatal("another broker closed the question", err, current.Status)
	}
}

// Between finding a question and locking it, its answer may find an executor. The state of the call decides, whatever its
// approval says at that moment.
func TestAQuestionAnsweredAfterItWasFoundStaysWithItsExecutor(t *testing.T) {
	w, h := liveServiceWorld(t, 1)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ name, sql string }{
		{"claimed", "UPDATE service_question_calls SET status = 'executing', executor = 'exe_test' WHERE workspace_id = '%s'"},
		{"closed", "UPDATE service_question_calls SET status = 'pending', executor = NULL WHERE workspace_id = '%s'; UPDATE approvals SET status = 'cancelled'"},
	} {
		w.exec(fmt.Sprintf(step.sql, w.wsp))
		before, err := w.svc.Get(w.ctx, w.wsp, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.svc.EndFoundQuestion(w.ctx, w.wsp, broker, 1, h.Service.Question.Pending.Continuation, a.ID); err != nil {
			t.Fatal(err)
		}
		if after, err := w.svc.Get(w.ctx, w.wsp, a.ID); err != nil || after.Status != before.Status {
			t.Fatal(step.name, ": the question was ended although it no longer waits", err, after.Status)
		}
	}
}

// The recovery of an answer that may have been sent never says that none was, also when its approval has ended since.
func TestARecoveredLiveAnswerIsNotCalledUnsent(t *testing.T) {
	w, h := liveServiceWorld(t, 1)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = w.deny(w.owner, a.ID, ""); err != nil {
		t.Fatal(err)
	}
	first, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	clear(first.Payload)
	clear(first.Reply)
	w.leasesEnd()
	w.exec(fmt.Sprintf("UPDATE approvals SET status = 'unknown' WHERE workspace_id = '%s' AND id = '%s'", w.wsp, a.ID))
	cl, err := w.service(approvals.Config{}).ClaimServiceWork(w.ctx, w.wsp, a.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(cl.Payload)
	defer clear(cl.Reply)
	if !cl.Recover || cl.Run != 1 || cl.Continuation != h.Service.Question.Pending.Continuation {
		t.Fatal("the claim lost its question", cl.Recover, cl.Run)
	}
	if cl.Refusal != nil && strings.Contains(cl.Refusal.Error(), "was sent") {
		t.Fatal("a response that may have been sent was called unsent", cl.Refusal)
	}
}

// secondQuestion holds another live question like h, of another call.
func (w *world) secondQuestion(h core.HoldRequest) core.Approval {
	w.t.Helper()
	other := h
	other.Call = core.CallID(ids.New(ids.PrefixCall))
	service := *h.Service
	service.Question.Pending.Continuation = strings.Repeat("cd", 16)
	other.Service = &service
	a, err := w.svc.Hold(w.ctx, other)
	if err != nil {
		w.t.Fatal(err)
	}
	return a
}

func TestOneUnreadableRecordDoesNotKeepOtherQuestionsOpen(t *testing.T) {
	w, h := liveServiceWorld(t, 1)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	b := w.secondQuestion(h)
	bad, good := a.ID, b.ID
	if good < bad { // the unreadable one comes first
		bad, good = good, bad
	}
	w.exec(fmt.Sprintf(`UPDATE approvals SET approvers = '"unreadable"' WHERE workspace_id = '%s' AND id = '%s'; UPDATE brokers SET runs = 2`, w.wsp, bad))
	if err := w.svc.ServiceBrokerRun(w.ctx, w.wsp, broker, 2); err == nil {
		t.Error("the unreadable record went unreported")
	}
	if got, err := w.svc.Get(w.ctx, w.wsp, good); err != nil || got.Status != core.ApprovalUnknown {
		t.Fatal("another question stayed open", err, got.Status)
	}
}

// The notice is read by the tunnel while another goroutine still holds the question.
func TestAnEndNoticeMayComeBeforeItsQuestionIsHeld(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprint("forgotten ", late), func(t *testing.T) {
			w, h := liveServiceWorld(t, 2)
			if err := w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, 2, &brokerv1.ServiceQuestionEnd{Continuation: h.Service.Question.Pending.Continuation, Reason: brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED}); err != nil {
				t.Fatal(err)
			}
			if late {
				w.clock.Advance(2 * time.Minute)
			}
			other := w.secondQuestion(h)
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			a, err = w.svc.Get(w.ctx, w.wsp, a.ID)
			if err != nil || !late && (a.Status != core.ApprovalUnknown || !strings.Contains(a.Result.Summary, "withdrew")) || late && a.Status != core.ApprovalPending {
				t.Fatal("wrong question state after an early notice", err, a.Status)
			}
			if other, err = w.svc.Get(w.ctx, w.wsp, other.ID); err != nil || other.Status != core.ApprovalPending {
				t.Fatal("the notice ended another question", err, other.Status)
			}
		})
	}
}

// A broker that starts again while a question is being held either waits for it, and then finds it, or comes first.
func TestHoldingALiveQuestionKeepsTheBrokersRun(t *testing.T) {
	w, h := liveServiceWorld(t, 1)
	tried := false
	w.svc = w.service(approvals.Config{Audit: auditHook{w.audit, func() {
		tried = true
		err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"seed.sql": {Data: fmt.Appendf(nil, "-- +goose Up\nSET LOCAL lock_timeout = '200ms';\nUPDATE brokers SET runs = runs + 1 WHERE workspace_id = '%s';\n", w.wsp)}})
		if err == nil || !strings.Contains(err.Error(), "lock timeout") {
			t.Error("a new run was counted while an older run's question was being held:", err)
		}
	}}})
	if _, err := w.svc.Hold(w.ctx, h); err != nil || !tried {
		t.Fatal(err, tried)
	}
}

type auditHook struct {
	core.AuditLog
	before func()
}

func (a auditHook) Append(ctx context.Context, q *store.Queries, e core.AuditEntry) error {
	a.before()
	return a.AuditLog.Append(ctx, q, e)
}
