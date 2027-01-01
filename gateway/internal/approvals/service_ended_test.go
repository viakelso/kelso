package approvals_test

import (
	"fmt"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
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
func (w *world) brokerRun(run int64) {
	w.exec(fmt.Sprintf(`INSERT INTO brokers (workspace_id,id,group_id,identity_pub,sealing_pub,sealing_pub_sig,status,sas,join_token_id,runs)
 SELECT workspace_id,'%s',broker_group_id,'\x00','\x00','\x00','active','test','join_test',%d FROM connections WHERE workspace_id='%s' AND id='%s'`, broker, run, w.wsp, w.con))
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
