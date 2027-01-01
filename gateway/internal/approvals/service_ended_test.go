package approvals_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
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

func TestALiveEndNoticeClosesOnlyItsQuestionAndStartsRetention(t *testing.T) {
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
			now := w.clock.Now()
			if err := w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, 2, notice); err != nil {
				t.Fatal(err)
			}
			a, err = w.svc.Get(w.ctx, w.wsp, a.ID)
			if err != nil || a.Status != core.ApprovalUnknown || a.ServiceStatus != "unknown" || !strings.Contains(a.ServiceDetail, "No response to this question was sent") {
				t.Fatal("ended question remained answerable", err)
			}
			if reason == brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED && !strings.Contains(a.ServiceDetail, "withdrew") {
				t.Fatal("service withdrawal was lost")
			}
			zero := 0
			if _, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}}); kelso.CodeOf(err) != problem.ApprovalClosed {
				t.Fatal("a person could still answer the ended question", err)
			}
			if _, err := w.svc.ClaimService(w.ctx, w.wsp, a.ID); err == nil {
				t.Fatal("ended question could be dispatched")
			}
			kept, found, err := w.svc.StoredServiceResult(w.ctx, w.agent, a)
			if err != nil || !found || kept.Status != "unknown" || kept.Code != core.ServiceQuestionEndedCode {
				t.Fatal("requester lost the known ending", err)
			}
			clear(kept.Payload)
			if _, found, err := w.svc.StoredServiceResult(w.ctx, w.owner, a); err != nil || found {
				t.Fatal("another principal could read the result", err)
			}
			var version int64
			check := func() error {
				return w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
					calls, err := q.ServiceQuestionCallGet(w.ctx, string(w.wsp), string(h.Call))
					if err != nil {
						return err
					}
					questions, err := q.ServiceQuestionGet(w.ctx, string(w.wsp), string(a.ID))
					if err != nil {
						return err
					}
					if len(calls) != 1 || len(questions) != 1 || !calls[0].DropAt.Equal(now.Add(approvals.DefaultServiceRetention)) || !questions[0].DropAt.Equal(calls[0].DropAt) {
						t.Error("retention did not start at the known ending")
					}
					if len(calls) == 1 {
						if version != 0 && version != calls[0].Version {
							t.Error("duplicate notice changed a closed call")
						}
						version = calls[0].Version
					}
					return nil
				})
			}
			if err := check(); err != nil {
				t.Fatal(err)
			}
			w.clock.Advance(time.Minute)
			if err := w.svc.ServiceQuestionEnded(w.ctx, w.wsp, broker, 2, notice); err != nil {
				t.Fatal(err)
			}
			if err := check(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The broker drops a question before it says so, and a claimed answer reaches it only afterwards: both ends agree that
// nothing was sent. A new run says less: the answer may have gone out before the restart, which its executor finds out.
func TestAnEndWhileAnAnswerIsOnItsWayClosesTheCallOnce(t *testing.T) {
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
			if restart && err != nil || !restart && kelso.CodeOf(err) != problem.ApprovalClosed {
				t.Fatal("the call ended twice, or its executor lost it to a restart", err)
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

func TestALostLiveEndNoticeFallsBackToTheDeclaredDeadline(t *testing.T) {
	w, h := liveServiceWorld(t, 1)
	a, err := w.svc.Hold(w.ctx, h)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.UnixMilli(h.Service.Question.Pending.Deadline)
	w.clock.Advance(deadline.Sub(w.clock.Now()) + time.Hour)
	if err := w.svc.SweepServiceQuestions(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	current, err := w.svc.Get(w.ctx, w.wsp, a.ID)
	if err != nil || current.Status != core.ApprovalUnknown || !strings.Contains(current.ServiceDetail, "No response") {
		t.Fatal("missed notice left an expired prompt", err)
	}
	if err := w.store.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
		calls, err := q.ServiceQuestionCallGet(w.ctx, string(w.wsp), string(h.Call))
		if err != nil {
			return err
		}
		if len(calls) != 1 || !calls[0].DropAt.Equal(deadline.Add(approvals.DefaultServiceRetention)) {
			t.Error("a delayed sweep extended retention past the service deadline")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}
