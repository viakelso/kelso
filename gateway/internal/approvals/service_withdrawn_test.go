package approvals_test

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/webauthn/webauthntest"
	"viakelso.com/kelso/pkg/mcpwire"
)

// Whoever may not use what they asked for any more leaves no question behind, answered or not. What can be given back before the
// deadline, or isn't known, ends nothing.
func TestAServiceQuestionEndsWithWhatItWasAskedFor(t *testing.T) {
	for _, tc := range []struct {
		name     string
		answered bool
		standing error
		consent  bool
		code     string
		says     string
		fails    bool
	}{
		{name: "the access was removed", standing: kelso.New(problem.Unauthenticated, "revoked"), code: approvals.CodeAccessEnded, says: "the access of the one who made the call was removed or has ended"},
		{name: "the access ran out after the answer", answered: true, standing: kelso.New(problem.AuthorizationExpired, ""), code: approvals.CodeAccessEnded, says: "the access of the one who made the call was removed or has ended"},
		{name: "the user is disabled", standing: kelso.New(problem.UserDisabled, ""), code: approvals.CodeAccessEnded, says: "the user the call was made for is disabled"},
		{name: "the user was removed from a managed workspace", standing: &kelso.Error{Code: problem.UserUnknown, History: "h"}, code: approvals.CodeAccessEnded, says: "the user the call was made for was removed"},
		{name: "the managed workspace was deleted", standing: &kelso.Error{Code: problem.WorkspaceDeleted, History: "h"}, code: approvals.CodeAccessEnded, says: "the access of the one who made the call was removed or has ended"},
		{name: "the managed workspace is suspended", standing: kelso.New(problem.WorkspaceSuspended, "")},
		{name: "the managed workspace is being deleted, and can be restored", standing: kelso.New(problem.WorkspaceDeleting, "")},
		{name: "the live check is unavailable", standing: kelso.New(problem.CheckUnavailable, "")},
		{name: "its app is stopped", standing: kelso.New(problem.AppStopped, "")},
		{name: "the consent was withdrawn", consent: true, code: approvals.CodeConsentGone, says: "the agreement to this use of the connection's account was withdrawn"},
		{name: "nothing changed"},
		{name: "a right is missing", standing: kelso.New(problem.InsufficientScope, "ops:write")},
		{name: "the access reaches nothing for now", standing: kelso.Wrap(problem.Unauthenticated, core.ErrNothingAllowed, "")},
		{name: "the user of an access that reaches nothing is disabled", standing: kelso.Wrap(problem.Unauthenticated, kelso.New(problem.UserDisabled, ""), ""), code: approvals.CodeAccessEnded, says: "the user the call was made for is disabled"},
		{name: "the consent is gone and the access reaches nothing", standing: kelso.Wrap(problem.Unauthenticated, core.ErrNothingAllowed, ""), consent: true, code: approvals.CodeConsentGone, says: "the agreement to this use of the connection's account was withdrawn"},
		{name: "the consent is gone and a right is missing", standing: kelso.New(problem.InsufficientScope, "ops:write"), consent: true, code: approvals.CodeConsentGone, says: "the agreement to this use of the connection's account was withdrawn"},
		{name: "the access can't be read", standing: kelso.New(problem.Transient, ""), fails: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, h := serviceWorld(t)
			w.svc = w.service(approvals.Config{
				QuestionVisible: func(context.Context, core.Principal, core.Approval, mcpwire.Pending) error { return nil },
				Standing: func(_ context.Context, wsp core.WorkspaceID, family core.FamilyID) (core.Principal, error) {
					if wsp != w.wsp || family != w.agent.Family {
						t.Error("another access was looked at", family)
					}
					return core.Principal{}, tc.standing
				}})
			a, err := w.svc.Hold(w.ctx, h)
			if err != nil {
				t.Fatal(err)
			}
			if tc.answered {
				zero := 0
				st, err := w.svc.ServiceStatement(w.ctx, w.owner, a.ID, []mcpwire.Answer{{Action: "accept", Choice: &zero}})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = w.svc.Decide(w.ctx, w.owner, w.evidence(w.owner, w.ownerKey, st, []core.ApprovalID{a.ID}, webauthntest.Options{})); err != nil {
					t.Fatal(err)
				}
			}
			if tc.consent {
				storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), "default", storetest.Consents(true, "app_planner"))
			}
			if open, err := w.svc.QuestionsWait(w.ctx, w.wsp); err != nil || !open {
				t.Fatal("the open question is not seen", err)
			}
			n, err := w.svc.Sweep(w.ctx, w.wsp)
			if (err != nil) != tc.fails {
				t.Fatal(err)
			}
			a, err = w.svc.Get(w.ctx, w.wsp, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.code == "" {
				if n != 0 || a.Status != core.ApprovalPending {
					t.Fatal("a question somebody may still answer was ended", n, a.Status)
				}
				return
			}
			if r := w.row(a.ID); n != 1 || a.Status != core.ApprovalCancelled || r.ResultCode == nil || *r.ResultCode != tc.code || r.ResultSum == nil || *r.ResultSum != tc.says {
				t.Fatal("the question stayed or doesn't say why it ended", n, a.Status)
			}
			if open, err := w.svc.QuestionsWait(w.ctx, w.wsp); err != nil || open {
				t.Fatal("the ended question still counts as open", err)
			}
			cl, err := w.svc.ClaimServiceWork(w.ctx, w.wsp, a.ID)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(cl.Payload)
			if cl.Refusal == nil || !strings.Contains(cl.Refusal.Error(), tc.says) || len(cl.Reply) != 0 || cl.Continuation != h.Service.Question.Pending.Continuation {
				t.Fatal("the recovery job does not end the call and its place at the broker", cl.Refusal)
			}
		})
	}
}
