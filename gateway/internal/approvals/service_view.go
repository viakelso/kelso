package approvals

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mcpwire"
)

const lastingQuestionReason = "This choice may change the service account for everybody who uses it. You need permission to change this connection's settings."
const unknownQuestionReason = "The service does not say whether this choice lasts. " + lastingQuestionReason

func questionDisplay(pending mcpwire.Pending, canChange bool) *core.ServiceQuestionView {
	var dp display
	out := &core.ServiceQuestionView{Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Deadline: pending.Deadline, LocalTimeout: pending.LocalTimeout, Questions: []core.ServiceQuestionForm{}}
	for i, q := range pending.Questions {
		path := fmt.Sprintf("service_question.questions[%d]", i)
		form := core.ServiceQuestionForm{Message: dp.text(path+".message", q.Message), Title: dp.text(path+".title", q.Title), Description: dp.text(path+".description", q.Description), FieldTitle: dp.text(path+".field_title", q.FieldTitle), FieldDescription: dp.text(path+".field_description", q.FieldDescription), Choices: []core.ServiceQuestionChoice{}, AcceptAvailable: canChange}
		if len(q.Choices) == 0 && !canChange {
			form.AcceptReason = unknownQuestionReason
		}
		for n, choice := range q.Choices {
			path := fmt.Sprintf("%s.choices[%d]", path, n)
			c := core.ServiceQuestionChoice{Index: n, Label: dp.text(path+".label", choice.Label), Description: dp.text(path+".description", choice.Description), Lifetime: choice.Lifetime, Memory: dp.text(path+".memory", choice.Memory), Available: choice.Lifetime == "once" || canChange}
			if !c.Available {
				c.Reason = lastingQuestionReason
				if choice.Lifetime != "lasting" {
					c.Reason = unknownQuestionReason
				}
			}
			if c.Available {
				form.AcceptAvailable = true
			}
			form.Choices = append(form.Choices, c)
		}
		out.Questions = append(out.Questions, form)
	}
	out.Escapes = dp.escapes()
	if raw, err := json.Marshal(serviceDisplayContent(out)); err == nil {
		if sum, err := grant.JSONHash(raw); err == nil {
			out.DisplayDigest = hex.EncodeToString(sum)
		}
	}
	return out
}

func (s *Service) questionVisible(ctx context.Context, p core.Principal, a core.Approval, pending mcpwire.Pending) error {
	if s.cfg.QuestionVisible == nil {
		return kelso.New(problem.WithheldByFilter, "the service question cannot be shown while its content check is unavailable")
	}
	return s.cfg.QuestionVisible(ctx, p, a, pending)
}
func (s *Service) serviceView(ctx context.Context, p core.Principal, rec record, a *core.Approval) {
	var pending mcpwire.Pending
	var parent core.ApprovalID
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		ctx := store.Join(ctx, q)
		var err error
		pending, err = s.openQuestion(ctx, q, rec)
		if err != nil {
			return err
		}
		calls, err := q.ServiceQuestionCallGet(ctx, rec.row.WorkspaceID, rec.row.CallID)
		if err != nil {
			return err
		}
		if len(calls) != 1 {
			return kelso.New(problem.ApprovalClosed, "the interrupted call is no longer retained")
		}
		parent = core.ApprovalID(deref(calls[0].OriginalApproval))
		return nil
	})
	if err == nil {
		err = s.questionVisible(ctx, p, *a, pending)
	}
	if err != nil {
		a.ServiceQuestion = nil
		a.Withheld = &core.Withheld{Reason: "service_question_unavailable", Detail: "The service's exact question cannot be shown. This page cannot submit an answer."}
		return
	}
	mayChange := s.cfg.MayChangeConnection != nil && s.cfg.MayChangeConnection(ctx, p, rec.connection()) == nil
	a.ServiceQuestion = questionDisplay(pending, mayChange)
	a.ServiceQuestion.OriginalApproval = parent
}

// showAnswers adds to a's decisions what was chosen, as the person signed it, for who may decide.
func showAnswers(decisions []store.ApprovalDecision, a *core.Approval) {
	for i, d := range decisions {
		if d.Verdict != VerdictAnswer {
			continue
		}
		st, err := evidence.DecodeStatement(d.Statement)
		if err != nil {
			continue
		}
		for _, said := range st.ServiceAnswers() {
			answer := mcpwire.Answer{Action: "accept"}
			if said == evidence.AnswerDecline {
				answer.Action = "decline"
			} else if n, ok := strings.CutPrefix(said, "choice "); ok {
				if n, err := strconv.Atoi(n); err == nil {
					n--
					answer.Choice = &n
				}
			}
			a.Decisions[i].Answers = append(a.Decisions[i].Answers, answer)
		}
	}
}

func (s *Service) serviceState(ctx context.Context, rec record, a *core.Approval) error {
	if !rec.ctx.ServiceQuestion && rec.ctx.ServiceChild == "" {
		return nil
	}
	return s.tx(ctx, rec.workspace(), func(q *store.Queries) error {
		ctx := store.Join(ctx, q)
		rows, err := q.ServiceQuestionCallForApproval(ctx, rec.row.WorkspaceID, &rec.row.ID)
		if err != nil {
			return internal("service call state", err)
		}
		if len(rows) == 0 {
			return nil
		}
		a.ServiceStatus = rows[0].Status
		a.NextApproval = ""
		if (a.ServiceStatus == "pending" || a.ServiceStatus == "executing") && rows[0].ActiveApproval != string(a.ID) {
			a.NextApproval = core.ApprovalID(rows[0].ActiveApproval)
		}
		a.ServiceCode = deref(rows[0].ResultCode)
		var dp display
		a.ServiceDetail = dp.text("service_detail", deref(rows[0].ResultSummary))
		return nil
	})
}

// Only the service's displayed words, exact positions and deadline are hashed here. Availability is checked
// separately against the person's current settings permission, so it cannot change the meaning they confirmed.
func serviceDisplayContent(view *core.ServiceQuestionView) any {
	type choice struct {
		Index       int    `json:"index"`
		Label       string `json:"label"`
		Description string `json:"description"`
		Lifetime    string `json:"lifetime"`
		Memory      string `json:"memory"`
	}
	type form struct {
		Message          string   `json:"message"`
		Title            string   `json:"title"`
		Description      string   `json:"description"`
		FieldTitle       string   `json:"field_title"`
		FieldDescription string   `json:"field_description"`
		Choices          []choice `json:"choices"`
	}
	forms := make([]form, 0, len(view.Questions))
	for _, q := range view.Questions {
		f := form{Message: q.Message, Title: q.Title, Description: q.Description, FieldTitle: q.FieldTitle, FieldDescription: q.FieldDescription, Choices: []choice{}}
		for _, c := range q.Choices {
			f.Choices = append(f.Choices, choice{Index: c.Index, Label: c.Label, Description: c.Description, Lifetime: c.Lifetime, Memory: c.Memory})
		}
		forms = append(forms, f)
	}
	return struct {
		Questions    []form `json:"questions"`
		Deadline     int64  `json:"deadline"`
		LocalTimeout bool   `json:"local_timeout"`
	}{Questions: forms, Deadline: view.Deadline, LocalTimeout: view.LocalTimeout}
}
