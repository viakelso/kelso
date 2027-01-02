package httpapi

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/pkg/mcpwire"
)

type serviceStatements interface {
	ServiceStatement(context.Context, core.Principal, core.ApprovalID, []mcpwire.Answer) (core.StatementToSign, error)
}
type serviceClientStatements interface {
	ServiceClientStatement(context.Context, core.Principal, core.ApprovalID, []mcpwire.Answer) (core.ClientStatement, error)
}

func serviceAnswers(in gen.ServiceQuestionAnswers) []mcpwire.Answer {
	out := make([]mcpwire.Answer, len(in))
	for i, answer := range in {
		out[i] = mcpwire.Answer{Action: string(answer.Action), Choice: answer.Choice}
	}
	return out
}

func genServiceQuestion(v core.ServiceQuestionView) *gen.ServiceQuestionView {
	out := &gen.ServiceQuestionView{Continuation: v.Continuation, QuestionDigest: v.QuestionDigest,
		DisplayDigest: v.DisplayDigest, Deadline: v.Deadline, LocalTimeout: v.LocalTimeout,
		OriginalApproval: nonEmpty(string(v.OriginalApproval)), Questions: make([]gen.ServiceQuestionForm, len(v.Questions))}
	if len(v.Escapes) > 0 {
		out.Escapes = &v.Escapes
	}
	for i, form := range v.Questions {
		f := gen.ServiceQuestionForm{Message: form.Message, Title: nonEmpty(form.Title), Description: nonEmpty(form.Description),
			FieldTitle: nonEmpty(form.FieldTitle), FieldDescription: nonEmpty(form.FieldDescription),
			AcceptAvailable: form.AcceptAvailable, AcceptReason: nonEmpty(form.AcceptReason), Choices: make([]gen.ServiceQuestionChoice, len(form.Choices))}
		for j, choice := range form.Choices {
			f.Choices[j] = gen.ServiceQuestionChoice{Index: choice.Index, Label: choice.Label, Description: nonEmpty(choice.Description),
				Lifetime: gen.ServiceQuestionChoiceLifetime(choice.Lifetime), Memory: nonEmpty(choice.Memory), Available: choice.Available, Reason: nonEmpty(choice.Reason)}
		}
		out.Questions[i] = f
	}
	return out
}

func genServiceAnswers(in []mcpwire.Answer) *gen.ServiceQuestionAnswers {
	if len(in) == 0 {
		return nil
	}
	out := make(gen.ServiceQuestionAnswers, len(in))
	for i, a := range in {
		out[i].Action, out[i].Choice = gen.ServiceQuestionAnswersAction(a.Action), a.Choice
	}
	return &out
}
