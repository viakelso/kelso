package approvals

import (
	"context"
	"encoding/hex"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/mcpwire"
)

func (s *Service) chooseServiceAnswer(ctx context.Context, q *store.Queries, rec record, nonce []byte) error {
	ctx = store.Join(ctx, q)
	if !rec.ctx.ServiceQuestion {
		return nil
	}
	n, err := q.ServiceQuestionChooseAnswer(ctx, nonce, rec.row.WorkspaceID, rec.row.ID, s.now())
	if err != nil {
		return internal("choose service response", err)
	}
	if n != 1 {
		return kelso.New(problem.ApprovalClosed, "the service question was already answered")
	}
	return nil
}

// A refusal uses the ordinary eligible session, without a new confirmation requirement. Its private statement is
// only the gateway's dispatch budget and binding; it is not represented as a person's approval evidence.
func (s *Service) declineService(ctx context.Context, q *store.Queries, rec record) (evidence.Statement, error) {
	ctx = store.Join(ctx, q)
	if !rec.ctx.ServiceQuestion {
		return evidence.Statement{}, nil
	}
	pending, err := s.openQuestion(ctx, q, rec)
	if err != nil {
		return evidence.Statement{}, err
	}
	answers := make([]mcpwire.Answer, len(pending.Questions))
	for i := range answers {
		answers[i].Action = "decline"
	}
	reply, err := (mcpwire.Reply{V: mcpwire.Protocol, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: answers}).Encode()
	if err != nil {
		return evidence.Statement{}, invalid("service refusal")
	}
	defer clear(reply)
	bound, err := serviceRecordBinding(rec, pending, reply)
	if err != nil {
		return evidence.Statement{}, err
	}
	rows, err := q.ServiceQuestionGet(ctx, rec.row.WorkspaceID, rec.row.ID)
	if err != nil || len(rows) != 1 {
		return evidence.Statement{}, internal("read service question", err)
	}
	now := s.now()
	iat := now.Truncate(time.Second)
	exp := iat.Add(StatementLifetime)
	if rec.row.ExpiresAt.Before(exp) {
		exp = rec.row.ExpiresAt
	}
	if !exp.After(now) {
		return evidence.Statement{}, kelso.New(problem.ApprovalExpired, "service question")
	}
	item, err := statementFor(bound, core.BrokerID(rows[0].BrokerID), iat, exp)
	if err != nil {
		return evidence.Statement{}, internal("bind service refusal", err)
	}
	statement, err := item.Encode()
	if err != nil {
		return evidence.Statement{}, internal("bind service refusal", err)
	}
	if err := q.ApprovalInsertStatement(ctx, store.ApprovalInsertStatementParams{WorkspaceID: rec.row.WorkspaceID, ApprovalID: rec.row.ID, Nonce: item.Nonce, Statement: statement, BrokerID: item.Brk, Iat: iat, Exp: exp, N: 1}); err != nil {
		return evidence.Statement{}, internal("record service refusal", err)
	}
	prepared := &servicePreparation{id: rec.id(), reply: reply}
	if err := s.insertServiceAnswer(context.WithValue(ctx, servicePreparationKey{}, prepared), q, rec, item); err != nil {
		return evidence.Statement{}, err
	}
	if n, err := q.ApprovalConsumeStatement(ctx, now, rec.row.WorkspaceID, rec.row.ID, item.Nonce); err != nil || n != 1 {
		return evidence.Statement{}, internal("bind service refusal", err)
	}
	if err := s.chooseServiceAnswer(ctx, q, rec, item.Nonce); err != nil {
		return evidence.Statement{}, err
	}
	return item, nil
}

func (s *Service) serviceDecisionAudit(ctx context.Context, q *store.Queries, rec record, nonce []byte, entry *core.AuditEntry) error {
	ctx = store.Join(ctx, q)
	if !rec.ctx.ServiceQuestion {
		return nil
	}
	rows, err := q.ServiceQuestionAnswerGet(ctx, rec.row.WorkspaceID, rec.row.ID, nonce)
	if err != nil || len(rows) != 1 {
		return internal("read service response", err)
	}
	row := rows[0]
	raw, err := s.openService(ctx, rec.workspace(), serviceAnswerAAD(row), row.AnswerEnc, keys.Wrapped{DEK: row.AnswerWdek, KeyRef: row.AnswerKref}, mcpwire.MaxReplyBytes)
	if err != nil {
		return internal("open service response", err)
	}
	defer clear(raw)
	reply, err := mcpwire.ReadReply(raw)
	if err != nil {
		return internal("service response", err)
	}
	entry.Fields["service_answer"] = map[string]any{"question_digest": reply.QuestionDigest, "digest": hex.EncodeToString(row.AnswerDigest), "answers": reply.Answers}
	return nil
}
