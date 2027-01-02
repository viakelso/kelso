package approvals

import (
	"bytes"
	"context"
	"encoding/hex"
	"maps"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mcpwire"
)

type servicePreparation struct {
	id      core.ApprovalID
	answers []mcpwire.Answer
	reply   []byte
}
type servicePreparationKey struct{}

func preparationFrom(ctx context.Context) *servicePreparation {
	p, _ := ctx.Value(servicePreparationKey{}).(*servicePreparation)
	return p
}

// ServiceStatement uses the connection's ordinary confirmation path. The selection is private to the resulting
// statement nonce; another tab can never replace the response that a person confirmed.
func (s *Service) ServiceStatement(ctx context.Context, p core.Principal, id core.ApprovalID, answers []mcpwire.Answer) (core.StatementToSign, error) {
	prepared := &servicePreparation{id: id, answers: answers}
	defer func() { clear(prepared.reply) }()
	return s.Statement(context.WithValue(ctx, servicePreparationKey{}, prepared), p, []core.ApprovalID{id})
}
func (s *Service) ServiceClientStatement(ctx context.Context, p core.Principal, id core.ApprovalID, answers []mcpwire.Answer) (core.ClientStatement, error) {
	prepared := &servicePreparation{id: id, answers: answers}
	defer func() { clear(prepared.reply) }()
	return s.ClientStatement(context.WithValue(ctx, servicePreparationKey{}, prepared), p, id)
}

func serviceRecordBinding(rec record, pending mcpwire.Pending, replyRaw []byte) (record, error) {
	reply, err := mcpwire.ReadReply(replyRaw)
	if err != nil || pending.CheckAnswer(reply) != nil {
		return rec, invalid("service answer does not match the question")
	}
	displayHash, err := hex.DecodeString(questionDisplay(pending, false).DisplayDigest)
	if err != nil || len(displayHash) != 32 {
		return rec, invalid("service question display")
	}
	answerHash, err := grant.JSONHash(replyRaw)
	if err != nil {
		return rec, invalid("service answer")
	}
	questionHash, err := hex.DecodeString(pending.QuestionDigest)
	if err != nil || len(questionHash) != 32 {
		return rec, invalid("service question")
	}
	rec.bh = maps.Clone(rec.bh)
	if rec.bh == nil {
		rec.bh = map[string][32]byte{}
	}
	rec.bh["service_question"] = [32]byte(questionHash)
	rec.bh["service_display"] = [32]byte(displayHash)
	rec.bh["service_answer"] = [32]byte(answerHash)
	// What was chosen stands in the signed words themselves, by its position: the service's own words stay out of the log.
	rec.bind = maps.Clone(rec.bind)
	if rec.bind == nil {
		rec.bind = map[string]string{}
	}
	for i, answer := range reply.Answers {
		said := evidence.AnswerDecline
		if answer.Action != "decline" {
			said = evidence.AnswerAccept
			if answer.Choice != nil {
				said = evidence.AnswerChoice(*answer.Choice + 1)
			}
		}
		rec.bind[evidence.AnswerBind+strconv.Itoa(i+1)] = said
	}
	return rec, nil
}

func (s *Service) prepareServiceRecord(ctx context.Context, p core.Principal, rec record) (record, error) {
	prepared := preparationFrom(ctx)
	if !rec.ctx.ServiceQuestion {
		if prepared != nil {
			return rec, invalid("this approval is not a service question")
		}
		return rec, nil
	}
	if prepared == nil || prepared.id != rec.id() {
		return rec, invalid("a service question needs an explicit response, on its own")
	}
	var pending mcpwire.Pending
	err := s.tx(ctx, rec.workspace(), func(q *store.Queries) error {
		ctx := store.Join(ctx, q)
		var err error
		pending, err = s.openQuestion(ctx, q, rec)
		return err
	})
	if err != nil {
		return rec, err
	}
	if err := s.questionVisible(ctx, p, rec.view(nil, true), pending); err != nil {
		return rec, err
	}
	reply := mcpwire.Reply{V: mcpwire.Protocol, Mode: "answer", Continuation: pending.Continuation, QuestionDigest: pending.QuestionDigest, Answers: prepared.answers}
	if err := pending.CheckAnswer(reply); err != nil {
		return rec, invalid("service answer does not match the question")
	}
	if err := s.mayAnswerService(ctx, p, rec, pending, reply); err != nil {
		return rec, err
	}
	prepared.reply, err = reply.Encode()
	if err != nil {
		return rec, invalid("service answer")
	}
	return serviceRecordBinding(rec, pending, prepared.reply)
}

func (s *Service) mayAnswerService(ctx context.Context, p core.Principal, rec record, pending mcpwire.Pending, reply mcpwire.Reply) error {
	for i, answer := range reply.Answers {
		if answer.Action == "decline" {
			continue
		}
		lasting := true
		if answer.Choice != nil {
			lasting = pending.Questions[i].Choices[*answer.Choice].Lifetime != "once"
		}
		if lasting {
			if s.cfg.MayChangeConnection == nil {
				return kelso.New(problem.InsufficientScope, "a lasting service choice needs permission to change the connection's settings")
			}
			if err := s.cfg.MayChangeConnection(ctx, p, rec.connection()); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) insertServiceAnswer(ctx context.Context, q *store.Queries, rec record, item evidence.Statement) error {
	ctx = store.Join(ctx, q)
	if !rec.ctx.ServiceQuestion {
		return nil
	}
	prepared := preparationFrom(ctx)
	if prepared == nil || prepared.id != rec.id() || len(prepared.reply) == 0 {
		return invalid("service answer")
	}
	digest, err := grant.JSONHash(prepared.reply)
	if err != nil {
		return invalid("service answer")
	}
	row := store.ServiceQuestionAnswer{WorkspaceID: rec.row.WorkspaceID, ApprovalID: rec.row.ID, Nonce: item.Nonce, AnswerDigest: digest, CreatedAt: s.now(), DropAt: rec.row.ExpiresAt.Add(s.serviceRetention())}
	ct, wrapped, err := s.sealService(ctx, rec.workspace(), serviceAnswerAAD(row), prepared.reply, mcpwire.MaxReplyBytes)
	if err != nil {
		return internal("seal service answer", err)
	}
	defer clear(ct)
	return q.ServiceQuestionAnswerInsert(ctx, store.ServiceQuestionAnswerInsertParams{WorkspaceID: row.WorkspaceID, ApprovalID: row.ApprovalID, Nonce: row.Nonce, AnswerDigest: digest, AnswerEnc: ct, AnswerWdek: wrapped.DEK, AnswerKref: wrapped.KeyRef, Now: row.CreatedAt, DropAt: row.DropAt})
}

// serviceDecisionRecord rebuilds the exact nonce's binding before the ordinary evidence matcher runs. It checks
// permissions again: a person who could change settings when they opened a tab may have lost that permission.
func (s *Service) serviceDecisionRecord(ctx context.Context, q *store.Queries, p core.Principal, rec record, item evidence.Statement, checkPermission bool) (record, error) {
	ctx = store.Join(ctx, q)
	if !rec.ctx.ServiceQuestion {
		return rec, nil
	}
	rows, err := q.ServiceQuestionAnswerGet(ctx, rec.row.WorkspaceID, rec.row.ID, item.Nonce)
	if err != nil || len(rows) != 1 {
		return rec, errBadEvidence()
	}
	row := rows[0]
	raw, err := s.openService(ctx, rec.workspace(), serviceAnswerAAD(row), row.AnswerEnc, keys.Wrapped{DEK: row.AnswerWdek, KeyRef: row.AnswerKref}, mcpwire.MaxReplyBytes)
	if err != nil {
		return rec, errBadEvidence()
	}
	defer clear(raw)
	pending, err := s.openQuestion(ctx, q, rec)
	if err != nil {
		return rec, err
	}
	reply, err := mcpwire.ReadReply(raw)
	sum, hashErr := grant.JSONHash(raw)
	if err != nil || hashErr != nil || pending.CheckAnswer(reply) != nil || !bytes.Equal(sum, row.AnswerDigest) {
		return rec, errBadEvidence()
	}
	if checkPermission {
		if err := s.questionVisible(ctx, p, rec.view(nil, true), pending); err != nil {
			return rec, err
		}
		if err := s.mayAnswerService(ctx, p, rec, pending, reply); err != nil {
			return rec, err
		}
	}
	return serviceRecordBinding(rec, pending, raw)
}
