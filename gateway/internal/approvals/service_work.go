package approvals

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mcpwire"
)

// ServiceWork lists only identifiers. Ciphertexts and private journals are loaded one at a time by their executor.
func (s *Service) ServiceWork(ctx context.Context, wsp core.WorkspaceID, after string) ([]core.ApprovalID, string, error) {
	s.retryServiceReleases(ctx, wsp)
	var ids []core.ApprovalID
	next := after
	err := s.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ServiceQuestionWork(ctx, string(wsp), after, sweepBatch)
		for _, row := range rows {
			ids = append(ids, core.ApprovalID(row.ActiveApproval))
			next = row.CallID
		}
		return err
	})
	return ids, next, err
}

// ClaimServiceWork recovers an executor that died or handed its call back, or ends a question whose approval ended without a
// response. A durable dispatch intent is never made pending again; the runtime can only ask for its retained result.
func (s *Service) ClaimServiceWork(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.ServiceClaim, error) {
	rec, _, err := s.load(ctx, wsp, id)
	if err != nil {
		return core.ServiceClaim{}, err
	}
	if !rec.ctx.ServiceQuestion {
		return core.ServiceClaim{}, invalid("not a service question")
	}
	if rec.status() == core.ApprovalApproved || rec.status() == core.ApprovalDenied {
		// A denial can also be the active verdict of an interrupted response; inspect the durable status first.
		pending := false
		err = s.tx(ctx, wsp, func(q *store.Queries) error {
			rows, e := q.ServiceQuestionCallGet(ctx, string(wsp), rec.row.CallID)
			pending = e == nil && len(rows) == 1 && rows[0].Status == "pending"
			return e
		})
		if err != nil {
			return core.ServiceClaim{}, err
		}
		if pending {
			return s.ClaimService(ctx, wsp, id)
		}
	}
	holder, err := s.cfg.Lease.Hold(ctx)
	if err != nil {
		return core.ServiceClaim{}, noLease(err)
	}
	out := core.ServiceClaim{Executor: holder, Live: rec.ctx.ServiceBrokerRun > 0, Declined: rec.status() == core.ApprovalDenied, Settled: Terminal(rec.status()) && rec.status() != core.ApprovalDenied}
	var held sealedServiceQuestion
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		ctx := store.Join(ctx, q)
		rows, e := q.ServiceQuestionCallLock(ctx, string(wsp), rec.row.CallID)
		if e != nil {
			return e
		}
		if len(rows) != 1 {
			return kelso.New(problem.ApprovalClosed, "service call is unavailable")
		}
		row := rows[0]
		if row.ActiveApproval != string(id) {
			return kelso.New(problem.ApprovalClosed, "the service call changed")
		}
		recovery := row.Status == "executing"
		if recovery {
			live, e := q.ServiceQuestionExecutorLive(ctx, deref(row.Executor), string(wsp))
			if e != nil {
				return e
			}
			if live {
				return kelso.New(problem.ApprovalClosed, "the service response still has an executor")
			}
		} else if row.Status != "pending" || !Terminal(rec.status()) {
			return kelso.New(problem.ApprovalClosed, "the service response is not recoverable")
		}
		held, e = s.openServiceQuestion(ctx, q, rec)
		if e != nil {
			return e
		}
		saved, e := s.openServiceCall(ctx, row)
		if e != nil {
			return e
		}
		defer clear(saved.Payload)
		out.Payload = append([]byte(nil), saved.Payload...)
		out.Origin, out.OriginalApproval, out.Recover = saved.Origin, core.ApprovalID(deref(row.OriginalApproval)), recovery
		qs, e := q.ServiceQuestionGet(ctx, string(wsp), string(id))
		if e != nil || len(qs) != 1 {
			return internal("service question recovery", errBadRecord)
		}
		out.Broker, out.Run, out.Continuation = core.BrokerID(qs[0].BrokerID), rec.ctx.ServiceBrokerRun, qs[0].Continuation
		if recovery {
			answers, e := q.ServiceQuestionAnswerGet(ctx, string(wsp), string(id), qs[0].DecisionNonce)
			if e != nil || len(answers) != 1 {
				return internal("service response recovery", errBadRecord)
			}
			answer := answers[0]
			out.Reply, e = s.openService(ctx, wsp, serviceAnswerAAD(answer), answer.AnswerEnc, keys.Wrapped{DEK: answer.AnswerWdek, KeyRef: answer.AnswerKref}, mcpwire.MaxReplyBytes)
			if e != nil {
				return e
			}
			reply, e := mcpwire.ReadReply(out.Reply)
			digest, hashErr := grant.JSONHash(out.Reply)
			if e != nil || hashErr != nil || !bytes.Equal(digest, answer.AnswerDigest) || held.Pending.CheckAnswer(reply) != nil {
				return internal("service response recovery binding", errBadRecord)
			}
		} else {
			out.Refusal = kelso.New(problem.ApprovalClosed, "the service question ended without a response; nothing was sent")
		}
		next := row
		next.Status, next.Executor, next.Version, next.DropAt = "executing", &holder, row.Version+1, s.now().Add(s.serviceRetention())
		raw, e := json.Marshal(saved)
		if e != nil {
			return e
		}
		defer clear(raw)
		sealed, wrapped, e := s.sealService(ctx, wsp, serviceCallAAD(next), raw, MaxServiceCallBytes)
		if e != nil {
			return e
		}
		defer clear(sealed)
		var n int64
		if recovery {
			n, e = q.ServiceQuestionRecoverSwap(ctx, store.ServiceQuestionRecoverSwapParams{WorkspaceID: string(wsp), CallID: row.CallID, Version: row.Version, Executor: holder, PayloadEnc: sealed, PayloadWdek: wrapped.DEK, PayloadKref: wrapped.KeyRef, DropAt: next.DropAt})
		} else {
			n, e = q.ServiceQuestionCallSwap(ctx, store.ServiceQuestionCallSwapParams{WorkspaceID: string(wsp), CallID: row.CallID, Version: row.Version, FromStatus: row.Status, Status: next.Status, ActiveApproval: row.ActiveApproval, Executor: &holder, PayloadEnc: sealed, PayloadWdek: wrapped.DEK, PayloadKref: wrapped.KeyRef, DropAt: next.DropAt})
		}
		if e != nil {
			return e
		}
		if n != 1 {
			return kelso.New(problem.ApprovalClosed, "the service response was already claimed")
		}
		out.Version = next.Version
		return nil
	})
	if err != nil {
		clear(out.Payload)
		clear(out.Reply)
		return core.ServiceClaim{}, err
	}
	descriptor, decision, err := s.redecide(ctx, rec, held.Call, s.now(), nil)
	if err != nil {
		if no := (*runRefusal)(nil); errors.As(err, &no) {
			err = no.cause
		}
		out.Refusal = err
	}
	if st := rec.status(); out.Live && !out.Recover && (st == core.ApprovalUnknown || st == core.ApprovalExpired) {
		// The service stopped waiting. What has changed in kelso since isn't why.
		out.Refusal = unansweredLive(rec)
	}
	out.Claimed = core.Claimed{Approval: rec.view(nil, true), Descriptor: descriptor, Decision: decision, Input: held.Call.Input, RH: rec.row.Rh,
		Again: func(ctx context.Context, conn core.ConnectionNow) (core.Principal, error) {
			d, _, e := s.redecide(ctx, rec, held.Call, s.now(), conn)
			if no := (*runRefusal)(nil); errors.As(e, &no) {
				e = no.cause
			}
			return d.Principal, e
		}}
	return out, nil
}

// SweepServiceQuestions drops ended private material in foreign-key order. An active executor protects its data
// even under a retention shorter than one request; after restart its intent remains uncertain and cannot be sent again.
func (s *Service) SweepServiceQuestions(ctx context.Context, wsp core.WorkspaceID) error {
	s.retryServiceReleases(ctx, wsp)
	return s.tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.ServiceQuestionAnswersDrop(ctx, string(wsp), s.now()); err != nil {
			return err
		}
		if err := q.ServiceQuestionsDrop(ctx, string(wsp), s.now()); err != nil {
			return err
		}
		return q.ServiceQuestionCallsDrop(ctx, string(wsp), s.now())
	})
}
