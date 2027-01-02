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

// ClaimService claims the interrupted call independently of its human verdict. An ordinary denial remains a
// denial: only its protocol decline can execute. No call is eligible merely because its sealed row exists.
func (s *Service) ClaimService(ctx context.Context, wsp core.WorkspaceID, id core.ApprovalID) (core.ServiceClaim, error) {
	rec, _, err := s.load(ctx, wsp, id)
	if err != nil {
		return core.ServiceClaim{}, err
	}
	if !rec.ctx.ServiceQuestion {
		return core.ServiceClaim{}, invalid("not a service question")
	}
	var claimed core.Claimed
	declined := rec.status() == core.ApprovalDenied
	out := core.ServiceClaim{Declined: declined, Live: rec.ctx.ServiceBrokerRun > 0}
	if declined {
		var held sealedServiceQuestion
		var live *store.ApprovalStatement
		err = s.tx(ctx, wsp, func(q *store.Queries) error {
			ctx := store.Join(ctx, q)
			var err error
			held, err = s.openServiceQuestion(ctx, q, rec)
			return err
		})
		if err != nil {
			return core.ServiceClaim{}, err
		}
		live, err = s.liveStatement(ctx, wsp, id)
		if err != nil {
			return core.ServiceClaim{}, err
		}
		if live == nil || !live.Exp.After(s.now()) || !rec.row.ExpiresAt.After(s.now()) {
			out.Refusal = kelso.New(problem.ApprovalExpired, "the service refusal arrived too late; no response was sent")
		}
		descriptor, decision, err := s.redecide(ctx, rec, held.Call, s.now(), nil)
		if err != nil {
			if no := (*runRefusal)(nil); errors.As(err, &no) {
				err = no.cause
			}
			out.Refusal = err
		}
		again := func(ctx context.Context, conn core.ConnectionNow) (core.Principal, error) {
			d, _, err := s.redecide(ctx, rec, held.Call, s.now(), conn)
			if no := (*runRefusal)(nil); errors.As(err, &no) {
				err = no.cause
			}
			return d.Principal, err
		}
		claimed = core.Claimed{Approval: rec.view(nil, true), Descriptor: descriptor, Decision: decision, Input: held.Call.Input, RH: rec.row.Rh, Again: again}
		if live != nil {
			claimed.Statement = live.Statement
		}
	} else {
		hook := serviceClaimHook(func(ctx context.Context, q *store.Queries, rec record, holder string) error {
			return s.claimServiceIn(ctx, q, rec, holder, &out)
		})
		claimed, err = s.Claim(context.WithValue(ctx, serviceClaimHookKey{}, hook), wsp, id)
		if err != nil {
			// The claim transaction may have committed before its live re-decision refused. The service executor must
			// record that refusal together with the original call's end, without sending the person's response.
			if len(out.Payload) > 0 {
				committed := false
				checkErr := s.tx(ctx, wsp, func(q *store.Queries) error {
					rows, e := q.ServiceQuestionCallGet(ctx, string(wsp), rec.row.CallID)
					committed = e == nil && len(rows) == 1 && rows[0].Status == "executing" && rows[0].Version == out.Version && deref(rows[0].Executor) == out.Executor
					return e
				})
				if checkErr == nil && committed {
					out.Refusal = err
					return out, nil
				}
			}
			clear(out.Payload)
			clear(out.Reply)
			return core.ServiceClaim{}, err
		}
	}
	if declined {
		holder, err := s.cfg.Lease.Hold(ctx)
		if err != nil {
			return core.ServiceClaim{}, noLease(err)
		}
		err = s.tx(ctx, wsp, func(q *store.Queries) error {
			ctx := store.Join(ctx, q)
			return s.claimServiceIn(ctx, q, rec, holder, &out)
		})
		if err != nil {
			clear(out.Payload)
			clear(out.Reply)
			return core.ServiceClaim{}, err
		}
	}
	out.Claimed = claimed
	return out, nil
}

type serviceClaimHookKey struct{}
type serviceClaimHook func(context.Context, *store.Queries, record, string) error

func (s *Service) claimServiceIn(ctx context.Context, q *store.Queries, rec record, holder string, out *core.ServiceClaim) error {
	ctx = store.Join(ctx, q)
	wsp, id := rec.workspace(), rec.id()
	out.Executor = holder

	rows, err := q.ServiceQuestionCallLock(ctx, string(wsp), rec.row.CallID)
	if err != nil {
		return internal("lock service call", err)
	}
	if len(rows) != 1 {
		return kelso.New(problem.ApprovalClosed, "the interrupted call is unavailable")
	}
	row := rows[0]
	if row.Status != "pending" || row.ActiveApproval != string(id) {
		return kelso.New(problem.ApprovalClosed, "the service response was already claimed")
	}
	questions, err := q.ServiceQuestionGet(ctx, string(wsp), string(id))
	if err != nil || len(questions) != 1 || len(questions[0].DecisionNonce) == 0 {
		return internal("service response binding", errBadRecord)
	}
	answers, err := q.ServiceQuestionAnswerGet(ctx, string(wsp), string(id), questions[0].DecisionNonce)
	if err != nil || len(answers) != 1 {
		return internal("service response binding", errBadRecord)
	}
	out.Broker, out.Run, out.Continuation = core.BrokerID(questions[0].BrokerID), rec.ctx.ServiceBrokerRun, questions[0].Continuation
	answer := answers[0]
	reply, err := s.openService(ctx, wsp, serviceAnswerAAD(answer), answer.AnswerEnc, keys.Wrapped{DEK: answer.AnswerWdek, KeyRef: answer.AnswerKref}, mcpwire.MaxReplyBytes)
	if err != nil {
		return internal("open service response", err)
	}
	parsed, err := mcpwire.ReadReply(reply)
	heldQuestion, pendingErr := s.openServiceQuestion(ctx, q, rec)
	pending := heldQuestion.Pending
	digest, digestErr := grant.JSONHash(reply)
	if err != nil || pendingErr != nil || digestErr != nil || pending.CheckAnswer(parsed) != nil || !bytes.Equal(digest, answer.AnswerDigest) {
		clear(reply)
		return internal("service response binding", errBadRecord)
	}
	if out.Declined {
		for _, a := range parsed.Answers {
			if a.Action != "decline" {
				clear(reply)
				return internal("service refusal binding", errBadRecord)
			}
		}
	}
	saved, err := s.openServiceCall(ctx, row)
	payload := saved.Payload
	if err != nil {
		clear(reply)
		return internal("open service call", err)
	}
	next := row
	next.Status, next.Version, next.Executor = "executing", row.Version+1, &holder
	next.DropAt = s.now().Add(s.serviceRetention())
	wrappedPayload, err := json.Marshal(saved)
	if err != nil {
		clear(reply)
		clear(payload)
		return internal("service call payload", err)
	}
	defer clear(wrappedPayload)
	sealed, wrapped, err := s.sealService(ctx, wsp, serviceCallAAD(next), wrappedPayload, MaxServiceCallBytes)
	if err != nil {
		clear(reply)
		clear(payload)
		return internal("seal executing service call", err)
	}
	defer clear(sealed)
	n, err := q.ServiceQuestionCallSwap(ctx, store.ServiceQuestionCallSwapParams{WorkspaceID: string(wsp), CallID: row.CallID, Version: row.Version, FromStatus: "pending", Status: "executing", ActiveApproval: row.ActiveApproval, Executor: &holder, PayloadEnc: sealed, PayloadWdek: wrapped.DEK, PayloadKref: wrapped.KeyRef, DropAt: next.DropAt})
	if err != nil || n != 1 {
		clear(reply)
		clear(payload)
		return internal("claim service call", errBadRecord)
	}
	out.Payload, out.Reply, out.Version, out.OriginalApproval, out.Origin = payload, reply, next.Version, core.ApprovalID(deref(row.OriginalApproval)), saved.Origin
	out.Claimed = core.Claimed{Approval: rec.view(nil, true), Descriptor: heldQuestion.Call.descriptor(), Input: heldQuestion.Call.Input, RH: bytes.Clone(rec.row.Rh)}
	return nil
}

// SaveServiceCall commits a new journal version, including every dispatch intent, while this executor owns the
// exact active call. Failing the compare-and-set never permits another request to leave.
func (s *Service) SaveServiceCall(ctx context.Context, wsp core.WorkspaceID, call core.CallID, version int64, executor string, origin core.Origin, payload []byte) (int64, error) {
	owner, err := s.cfg.Lease.Hold(ctx)
	if err != nil || owner != executor {
		return 0, noLease(err)
	}
	var nextVersion int64
	err = s.tx(ctx, wsp, func(q *store.Queries) error {
		ctx := store.Join(ctx, q)
		rows, err := q.ServiceQuestionCallLock(ctx, string(wsp), string(call))
		if err != nil {
			return internal("lock service journal", err)
		}
		if len(rows) != 1 {
			return kelso.New(problem.ApprovalClosed, "service call is unavailable")
		}
		row := rows[0]
		if row.Version != version || row.Status != "executing" || deref(row.Executor) != executor {
			return kelso.New(problem.ApprovalClosed, "service call already changed")
		}
		saved, err := s.openServiceCall(ctx, row)
		if err != nil {
			return internal("open service journal", err)
		}
		defer clear(saved.Payload)
		if !serviceOriginFollows(saved.Origin, origin) {
			return invalid("service call origin changed")
		}
		next := row
		next.Version++
		wrappedPayload, err := json.Marshal(sealedServiceCall{Origin: origin, Payload: payload})
		if err != nil {
			return internal("service call payload", err)
		}
		defer clear(wrappedPayload)
		sealed, wrapped, err := s.sealService(ctx, wsp, serviceCallAAD(next), wrappedPayload, MaxServiceCallBytes)
		if err != nil {
			return internal("seal service journal", err)
		}
		defer clear(sealed)
		n, err := q.ServiceQuestionCallSwap(ctx, store.ServiceQuestionCallSwapParams{WorkspaceID: row.WorkspaceID, CallID: row.CallID, Version: row.Version, FromStatus: row.Status, Status: row.Status, ActiveApproval: row.ActiveApproval, Executor: row.Executor, PayloadEnc: sealed, PayloadWdek: wrapped.DEK, PayloadKref: wrapped.KeyRef, DropAt: row.DropAt})
		if err != nil {
			return internal("save service journal", err)
		}
		if n != 1 {
			return kelso.New(problem.ApprovalClosed, "service call already changed")
		}
		nextVersion = next.Version
		return nil
	})
	return nextVersion, err
}
