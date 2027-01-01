package approvals

import (
	"context"
	"encoding/hex"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// ServiceBrokerRun uses the run number the tunnel already assigned. A reconnect of the same or an older run
// cannot end newer questions. An executor that already owns a response keeps its durable outcome path.
func (s *Service) ServiceBrokerRun(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64) error {
	if run <= 0 || broker == "" {
		return nil
	}
	return s.endServiceQuestions(ctx, wsp, broker, run, "", false)
}

// ServiceQuestionEnded is a best-effort notice about one question, authenticated by its tunnel and run.
func (s *Service) ServiceQuestionEnded(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64, notice *brokerv1.ServiceQuestionEnd) error {
	if notice == nil || broker == "" || run <= 0 {
		return nil
	}
	id := notice.GetContinuation()
	raw, err := hex.DecodeString(id)
	if err != nil || len(raw) != 16 {
		return nil
	}
	switch notice.GetReason() {
	case brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED, brokerv1.ServiceQuestionEnd_STREAM_LOST, brokerv1.ServiceQuestionEnd_SESSION_GONE:
	default:
		return nil
	}
	return s.endServiceQuestions(ctx, wsp, broker, run, id, notice.GetReason() == brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED)
}

// endServiceQuestions closes the approvals of questions nobody waits for any more. The recovery job then ends their
// calls, as it does for every question that ended without an answer (ServiceWork).
func (s *Service) endServiceQuestions(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64, continuation string, withdrawn bool) error {
	for ctx.Err() == nil {
		params := store.ServiceQuestionEndedWorkParams{WorkspaceID: string(wsp), BrokerID: string(broker), Run: run, Continuation: continuation, PageSize: sweepBatch}
		var ids []string
		if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) { ids, err = q.ServiceQuestionEndedWork(ctx, params); return err }); err != nil {
			return err
		}
		if len(ids) == 0 {
			return nil
		}
		for _, id := range ids {
			params.ApprovalID, params.PageSize = id, 1
			if err := s.endServiceQuestion(ctx, wsp, params, withdrawn); err != nil {
				return err
			}
		}
	}
	return ctx.Err()
}

func (s *Service) endServiceQuestion(ctx context.Context, wsp core.WorkspaceID, params store.ServiceQuestionEndedWorkParams, withdrawn bool) error {
	changed := false
	var audience core.Audience
	id := core.ApprovalID(params.ApprovalID)
	detail := serviceStoppedWaiting
	if withdrawn {
		detail = "the service withdrew its question"
	}
	err := audit.Ran(ctx, wsp, core.AuditApproval, func(ctx context.Context) error {
		return s.tx(ctx, wsp, func(q *store.Queries) error {
			ctx = store.Join(ctx, q)
			changed = false
			rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
			if err != nil || len(rows) != 1 {
				return err
			}
			rec, err := decodeRecord(rows[0])
			if err != nil {
				return err
			}
			// Again under the lock a claim takes: once an answer has its executor, the outcome is that one's.
			if still, err := q.ServiceQuestionEndedWork(ctx, params); err != nil || len(still) != 1 {
				return err
			}
			ended, err := q.ApprovalEnd(ctx, store.ApprovalEndParams{WorkspaceID: string(wsp), ID: string(id), Status: string(core.ApprovalUnknown), FromStatus: []string{rec.row.Status}, Now: s.now(), ResultCode: optionalString(core.ServiceQuestionEndedCode), ResultSummary: optionalString(detail)})
			if err != nil {
				return err
			}
			if len(ended) != 1 {
				return internal("end service question", errBadRecord)
			}
			changed, audience = true, rec.audience()
			return s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditApproval, Event: EventFinished, Time: s.now(), Fields: rec.logged(map[string]any{"approval": string(id), "result": "unknown", "code": core.ServiceQuestionEndedCode, "op": rec.row.Op, "connection": string(rec.connection()), "call": rec.row.CallID})})
		})
	})
	if err == nil && changed {
		s.notify(id)
		s.emit(ctx, wsp, audience, SystemFailed, id, map[string]any{"status": string(core.ApprovalUnknown), "code": core.ServiceQuestionEndedCode})
	}
	return err
}

const serviceStoppedWaiting = "the service no longer waits for this answer"

// unansweredLive is why a live question ended before its answer was on its way.
func unansweredLive(rec record) error {
	detail := serviceStoppedWaiting
	if rec.status() == core.ApprovalUnknown {
		detail = deref(rec.row.ResultSummary)
	}
	return core.UnansweredLive(kelso.New(problem.ApprovalClosed, detail))
}
