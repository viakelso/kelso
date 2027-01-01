package approvals

import (
	"context"
	"encoding/hex"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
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

func (s *Service) endServiceQuestions(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64, continuation string, withdrawn bool) error {
	for ctx.Err() == nil {
		params := store.ServiceQuestionEndedWorkParams{WorkspaceID: string(wsp), BrokerID: string(broker), Run: run, Continuation: continuation, Now: s.now(), PageSize: sweepBatch}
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
	detail := "The service no longer waits for this answer. No response to this question was sent. The call's outcome is unknown; do not repeat it."
	if withdrawn {
		detail = "The service withdrew its question. No response to this question was sent. The call's outcome is unknown; do not repeat it."
	}
	err := audit.Ran(ctx, wsp, core.AuditApproval, func(ctx context.Context) error {
		return s.tx(ctx, wsp, func(q *store.Queries) error {
			ctx = store.Join(ctx, q)
			rows, err := q.ApprovalGetForUpdate(ctx, string(wsp), string(id))
			if err != nil {
				return err
			}
			if len(rows) != 1 {
				return nil
			}
			rec, err := decodeRecord(rows[0])
			if err != nil {
				return err
			}
			calls, err := q.ServiceQuestionCallLock(ctx, string(wsp), rec.row.CallID)
			if err != nil {
				return err
			}
			eligible, err := q.ServiceQuestionEndedWork(ctx, params)
			if err != nil {
				return err
			}
			if len(eligible) != 1 {
				return nil
			}
			if len(calls) != 1 || !rec.ctx.ServiceQuestion || rec.ctx.Origin == nil {
				return internal("service question closure", errBadRecord)
			}
			closedAt := s.now()
			if params.BrokerID == "" {
				questions, err := q.ServiceQuestionGet(ctx, string(wsp), string(id))
				if err != nil {
					return err
				}
				if len(questions) != 1 {
					return internal("service question expiry", errBadRecord)
				}
				if questions[0].Deadline.Before(closedAt) {
					closedAt = questions[0].Deadline
				}
			}
			if err := s.endServiceCallIn(ctx, q, calls[0], *rec.ctx.Origin, "unknown", core.ServiceQuestionEndedCode, detail, []byte(`{"ended":true}`), closedAt); err != nil {
				return err
			}
			if !Terminal(rec.status()) {
				ended, err := q.ApprovalEnd(ctx, store.ApprovalEndParams{WorkspaceID: string(wsp), ID: string(id), Status: string(core.ApprovalUnknown), FromStatus: []string{rec.row.Status}, Now: s.now(), ResultCode: optionalString(core.ServiceQuestionEndedCode), ResultSummary: optionalString(detail)})
				if err != nil {
					return err
				}
				if len(ended) != 1 {
					return internal("end service question", errBadRecord)
				}
			}
			if err := s.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditApproval, Event: EventFinished, Time: s.now(), Fields: rec.logged(map[string]any{"approval": string(id), "result": "unknown", "code": core.ServiceQuestionEndedCode, "op": rec.row.Op, "connection": string(rec.connection()), "call": rec.row.CallID})}); err != nil {
				return err
			}
			changed, audience = true, rec.audience()
			return nil
		})
	})
	if err == nil && changed {
		s.notify(id)
		s.emit(ctx, wsp, audience, SystemFailed, id, map[string]any{"status": string(core.ApprovalUnknown), "code": core.ServiceQuestionEndedCode})
	}
	return err
}
