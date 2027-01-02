package approvals

import (
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"time"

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
	_, err := s.endServiceQuestions(ctx, wsp, broker, run, "", false)
	return err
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
	withdrawn := notice.GetReason() == brokerv1.ServiceQuestionEnd_SERVICE_CANCELLED
	key := questionKey{wsp, broker, run, id}
	s.noteEnd(key, withdrawn) // first: of the two, whoever comes second sees the other
	ended, err := s.endServiceQuestions(ctx, wsp, broker, run, id, withdrawn)
	if ended {
		s.noticed(key)
	}
	return err
}

// The question arrives before its notice, but is held by another goroutine: the notice waits a moment for it.
const (
	earlyEndLife = time.Minute
	maxEarlyEnds = 1024
)

type questionKey struct {
	wsp          core.WorkspaceID
	broker       core.BrokerID
	run          int64
	continuation string
}

type earlyEnd struct {
	at        time.Time
	withdrawn bool
}

func (s *Service) noteEnd(key questionKey, withdrawn bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	maps.DeleteFunc(s.earlyEnds, func(_ questionKey, e earlyEnd) bool { return now.Sub(e.at) > earlyEndLife })
	if len(s.earlyEnds) >= maxEarlyEnds {
		return
	}
	if s.earlyEnds == nil {
		s.earlyEnds = map[questionKey]earlyEnd{}
	}
	s.earlyEnds[key] = earlyEnd{now, withdrawn}
}

// noticed takes the early notice of key, if there is one.
func (s *Service) noticed(key questionKey) (earlyEnd, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.earlyEnds[key]
	delete(s.earlyEnds, key)
	return e, ok && s.now().Sub(e.at) <= earlyEndLife
}

// endIfNoticed ends the question just held if its end notice came first. The recovery job finds its call by itself.
func (s *Service) endIfNoticed(ctx context.Context, wsp core.WorkspaceID, question core.ServiceQuestion) {
	if !question.Pending.Live {
		return
	}
	id := question.Pending.Continuation
	e, ok := s.noticed(questionKey{wsp, question.Broker, question.Run, id})
	if !ok {
		return
	}
	if _, err := s.endServiceQuestions(context.WithoutCancel(ctx), wsp, question.Broker, question.Run, id, e.withdrawn); err != nil {
		s.cfg.Log.WarnContext(ctx, "a live service question its service ended could not be closed", "workspace", string(wsp))
	}
}

// endServiceQuestions closes the approvals of questions nobody waits for any more, and reports whether there were any.
// The recovery job then ends their calls, as it does for every question that ended without an answer (ServiceWork). One
// that can't be closed doesn't keep the others open.
func (s *Service) endServiceQuestions(ctx context.Context, wsp core.WorkspaceID, broker core.BrokerID, run int64, continuation string, withdrawn bool) (found bool, _ error) {
	var failed error
	params := store.ServiceQuestionEndedWorkParams{WorkspaceID: string(wsp), BrokerID: string(broker), Run: run, Continuation: continuation, PageSize: sweepBatch}
	for ctx.Err() == nil {
		var ids []string
		if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) { ids, err = q.ServiceQuestionEndedWork(ctx, params); return err }); err != nil {
			return found, errors.Join(failed, err)
		}
		if len(ids) == 0 {
			return found, failed
		}
		found = true
		for _, id := range ids {
			one := params
			one.ApprovalID, one.After, one.PageSize = id, "", 1
			failed = errors.Join(failed, s.endServiceQuestion(ctx, wsp, one, withdrawn))
		}
		params.After = ids[len(ids)-1]
	}
	return found, errors.Join(failed, ctx.Err())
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

// endedUnanswered is why a question ended before a response was on its way.
func endedUnanswered(rec record) error {
	live := rec.ctx.ServiceBrokerRun > 0
	code, detail := problem.ApprovalClosed, deref(rec.row.ResultSummary)
	switch {
	case rec.status() == core.ApprovalExpired && live:
		detail = serviceStoppedWaiting
	case rec.status() == core.ApprovalExpired:
		code, detail = problem.ApprovalExpired, "nobody responded in time"
	case deref(rec.row.ResultCode) == codeCancelled: // the summary is what someone typed
		detail = "the request was cancelled"
	case detail == "":
		detail = "the question was closed"
	}
	err := kelso.New(code, detail)
	if live {
		return core.UnansweredLive(err)
	}
	return err
}
