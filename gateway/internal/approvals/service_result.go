package approvals

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// EndServiceCallIn replaces the private journal with its bounded terminal result in the call's audit transaction.
// A result that exceeds its limit becomes explicitly unavailable; it never changes a known action into a failure.
func (s *Service) EndServiceCallIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, call core.CallID, version int64, executor string, origin core.Origin, status, code, summary string, payload []byte) error {
	ctx = store.Join(ctx, q)
	if !slices.Contains([]string{"completed", "refused", "unknown"}, status) {
		return invalid("service call outcome")
	}
	rows, err := q.ServiceQuestionCallLock(ctx, string(wsp), string(call))
	if err != nil {
		return internal("lock service result", err)
	}
	if len(rows) != 1 {
		return kelso.New(problem.ApprovalClosed, "service call is unavailable")
	}
	row := rows[0]
	if row.Version != version || row.Status != "executing" || deref(row.Executor) != executor {
		return kelso.New(problem.ApprovalClosed, "service call already changed")
	}
	return s.endServiceCallIn(ctx, q, row, origin, status, code, summary, payload, s.now())
}

func (s *Service) endServiceCallIn(ctx context.Context, q *store.Queries, row store.ServiceQuestionCall, origin core.Origin, status, code, summary string, payload []byte, ended time.Time) error {
	wsp := core.WorkspaceID(row.WorkspaceID)
	saved, err := s.openServiceCall(ctx, row)
	if err != nil {
		return internal("open service journal", err)
	}
	defer clear(saved.Payload)
	if !serviceOriginFollows(saved.Origin, origin) {
		return invalid("service call origin changed")
	}
	now := ended
	next := row
	next.Version, next.Status, next.Executor, next.EndedAt, next.DropAt = row.Version+1, status, nil, &now, now.Add(s.serviceRetention())
	raw, err := json.Marshal(sealedServiceCall{Origin: origin, Payload: payload})
	if err != nil {
		return internal("service result", err)
	}
	defer func() { clear(raw) }()
	if len(raw) > MaxServiceResultBytes {
		clear(raw)
		raw, err = json.Marshal(sealedServiceCall{Origin: origin, Payload: json.RawMessage(`{"unavailable":"service_question_result_max_bytes"}`)})
		if err != nil {
			return internal("service result", err)
		}
	}
	sealed, wrapped, err := s.sealService(ctx, wsp, serviceCallAAD(next), raw, MaxServiceResultBytes)
	if err != nil {
		return internal("seal service result", err)
	}
	defer clear(sealed)
	n, err := q.ServiceQuestionCallSwap(ctx, store.ServiceQuestionCallSwapParams{WorkspaceID: row.WorkspaceID, CallID: row.CallID, Version: row.Version, FromStatus: row.Status, Status: next.Status, ActiveApproval: row.ActiveApproval, PayloadEnc: sealed, PayloadWdek: wrapped.DEK, PayloadKref: wrapped.KeyRef, EndedAt: &now, DropAt: next.DropAt, ResultCode: optionalString(code), ResultSummary: optionalString(truncate(summary, MaxResultBytes))})
	if err != nil {
		return internal("record service result", err)
	}
	if n != 1 {
		return kelso.New(problem.ApprovalClosed, "service call already changed")
	}
	if err := q.ServiceQuestionRoundsEnd(ctx, next.DropAt, row.WorkspaceID, row.CallID); err != nil {
		return internal("service question retention", err)
	}
	return q.ServiceQuestionRoundAnswersEnd(ctx, next.DropAt, row.WorkspaceID, row.CallID)
}

// StoredServiceResult is for Results.Look only. The requesting principal alone can load it; Look then applies
// the existing current access, policy, content origin and taint checks before anything is handed out.
func (s *Service) StoredServiceResult(ctx context.Context, p core.Principal, a core.Approval) (core.ServiceStoredResult, bool, error) {
	if !a.MadeBy(p) || p.Workspace != a.Workspace {
		return core.ServiceStoredResult{}, false, nil
	}
	var out core.ServiceStoredResult
	found := false
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		ctx := store.Join(ctx, q)
		rows, err := q.ServiceQuestionCallForApproval(ctx, string(p.Workspace), optionalString(string(a.ID)))
		if err != nil {
			return internal("read service result", err)
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "service_question_result_unavailable: the call's kept result is no longer retained")
		}
		row := rows[0]
		if row.RequesterLeaf != string(p.ID) || row.RequesterApp != p.App {
			return nil
		}
		if row.Status == "pending" || row.Status == "executing" {
			return nil
		}
		found = true
		if !row.DropAt.After(s.now()) {
			return kelso.New(problem.NotFound, "service_question_result_unavailable: the call's kept result expired")
		}
		if len(row.PayloadEnc) > MaxServiceResultBytes+1024 {
			return internal("service result", errBadRecord)
		}
		saved, err := s.openServiceCall(ctx, row)
		if err != nil {
			return internal("open service result", err)
		}
		out = core.ServiceStoredResult{Payload: saved.Payload, Origin: saved.Origin, Status: row.Status, Code: deref(row.ResultCode), Detail: deref(row.ResultSummary)}
		return nil
	})
	if err != nil {
		clear(out.Payload)
	}
	return out, found, err
}

func optionalString(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}
