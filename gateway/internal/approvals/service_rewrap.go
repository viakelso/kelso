package approvals

import (
	"context"
	"encoding/hex"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

type ServiceCallKeys struct{}
type ServiceQuestionKeys struct{}
type ServiceAnswerKeys struct{}

var (
	_ rewrap.Source = ServiceCallKeys{}
	_ rewrap.Source = ServiceQuestionKeys{}
	_ rewrap.Source = ServiceAnswerKeys{}
)

func (ServiceCallKeys) Name() string                 { return "service_question_calls.payload" }
func (ServiceQuestionKeys) Name() string             { return "service_questions.question" }
func (ServiceAnswerKeys) Name() string               { return "service_question_answers.answer" }
func (ServiceCallKeys) Purpose() keywrap.Purpose     { return keywrap.PurposeData }
func (ServiceQuestionKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }
func (ServiceAnswerKeys) Purpose() keywrap.Purpose   { return keywrap.PurposeData }

func (ServiceCallKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapServiceCalls(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, row := range rows {
		out = append(out, rewrap.Item{ID: row.CallID, Wrapped: keys.Wrapped{DEK: row.PayloadWdek, KeyRef: row.PayloadKref}, AAD: serviceCallAAD(row)})
	}
	return out, nil
}
func (ServiceQuestionKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapServiceQuestions(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, row := range rows {
		out = append(out, rewrap.Item{ID: row.ApprovalID, Wrapped: keys.Wrapped{DEK: row.QuestionWdek, KeyRef: row.QuestionKref}, AAD: serviceQuestionAAD(row)})
	}
	return out, nil
}
func (ServiceAnswerKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapServiceAnswers(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, row := range rows {
		answer := store.ServiceQuestionAnswer{WorkspaceID: row.WorkspaceID, ApprovalID: row.ApprovalID, Nonce: row.Nonce, AnswerDigest: row.AnswerDigest}
		out = append(out, rewrap.Item{ID: row.RowID, Wrapped: keys.Wrapped{DEK: row.AnswerWdek, KeyRef: row.AnswerKref}, AAD: serviceAnswerAAD(answer)})
	}
	return out, nil
}
func (ServiceCallKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapServiceCallsSwap(ctx, store.RewrapServiceCallsSwapParams{WorkspaceID: string(wsp), CallID: it.ID, Wdek: to.DEK, Kref: to.KeyRef, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}
func (ServiceQuestionKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapServiceQuestionsSwap(ctx, store.RewrapServiceQuestionsSwapParams{WorkspaceID: string(wsp), ApprovalID: it.ID, Wdek: to.DEK, Kref: to.KeyRef, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}
func (ServiceAnswerKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	aid, nonceHex, ok := strings.Cut(it.ID, "/")
	nonce, err := hex.DecodeString(nonceHex)
	if !ok || err != nil {
		return false, errBadRecord
	}
	n, err := q.RewrapServiceAnswersSwap(ctx, store.RewrapServiceAnswersSwapParams{WorkspaceID: string(wsp), ApprovalID: aid, Nonce: nonce, Wdek: to.DEK, Kref: to.KeyRef, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}
func (ServiceCallKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapServiceCallsLeft(ctx, string(wsp), keep)
}
func (ServiceQuestionKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapServiceQuestionsLeft(ctx, string(wsp), keep)
}
func (ServiceAnswerKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapServiceAnswersLeft(ctx, string(wsp), keep)
}
