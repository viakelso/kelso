package approvals

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// InputKeys is the re-wrap job's source for held calls' sealed inputs (approvals.input_*, under the data key;
// ADR-0053). The associated data is the seal's own (sealAAD).
type InputKeys struct{}

var _ rewrap.Source = InputKeys{}

// Name implements rewrap.Source.
func (InputKeys) Name() string { return "approvals.input" }

// Purpose implements rewrap.Source.
func (InputKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (InputKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapApprovalInputs(ctx, string(wsp), &keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		if r.InputKref == nil {
			continue
		}
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.InputWdek, KeyRef: *r.InputKref},
			AAD: sealAAD(wsp, core.ApprovalID(r.ID), core.ConnectionID(r.ConnectionID), r.Op, r.Dh)})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (InputKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapApprovalInputSwap(ctx, store.RewrapApprovalInputSwapParams{Wdek: to.DEK, Kref: &to.KeyRef,
		WorkspaceID: string(wsp), ID: it.ID, OldKref: &it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (InputKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapApprovalInputsLeft(ctx, string(wsp), &keep)
}
