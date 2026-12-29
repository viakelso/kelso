package files

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// HandleKeys is the re-wrap job's source for live file handles' sealed inputs (file_handles.input_sealed, under the
// file-handle key; ADR-0053). An expired handle opens nothing and the sweeper deletes it, so it isn't moved and
// doesn't hold up the retirement. A handle lives at most core.FileHandleTTL.
type HandleKeys struct{}

var _ rewrap.Source = HandleKeys{}

// Name implements rewrap.Source.
func (HandleKeys) Name() string { return "file_handles.input" }

// Purpose implements rewrap.Source.
func (HandleKeys) Purpose() keywrap.Purpose { return keywrap.PurposeFileHandle }

// Scan implements rewrap.Source.
func (HandleKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, now time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapFileHandles(ctx, store.RewrapFileHandlesParams{WorkspaceID: string(wsp), Now: now, Keep: keep, After: after,
		Lim: int32(min(limit, 1<<20))}) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		var s sealed
		if err := json.Unmarshal(r.InputSealed, &s); err != nil {
			s = sealed{} // RewrapDEKIn refuses the empty reference: the row counts as failed, and stays
		}
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: s.WDEK, KeyRef: s.KRef},
			AAD: sealAAD(wsp, core.CallID(r.CallID)), Raw: r.InputSealed})
	}
	return out, nil
}

// Swap implements rewrap.Source: the sealed input keeps its ciphertext with the data key wrapped anew.
func (HandleKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	var s sealed
	if err := json.Unmarshal(it.Raw, &s); err != nil || len(s.CT) == 0 {
		return false, errors.New("files: sealed input does not parse")
	}
	b, err := json.Marshal(sealed{KRef: to.KeyRef, WDEK: to.DEK, CT: s.CT})
	if err != nil {
		return false, err
	}
	n, err := q.RewrapFileHandleSwap(ctx, b, string(wsp), it.ID, it.Raw)
	return n == 1, err
}

// Left implements rewrap.Source.
func (HandleKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, now time.Time) (int64, error) {
	return q.RewrapFileHandlesLeft(ctx, string(wsp), now, keep)
}

// StageKeys is the re-wrap job's source for live stages' data keys (file_stages.key_wdek and key_kref, under the
// file-handle key; ADR-0053). The name and preview are sealed under the stage's own data key, which keeps its value, so
// only the wrapped key moves. An expired stage opens nothing and the sweeper deletes it.
type StageKeys struct{}

var _ rewrap.Source = StageKeys{}

// Name implements rewrap.Source.
func (StageKeys) Name() string { return "file_stages.key" }

// Purpose implements rewrap.Source.
func (StageKeys) Purpose() keywrap.Purpose { return keywrap.PurposeFileHandle }

// Scan implements rewrap.Source.
func (StageKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, now time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapFileStages(ctx, store.RewrapFileStagesParams{WorkspaceID: string(wsp), Now: now, Keep: keep, After: after,
		Lim: int32(min(limit, 1<<20))}) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.KeyWdek, KeyRef: r.KeyKref},
			AAD: stageKeyAAD(wsp, core.StageID(r.ID))})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (StageKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapFileStageSwap(ctx, store.RewrapFileStageSwapParams{Kref: to.KeyRef, Wdek: to.DEK,
		WorkspaceID: string(wsp), ID: it.ID, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (StageKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, now time.Time) (int64, error) {
	return q.RewrapFileStagesLeft(ctx, string(wsp), now, keep)
}
