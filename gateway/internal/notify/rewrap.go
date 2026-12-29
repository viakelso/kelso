package notify

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// DestKeys is the re-wrap job's source for sealed notification destinations (notify_settings.dest_*, under the
// data key; ADR-0053, ADR-0054). The associated data is the seal's own (destAAD).
type DestKeys struct{}

var _ rewrap.Source = DestKeys{}

// Name implements rewrap.Source.
func (DestKeys) Name() string { return "notify_settings.dest" }

// Purpose implements rewrap.Source.
func (DestKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (DestKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapNotifyDests(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.UserID, Wrapped: keys.Wrapped{DEK: r.DestWdek, KeyRef: r.DestKref},
			AAD: destAAD(wsp, core.UserID(r.UserID))})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (DestKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapNotifyDestSwap(ctx, store.RewrapNotifyDestSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), UserID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (DestKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapNotifyDestsLeft(ctx, string(wsp), keep)
}

// StagedKeys is the re-wrap job's source for staged notification destinations (notify_staged.dest_*, under the
// data key). They live minutes, but a rotation must not leave one under a retired key.
type StagedKeys struct{}

var _ rewrap.Source = StagedKeys{}

// Name implements rewrap.Source.
func (StagedKeys) Name() string { return "notify_staged.dest" }

// Purpose implements rewrap.Source.
func (StagedKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (StagedKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapNotifyStaged(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.UserID, Wrapped: keys.Wrapped{DEK: r.DestWdek, KeyRef: r.DestKref},
			AAD: stagedAAD(wsp, core.UserID(r.UserID), r.ID)})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (StagedKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapNotifyStagedSwap(ctx, store.RewrapNotifyStagedSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), UserID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (StagedKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapNotifyStagedLeft(ctx, string(wsp), keep)
}
