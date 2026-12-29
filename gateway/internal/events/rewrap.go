package events

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// SubscriptionKeys is the re-wrap job's source for subscriptions' data keys (subscriptions.key_*, under the
// event-queue key; ADR-0053). The queued events stay sealed under the same subscription key.
type SubscriptionKeys struct{}

var _ rewrap.Source = SubscriptionKeys{}

// Name implements rewrap.Source.
func (SubscriptionKeys) Name() string { return "subscriptions.key" }

// Purpose implements rewrap.Source.
func (SubscriptionKeys) Purpose() keywrap.Purpose { return keywrap.PurposeEventQueue }

// Scan implements rewrap.Source.
func (SubscriptionKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapSubscriptionKeys(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.KeyWdek, KeyRef: r.KeyKref},
			AAD: subKeyAAD(wsp, core.SubscriptionID(r.ID))})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (SubscriptionKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapSubscriptionKeySwap(ctx, store.RewrapSubscriptionKeySwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), ID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (SubscriptionKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapSubscriptionKeysLeft(ctx, string(wsp), keep)
}
