package content

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// ValueKeys is the re-wrap job's source for withheld values (withheld_items.value_*, under the data key; ADR-0053).
// Shredded values hold no data key and are skipped. The associated data is the seal's own (valueAAD).
type ValueKeys struct{}

var _ rewrap.Source = ValueKeys{}

// Name implements rewrap.Source.
func (ValueKeys) Name() string { return "withheld_items.value" }

// Purpose implements rewrap.Source.
func (ValueKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (ValueKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapWithheldValues(ctx, string(wsp), keep, after, int32(min(limit, 1<<20))) //nolint:gosec // clamped
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.ValueWdek, KeyRef: r.ValueKref},
			AAD: valueAAD(wsp, r.ID, core.ConnectionID(r.ConnectionID), rowOwner(r), r.Path)})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (ValueKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapWithheldValueSwap(ctx, store.RewrapWithheldValueSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), ID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (ValueKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapWithheldValuesLeft(ctx, string(wsp), keep)
}
