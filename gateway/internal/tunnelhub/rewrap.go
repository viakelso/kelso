package tunnelhub

import (
	"context"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// CAKeys is the re-wrap job's source for the workspace's broker CA key (broker_cas.key_*, under the data key;
// ADR-0053). A workspace has one CA, so the row's ID is fixed. A gateway that already opened the CA keeps it in memory;
// the rewrap changes only how it is stored.
type CAKeys struct{}

var _ rewrap.Source = CAKeys{}

const caRow = "ca"

// Name implements rewrap.Source.
func (CAKeys) Name() string { return "broker_cas.key" }

// Purpose implements rewrap.Source.
func (CAKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (CAKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, _ int, _ time.Time) ([]rewrap.Item, error) {
	if after != "" {
		return nil, nil
	}
	rows, err := q.RewrapBrokerCAs(ctx, string(wsp), keep)
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: caRow, Wrapped: keys.Wrapped{DEK: r.KeyWdek, KeyRef: r.KeyKref}, AAD: caAAD(wsp)})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (CAKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapBrokerCASwap(ctx, store.RewrapBrokerCASwapParams{Wdek: to.DEK, Kref: to.KeyRef, WorkspaceID: string(wsp),
		OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (CAKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapBrokerCAsLeft(ctx, string(wsp), keep)
}
