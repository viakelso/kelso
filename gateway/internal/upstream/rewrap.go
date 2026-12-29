package upstream

import (
	"context"
	"encoding/hex"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// The re-wrap job's sources for the data keys this package seals (ADR-0053), all under the data KEK purpose with the
// seals' own associated data: a provider's client secret, a link's refresh token, a pending sign-in's PKCE verifier
// and a session's ID token. The last two live minutes to days, but a rotation must not leave one under a retired key.
var (
	_ rewrap.Source = SecretKeys{}
	_ rewrap.Source = EventSecretKeys{}
	_ rewrap.Source = RefreshKeys{}
	_ rewrap.Source = RequestKeys{}
	_ rewrap.Source = SessionKeys{}
)

// clampLimit bounds a scan's limit to the int32 the query takes.
func clampLimit(limit int) int32 { return int32(min(limit, 1<<20)) } //nolint:gosec // clamped

// SecretKeys is the source for identity_providers.secret.
type SecretKeys struct{}

// Name implements rewrap.Source.
func (SecretKeys) Name() string { return "identity_providers.secret" }

// Purpose implements rewrap.Source.
func (SecretKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (SecretKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapIdPSecrets(ctx, string(wsp), keep, after, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.Wdek, KeyRef: r.Kref},
			AAD: secretAAD(wsp, core.IdentityProviderID(r.ID))})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (SecretKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapIdPSecretSwap(ctx, store.RewrapIdPSecretSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), ID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (SecretKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapIdPSecretsLeft(ctx, string(wsp), keep)
}

// EventSecretKeys is the source for identity_providers.events_secret.
type EventSecretKeys struct{}

// Name implements rewrap.Source.
func (EventSecretKeys) Name() string { return "identity_providers.events_secret" }

// Purpose implements rewrap.Source.
func (EventSecretKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (EventSecretKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapIdPEventSecrets(ctx, string(wsp), keep, after, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.Wdek, KeyRef: r.Kref},
			AAD: eventsSecretAAD(wsp, core.IdentityProviderID(r.ID))})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (EventSecretKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapIdPEventSecretSwap(ctx, store.RewrapIdPEventSecretSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), ID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (EventSecretKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapIdPEventSecretsLeft(ctx, string(wsp), keep)
}

// RefreshKeys is the source for oidc_links.idp_refresh_token.
type RefreshKeys struct{}

// Name implements rewrap.Source.
func (RefreshKeys) Name() string { return "oidc_links.idp_refresh_token" }

// Purpose implements rewrap.Source.
func (RefreshKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (RefreshKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapLinkRefreshTokens(ctx, string(wsp), keep, after, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.Wdek, KeyRef: r.Kref}, AAD: refreshAAD(wsp, r.ID)})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (RefreshKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapLinkRefreshTokenSwap(ctx, store.RewrapLinkRefreshTokenSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), ID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (RefreshKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapLinkRefreshTokensLeft(ctx, string(wsp), keep)
}

// RequestKeys is the source for upstream_requests.pkce; an item's ID is the state hash in hex.
type RequestKeys struct{}

// Name implements rewrap.Source.
func (RequestKeys) Name() string { return "upstream_requests.pkce" }

// Purpose implements rewrap.Source.
func (RequestKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (RequestKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapUpstreamRequests(ctx, string(wsp), keep, after, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		h, err := hex.DecodeString(r.ID)
		if err != nil {
			return nil, err
		}
		out = append(out, rewrap.Item{ID: r.ID, Wrapped: keys.Wrapped{DEK: r.PkceWdek, KeyRef: r.PkceKref}, AAD: pkceAAD(wsp, h)})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (RequestKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapUpstreamRequestSwap(ctx, store.RewrapUpstreamRequestSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), ID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (RequestKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapUpstreamRequestsLeft(ctx, string(wsp), keep)
}

// SessionKeys is the source for upstream_sessions.id_token.
type SessionKeys struct{}

// Name implements rewrap.Source.
func (SessionKeys) Name() string { return "upstream_sessions.id_token" }

// Purpose implements rewrap.Source.
func (SessionKeys) Purpose() keywrap.Purpose { return keywrap.PurposeData }

// Scan implements rewrap.Source.
func (SessionKeys) Scan(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep, after string, limit int, _ time.Time) ([]rewrap.Item, error) {
	rows, err := q.RewrapUpstreamSessions(ctx, string(wsp), keep, after, clampLimit(limit))
	if err != nil {
		return nil, err
	}
	out := make([]rewrap.Item, 0, len(rows))
	for _, r := range rows {
		out = append(out, rewrap.Item{ID: r.SessionID, Wrapped: keys.Wrapped{DEK: r.IDTokenWdek, KeyRef: r.IDTokenKref},
			AAD: idTokenAAD(wsp, r.SessionID)})
	}
	return out, nil
}

// Swap implements rewrap.Source.
func (SessionKeys) Swap(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, it rewrap.Item, to keys.Wrapped) (bool, error) {
	n, err := q.RewrapUpstreamSessionSwap(ctx, store.RewrapUpstreamSessionSwapParams{Wdek: to.DEK, Kref: to.KeyRef,
		WorkspaceID: string(wsp), SessionID: it.ID, OldKref: it.Wrapped.KeyRef, OldWdek: it.Wrapped.DEK})
	return n == 1, err
}

// Left implements rewrap.Source.
func (SessionKeys) Left(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, keep string, _ time.Time) (int64, error) {
	return q.RewrapUpstreamSessionsLeft(ctx, string(wsp), keep)
}
