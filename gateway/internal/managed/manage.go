package managed

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/tokens"
)

var _ tokens.ManagingApps = (*Registry)(nil)

// VerifyManaging implements tokens.ManagingApps.
func (r *Registry) VerifyManaging(ctx context.Context, issuer, assertionType, assertion string) (tokens.ManagingClient, error) {
	s, err := r.VerifyClient(ctx, SetManage, issuer, assertionType, assertion)
	if err != nil {
		return tokens.ManagingClient{}, err
	}
	return tokens.ManagingClient{App: s.App, Kid: s.Kid, Issue: func(ctx context.Context, jkt string) (string, error) {
		return r.issue(ctx, s, jkt)
	}}, nil
}

// issue uses s up also when the app gets no token.
func (r *Registry) issue(ctx context.Context, s Signed, jkt string) (history string, err error) {
	var refused error
	if err := r.spend(ctx, func(q *identitydb.Queries) (_ *core.AuditEntry, err error) {
		if history, refused, err = standing(ctx, q, s.App, s.Kid); err != nil || refused != nil {
			return nil, err
		}
		return &core.AuditEntry{Event: EventTokenIssued, Fields: map[string]any{"app": string(s.App), "kid": s.Kid, "jkt": jkt,
			"via": "app"}}, nil
	}, s); err != nil {
		return "", err
	}
	return history, refused
}

// standing says why the app can't manage with that key now, nil if it can.
func standing(ctx context.Context, q *identitydb.Queries, app core.AppID, kid string) (history string, refused, err error) {
	s, err := q.GetManagingAppStanding(ctx, kid, string(app))
	switch {
	case store.IsNotFound(err):
		return "", kelso.New(problem.Unauthenticated, ""), nil
	case err != nil:
		return "", nil, err
	case s.Status != "active":
		return "", kelso.New(problem.AppStopped, ""), nil
	}
	return s.History, nil, nil
}

// MayManage implements tokens.ManagingApps.
func (r *Registry) MayManage(ctx context.Context, app core.AppID, kid string, issued time.Time) error {
	var refused error
	if err := r.cfg.Identity.WithManagingApp(ctx, string(app), func(q *identitydb.Queries) (err error) {
		_, refused, err = standing(ctx, q, app, kid)
		if err != nil || refused != nil {
			return err
		}
		cutoff, err := q.GetManagedRestoreCutoff(ctx)
		if err == nil && !tokens.IssuedAfterRestore(issued, cutoff) {
			refused = kelso.New(problem.Unauthenticated, "")
		}
		return err
	}); err != nil {
		return core.CheckUnavailable(err)
	}
	return refused
}

// OwnKeys are the keys of the calling app, retired ones too.
func (r *Registry) OwnKeys(ctx context.Context, by core.ManagingCaller) (keys []Key, err error) {
	err = r.txIn(ctx, r.lineOf(by.App), func(q *identitydb.Queries, _ time.Time) (*core.AuditEntry, error) {
		keys, err = keysOf(ctx, q, string(by.App))
		return nil, err
	})
	return keys, err
}

// RetireOwnKey ends a key of the calling app for good, also the last one of a set or the one it calls with.
func (r *Registry) RetireOwnKey(ctx context.Context, by core.ManagingCaller, kid string) (Key, error) {
	a, err := r.retire(ctx, r.lineOf(by.App), by.App, kid, map[string]any{"via": "app", "with_kid": by.Kid})
	if err != nil {
		return Key{}, err
	}
	return a.Keys[slices.IndexFunc(a.Keys, func(k Key) bool { return k.Kid == kid })], nil
}
