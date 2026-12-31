package store

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// The roles a key can have (key_roles). A key has one of them for good. A broker's key may also be a pool's, in another
// workspace or as the pool that won when both registered at once, so the two are one role here.
const (
	KeyBroker      = "broker"
	KeyBrowserHost = "browser_host"
)

// KeyClaim is the role of a key, and the record it is the key of: the host's id for a browser host, the key id itself
// for a broker or a pool.
type KeyClaim struct {
	Role, Record string
}

// ClaimKeyIn claims key for role and record in q's transaction, unless it was claimed before, and returns the claim that
// holds. Whoever claims a key first has it: the caller goes on only if the claim is the one it asked for.
func ClaimKeyIn(ctx context.Context, q *identitydb.Queries, key, role, record string, now time.Time) (KeyClaim, error) {
	if err := q.KeyRoleClaim(ctx, key, role, record, now); err != nil {
		return KeyClaim{}, err
	}
	rows, err := q.KeyRoleOf(ctx, key)
	if err != nil {
		return KeyClaim{}, err
	}
	if len(rows) != 1 {
		return KeyClaim{}, errors.New("store: a key's claim is missing")
	}
	return KeyClaim{Role: rows[0].Role, Record: rows[0].RecordID}, nil
}

// ClaimKey is ClaimKeyIn in a transaction of its own. It commits before the caller writes its record: a claim whose
// record never comes keeps the key for the same role, which is where it was going.
func (i *Identity) ClaimKey(ctx context.Context, wsp ids.WorkspaceID, key, role, record string, now time.Time) (c KeyClaim, err error) {
	err = i.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
		c, err = ClaimKeyIn(ctx, q, key, role, record, now)
		return err
	})
	return c, err
}
