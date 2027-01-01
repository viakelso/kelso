package store

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// ConnectAccountHash matches staged sign-ins to a disconnected account without publishing their private identity.
// The owner is compared separately: one person's disconnect never cancels another person's session.
func ConnectAccountHash(connector, host, id string) []byte {
	b, _ := json.Marshal([]string{connector, host, id})
	h := sha256.Sum256(b)
	return h[:]
}

// EndConnectSessionsForUser runs in the leave transaction, before destruction is ordered.
func EndConnectSessionsForUser(ctx context.Context, q *Queries, wsp ids.WorkspaceID, user ids.UserID, now time.Time) error {
	cons, err := q.ConnectionsOwnedBy(ctx, string(wsp), string(user))
	if err != nil {
		return err
	}
	ids := make([]string, 0, len(cons))
	for _, c := range cons {
		ids = append(ids, c.ID)
	}
	if _, err = q.ConnectionLockAll(ctx, string(wsp), ids); err != nil {
		return err
	}
	_, err = q.ConnectSessionsEnd(ctx, ConnectSessionsEndParams{WorkspaceID: string(wsp), UserID: string(user), Now: &now})
	return err
}

// EndConnectSessionsForConnection records session endings and drops with the first disconnect.
// A repeat leaves newer sessions alone. AccountHost is the connector's normalized host from its existing record.
func EndConnectSessionsForConnection(ctx context.Context, q *Queries, c Connection, host string, now time.Time) error {
	owner, account := "", ""
	if c.OwnerUserID != nil {
		owner = *c.OwnerUserID
	}
	if c.AccountID != nil {
		account = *c.AccountID
	}
	var hash []byte
	if account != "" {
		hash = ConnectAccountHash(c.Connector, host, account)
	}
	_, err := q.ConnectSessionsEnd(ctx, ConnectSessionsEndParams{WorkspaceID: c.WorkspaceID, ConnectionID: c.ID, AccountOwner: owner, AccountHash: hash, Now: &now})
	return err
}
