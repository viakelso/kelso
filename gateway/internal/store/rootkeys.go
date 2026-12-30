package store

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// RootKeyUse is how many of one workspace's stored keys are wrapped under one root key version (ADR-0046). RootRef
// is the stored JSON reference, as workspace_key_material keeps it. Destroyed keys, which hold nothing, don't count.
type RootKeyUse struct {
	Workspace string
	RootRef   string
	Keys      int64
}

// RootKeyUsage reports, for every workspace, the root key versions its stored keys are wrapped under: what keys
// rotate-root rewraps and keys prune-root checks before it retires a version. It is the only read across workspaces,
// through kelso_root_key_usage(), which returns counts and references, never a key. Its short
// transaction briefly locks workspace_key_material: run it with the gateway stopped (offline host commands).
func (s *Store) RootKeyUsage(ctx context.Context) ([]RootKeyUse, error) {
	var out []RootKeyUse
	tx, done, err := s.pool.begin(ctx, "")
	if err != nil {
		return nil, fmt.Errorf("store: root key usage: %w", err)
	}
	defer done()
	err = finish(ctx, tx, "root key usage", func() error {
		rows, err := tx.Query(ctx, `SELECT workspace_id, root_ref, wrapped_keys FROM kelso_root_key_usage()`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (RootKeyUse, error) {
			var u RootKeyUse
			err := r.Scan(&u.Workspace, &u.RootRef, &u.Keys)
			return u, err
		})
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("store: root key usage: %w", redact(err))
	}
	return out, nil
}
