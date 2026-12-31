package storetest

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// BeforeStatements runs fn in a transaction of the workspace on dsn, and before(n) ahead of its n-th query, so that a
// test can place other commits between two reads.
func BeforeStatements(t testing.TB, dsn string, wsp ids.WorkspaceID, before func(n int), fn func(*store.Queries) error) error {
	t.Helper()
	ctx := context.Background()
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close(ctx) }()
	return pgx.BeginFunc(ctx, c, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, string(wsp)); err != nil {
			return err
		}
		return fn(store.New(&hookedTx{Tx: tx, before: before}))
	})
}

type hookedTx struct {
	pgx.Tx
	n      int
	before func(n int)
}

func (h *hookedTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	h.n++
	h.before(h.n)
	return h.Tx.Query(ctx, sql, args...)
}

func (h *hookedTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	h.n++
	h.before(h.n)
	return h.Tx.QueryRow(ctx, sql, args...)
}
