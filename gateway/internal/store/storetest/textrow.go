package storetest

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"viakelso.com/kelso/gateway/internal/store"
)

// TextRow supplies one query's text fields or error for service tests that need no database. Tests of SQL use Postgres.
type TextRow struct {
	Values []string
	Err    error
}

// Queries accepts QueryRow only; an unexpected statement fails the test's service call.
func (r *TextRow) Queries() *store.Queries { return store.New(r) }

func (*TextRow) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	return pgconn.CommandTag{}, errors.New("unexpected Exec")
}
func (*TextRow) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected Query")
}
func (r *TextRow) QueryRow(context.Context, string, ...any) pgx.Row { return r }
func (r *TextRow) Scan(dest ...any) error {
	if r.Err != nil {
		return r.Err
	}
	if len(dest) != len(r.Values) {
		return errors.New("unexpected row length")
	}
	for i, d := range dest {
		p, ok := d.(*string)
		if !ok {
			return fmt.Errorf("unexpected destination %T", d)
		}
		*p = r.Values[i]
	}
	return nil
}
