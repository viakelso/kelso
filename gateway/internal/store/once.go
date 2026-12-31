package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Once is WithWorkspace for a single statement that returns no rows. The workspace setting and the statement go to the
// database together and are one transaction there, committed when fn's query returns nil: one round trip instead of four.
//
// So the database has everything it needs to commit, also when the caller stops waiting. It gets the time ctx leaves as the
// statement's limit: a statement that is still waiting then never commits. One that has run may, a little later.
func (s *Store) Once(ctx context.Context, wsp ids.WorkspaceID, fn func(q *Queries) error) error {
	if ids.Check(ids.PrefixWorkspace, string(wsp)) != nil {
		return ErrBadWorkspace
	}
	if Joined(ctx) {
		return s.WithWorkspace(ctx, wsp, fn)
	}
	c, done, err := s.pool.acquire(ctx, string(wsp))
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer done()
	return fn(New(&once{c: c, wsp: string(wsp)}))
}

var errOnce = errors.New("store: Once takes one statement without rows")

// once sends the only statement it is given in a batch, which Postgres runs as one transaction.
type once struct {
	c    *pgxpool.Conn
	wsp  string
	used bool
}

func (o *once) Exec(ctx context.Context, sql string, args ...any) (tag pgconn.CommandTag, err error) {
	if o.used {
		return tag, errOnce
	}
	o.used = true
	b := &pgx.Batch{}
	b.Queue(`SELECT set_config('kelso.workspace', $1, true)`, o.wsp)
	if end, ok := ctx.Deadline(); ok {
		limit := max(time.Until(end), time.Millisecond)
		b.Queue(`SELECT set_config('statement_timeout', $1, true)`, strconv.FormatInt(limit.Milliseconds(), 10))
	}
	b.Queue(sql, args...)
	res := o.c.SendBatch(ctx, b)
	for range b.Len() {
		if tag, err = res.Exec(); err != nil {
			break
		}
	}
	if cerr := res.Close(); err == nil && cerr != nil { // the commit's answer
		err = cerr
	}
	if err != nil {
		return pgconn.CommandTag{}, fmt.Errorf("store: statement: %w", redact(err))
	}
	return tag, nil
}

func (o *once) Query(context.Context, string, ...any) (pgx.Rows, error) { return nil, errOnce }

func (o *once) QueryRow(context.Context, string, ...any) pgx.Row { return onceRow{} }

type onceRow struct{}

func (onceRow) Scan(...any) error { return errOnce }
