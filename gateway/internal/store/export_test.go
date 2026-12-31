package store

import (
	"context"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Unscoped returns queries on the pool without WithWorkspace: what code that bypassed WithWorkspace would see. Tests only.
func (s *Store) Unscoped() *Queries { return New(s.pool.p) }

// HoldConns takes n connections from the pool past the turns, so that whoever has a turn waits for a connection. Tests
// only.
func (s *Store) HoldConns(ctx context.Context, n int) (release func(), err error) {
	var held []func()
	release = func() {
		for _, r := range held {
			r()
		}
	}
	for range n {
		c, err := s.pool.p.Acquire(ctx)
		if err != nil {
			release()
			return nil, err
		}
		held = append(held, c.Release)
	}
	return release, nil
}

// IdleLimit is how long the database keeps a transaction of the pool that nobody continues. Tests only.
func (s *Store) IdleLimit(ctx context.Context) (string, error)    { return idleLimit(ctx, s.pool.p) }
func (i *Identity) IdleLimit(ctx context.Context) (string, error) { return idleLimit(ctx, i.pool.p) }

func idleLimit(ctx context.Context, p *pgxpool.Pool) (v string, err error) {
	err = p.QueryRow(ctx, `SELECT current_setting('idle_in_transaction_session_timeout')`).Scan(&v)
	return v, err
}
