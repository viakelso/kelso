package store

import "context"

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
