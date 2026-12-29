// Package store is a stub of the real store for the analyzer tests; it may import database/sql.
package store

import "database/sql"

var _ *sql.DB

type DBTX interface{}

type Queries struct{ db DBTX }

func New(db DBTX) *Queries { return &Queries{db: db} }

func (q *Queries) WithTx(tx DBTX) *Queries { return &Queries{db: tx} }

func (q *Queries) GetUser() error { return nil }

type Store struct{}

func (s *Store) WithWorkspace(wsp string, fn func(q *Queries) error) error { return fn(New(nil)) }
