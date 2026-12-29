// Package identitydb is a stub of the generated identity queries for the analyzer tests.
package identitydb

type DBTX interface{}

type Queries struct{ db DBTX }

func New(db DBTX) *Queries { return &Queries{db: db} }

func (q *Queries) WithTx(tx DBTX) *Queries { return &Queries{db: tx} }

func (q *Queries) GetAccount() error { return nil }
