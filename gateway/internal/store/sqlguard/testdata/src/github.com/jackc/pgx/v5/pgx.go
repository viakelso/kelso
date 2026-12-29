// Package pgx is a stub for the analyzer tests.
package pgx

type Conn struct{}

func (c *Conn) Exec(sql string) error { return nil }
