package storetest

import "github.com/jackc/pgx/v5/pgconn"

// PostgresError is the error of a statement that Postgres ended with an SQLSTATE.
func PostgresError(sqlstate string) error { return &pgconn.PgError{Code: sqlstate} }
