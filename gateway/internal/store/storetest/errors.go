package storetest

import (
	"errors"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// PostgresError is the error of a statement that Postgres ended with an SQLSTATE.
func PostgresError(sqlstate string) error { return &pgconn.PgError{Code: sqlstate} }

// Guarded says that a trigger refused the statement for the reason that begins so, and not a grant, a key or a mistake
// in the statement.
func Guarded(err error, reason string) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23514" && strings.HasPrefix(pg.Message, reason)
}
