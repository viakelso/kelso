// Package testkit may set up databases.
package testkit

import (
	_ "database/sql"

	"github.com/jackc/pgx/v5"
)

// DB hands out a connection, as the real testkit hands out pools.
type DB struct {
	Admin  *pgx.Conn
	AppDSN string
}

func NewDB() *DB { return &DB{Admin: &pgx.Conn{}} }
