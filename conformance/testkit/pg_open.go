package testkit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"
)

// OpenDB is NewMigratedDB for a process that is not a test (the dev stack, conformance/cmd/kelso-dev): it creates a schema
// named after name on the Postgres at the admin DSN dsn, applies migrations, and returns the DB and a function that
// drops the schema and closes the pools.
func OpenDB(ctx context.Context, dsn, name string, migrations fs.FS) (*DB, func(), error) {
	if dsn == "" {
		return nil, nil, errors.New("testkit: no Postgres admin DSN")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	db, drop, err := migrateDB(ctx, dsn, schemaName(name), migrations)
	if err != nil {
		return nil, nil, fmt.Errorf("testkit: %w", err)
	}
	return db, func() { _ = drop() }, nil
}
