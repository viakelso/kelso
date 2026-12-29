package testkit

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"time"
)

// OpenDB is NewDB for a process that is not a test (the dev stack, conformance/cmd/kelso-dev): it creates a schema
// named after name on the Postgres at the admin DSN dsn, applies migrations, and returns the DB and a function that
// drops the schema and closes the pools.
func OpenDB(ctx context.Context, dsn, name string, migrations fs.FS) (*DB, func(), error) {
	if dsn == "" {
		return nil, nil, errors.New("testkit: no Postgres admin DSN")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	schema := schemaName(name)
	admin, err := pool(ctx, dsn, schema)
	if err != nil {
		return nil, nil, fmt.Errorf("testkit: connect admin: %w", err)
	}
	drop := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		dropSchemas(ctx, admin, schema)
		admin.Close()
	}
	if err := createSchema(ctx, admin, schema); err != nil {
		dropSchemas(ctx, admin, schema)
		admin.Close()
		return nil, nil, fmt.Errorf("testkit: create schema: %w", err)
	}
	if err := Migrate(ctx, admin, migrations); err != nil {
		drop()
		return nil, nil, fmt.Errorf("testkit: migrate: %w", err)
	}
	appDSN, err := withUser(dsn, AppRole, appPassword)
	if err != nil {
		drop()
		return nil, nil, err
	}
	app, err := pool(ctx, appDSN, schema)
	if err != nil {
		drop()
		return nil, nil, fmt.Errorf("testkit: connect as %s: %w", AppRole, err)
	}
	closeAll := func() { app.Close(); drop() }
	return newDB(dsn, schema, admin, app, appDSN), closeAll, nil
}
