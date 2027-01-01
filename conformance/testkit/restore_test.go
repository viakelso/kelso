package testkit

import "testing"

// A physical test restore must roll back both sides and their history function, without replacing the live pool objects.
func TestSnapshotRestoresBothSchemasAndFunctions(t *testing.T) {
	db := NewDB(t, identityMigration(t))
	ctx := t.Context()
	for _, q := range []string{
		`INSERT INTO things VALUES ('before')`,
		`INSERT INTO ` + IdentitySchemaOf(db.Schema) + `.accounts VALUES ('before')`,
		`CREATE FUNCTION history() RETURNS text LANGUAGE sql AS $$ SELECT 'before'::text $$`,
	} {
		if _, err := db.Admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	restore := SnapshotDatabase(t, db)
	for _, q := range []string{
		`UPDATE things SET v='after'`,
		`UPDATE ` + IdentitySchemaOf(db.Schema) + `.accounts SET v='after'`,
		`CREATE OR REPLACE FUNCTION history() RETURNS text LANGUAGE sql AS $$ SELECT 'after'::text $$`,
	} {
		if _, err := db.Admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	restore()
	for _, q := range []string{`SELECT v FROM things`, `SELECT v FROM ` + IdentitySchemaOf(db.Schema) + `.accounts`, `SELECT history()`} {
		var got string
		if err := db.Admin.QueryRow(ctx, q).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != "before" {
			t.Fatal("the database copy did not restore both sides and their function")
		}
	}
}
