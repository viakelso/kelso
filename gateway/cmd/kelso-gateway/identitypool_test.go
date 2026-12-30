package main

import (
	"context"
	"net/url"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// loginOf returns the role a DSN logs in as.
func loginOf(t *testing.T, dsn string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil || u.User == nil {
		t.Fatalf("dsn without a user: %v", err)
	}
	return u.User.Username()
}

// Serve wires two separate database logins (29 The identity schema): it wires two pools, and the logins it wires can't
// read the other side, read back from the catalog for the roles the two URLs log in as. The gateway refuses to start
// with the URLs swapped or with one login a member of the other's role.
func TestIdentityPoolWiring(t *testing.T) {
	db := testkit.NewMigratedDB(t, migrations.FS)
	fx := team.New(t, db)
	ctx := context.Background()

	st, idn, err := openPools(ctx, db.AppDSN, db.IdentityDSN)
	if err != nil {
		t.Fatalf("the two logins: %v", err)
	}
	st.Close()
	idn.Close()

	app, identity := loginOf(t, db.AppDSN), loginOf(t, db.IdentityDSN)
	privileged := `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind IN ('r', 'v', 'm', 'S')
		  AND (has_table_privilege($2, c.oid, 'SELECT') OR has_table_privilege($2, c.oid, 'INSERT')
		    OR has_table_privilege($2, c.oid, 'UPDATE') OR has_table_privilege($2, c.oid, 'DELETE'))`
	if n := fx.Count(privileged, db.Schema, identity); n != 0 {
		t.Errorf("the identity login %s reaches %d workspace relations", identity, n)
	}
	if n := fx.Count(privileged, db.IdentitySchema, app); n != 0 {
		t.Errorf("the app login %s reaches %d identity relations", app, n)
	}
	if n := fx.Count(`SELECT count(*) WHERE has_schema_privilege($1, $2, 'USAGE')`, app, db.IdentitySchema); n != 0 {
		t.Errorf("the app login %s has USAGE on the identity schema", app)
	}
	if n := fx.Count(privileged, db.IdentitySchema, identity); n == 0 {
		t.Errorf("the identity login %s reaches no identity table", identity)
	}

	if _, _, err := openPools(ctx, db.IdentityDSN, db.AppDSN); err == nil {
		t.Fatal("the gateway opened its pools with the two URLs swapped")
	}
	if _, _, err := openPools(ctx, db.AppDSN, db.AppDSN); err == nil {
		t.Fatal("the gateway opened its identity pool as the app login")
	}
	// One login a member of the other's role: refused whichever way round. kelso_app is shared by every test schema,
	// so the app-side login here is a throwaway member of it, not kelso_app itself.
	other := db.Schema + "_app"
	fx.Exec(`CREATE ROLE "` + other + `" LOGIN PASSWORD 'test-only' IN ROLE kelso_app`)
	t.Cleanup(func() { fx.Exec(`DROP ROLE "` + other + `"`) })
	u, err := url.Parse(db.AppDSN)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(other, "test-only")
	if st, idn, err := openPools(ctx, u.String(), db.IdentityDSN); err != nil {
		t.Fatalf("a member of kelso_app as the app login: %v", err)
	} else {
		st.Close()
		idn.Close()
	}
	fx.Exec(`GRANT "` + db.IdentityRole + `" TO "` + other + `"`)
	if _, _, err := openPools(ctx, u.String(), db.IdentityDSN); err == nil {
		t.Error("the gateway started with the app login a member of the identity role")
	}
	fx.Exec(`REVOKE "` + db.IdentityRole + `" FROM "` + other + `"`)
	fx.Exec(`GRANT kelso_app TO "` + identity + `"`)
	_, _, err = openPools(ctx, db.AppDSN, db.IdentityDSN)
	fx.Exec(`REVOKE kelso_app FROM "` + identity + `"`)
	if err == nil {
		t.Error("the gateway started with the identity login a member of kelso_app")
	}
}
