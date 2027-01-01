package migrations_test

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store"
)

// The update says of each login what it already reaches: one without a list goes on reaching connections added later, so called
// fixed it would promise its person a limit that isn't there. Afterwards the database keeps the word and the list together.
func TestExistingLoginsSayWhatTheyReach(t *testing.T) {
	const file = "0063_access_bundles.sql"
	before, only := upTo(t, file)
	db := testkit.NewMigratedDB(t, before)
	fx := team.New(t, db)
	wsp := fx.Workspace("home")
	user := fx.ManagedUser(wsp, "ann", "owner")
	id := func(c string) string { return "fam_" + strings.Repeat(c, 26) }
	for f, x := range map[string]string{"a": `{}`, "b": `{"connections": null, "ops": ["a.*"]}`, "c": `{"connections": ["con_x"]}`, "d": `{"connections": ["!none"]}`} {
		fx.Exec(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level, scopes, constraints)
			VALUES ($1, $2, $3, $3, 'standard', '{ops:read}', $4::jsonb)`, wsp, id(f), user, x)
	}
	if _, err := store.MigrateDSN(context.Background(), db.OwnerDSN, store.Options{}, only); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string]string{"a": "all", "b": "all", "c": "fixed", "d": "fixed"} {
		if got := fx.Scalar(`SELECT reach FROM token_families WHERE id = $1`, id(f)); got != want {
			t.Errorf("%s: %v, want %s", f, got, want)
		}
	}
	for _, change := range []string{`reach = 'all'`, `constraints = '{}'`, `constraints = '{"connections": null}'`} {
		if _, err := db.Admin.Exec(context.Background(), `UPDATE token_families SET `+change+` WHERE id = $1`, id("c")); err == nil {
			t.Errorf("%s of a login with a list was taken", change)
		}
	}
	if n := fx.Count(`SELECT count(*) FROM pg_class WHERE relname IN ('token_families', 'access_bundles', 'access_bundle_entries', 'agent_bundles')
		AND relnamespace = current_schema()::regnamespace AND relforcerowsecurity`); n != 4 {
		t.Errorf("%d of 4 tables force row-level security", n)
	}
}
