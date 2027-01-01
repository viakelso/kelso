package migrations_test

import (
	"context"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// upTo are the migrations before file, and file alone.
func upTo(t *testing.T, file string) (before, only fstest.MapFS) {
	t.Helper()
	before, only = fstest.MapFS{}, fstest.MapFS{}
	names, err := fs.Glob(migrations.FS, "*.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range names {
		b, err := fs.ReadFile(migrations.FS, n)
		if err != nil {
			t.Fatal(err)
		}
		if n < file {
			before[n] = &fstest.MapFile{Data: b}
		}
		if n == file {
			only[n] = &fstest.MapFile{Data: b}
		}
	}
	return before, only
}

// TestTokenConnectionsBecomeIDs: a login's names become the ids of the connections that have them. A name no connection has
// is dropped, and a list with nothing left allows nothing: missing or empty it would allow everything. The update names
// the logins that lost something and can still be used.
func TestTokenConnectionsBecomeIDs(t *testing.T) {
	const file = "0049_token_connections_by_id.sql"
	before, only := upTo(t, file)
	db := testkit.NewMigratedDB(t, before)
	fx := team.New(t, db)
	wsp, other := fx.Workspace("home"), fx.Workspace("other")
	id := func(prefix, c string) string { return prefix + strings.Repeat(c, 26) }
	con := func(w, id, label, status string) {
		fx.Exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, 'g') ON CONFLICT DO NOTHING`, w, "bgr_"+strings.Repeat("a", 26))
		fx.Exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
			VALUES ($1, $2, $3, 'github', 1, $4, $5, 'tunnel')`, w, id, label, "bgr_"+strings.Repeat("a", 26), status)
	}
	work, mail, gone, foreign := id("con_", "a"), id("con_", "b"), id("con_", "c"), id("con_", "d")
	con(wsp, work, "work", "active")
	con(wsp, mail, "mail", "disabled")
	con(wsp, gone, "retired", "removed")
	con(other, foreign, "elsewhere", "active")
	user := fx.ManagedUser(wsp, "ann", "owner")
	bot := id("agt_", "a")
	fx.Exec(`INSERT INTO agents (workspace_id, id, parent_id, owner_user_id, name, jkt) VALUES ($1, $2, $3, $3, 'night-bot', 'x')`, wsp, bot, user)
	type family struct {
		cons, want string
		revoked    bool
		note       string
	}
	fams := map[string]family{
		id("fam_", "a"): {`{}`, ``, false, ""},
		id("fam_", "b"): {`{"connections": null, "ops": ["a.*"]}`, `null`, false, ""},
		id("fam_", "c"): {`{"connections": ["mail", "work", "` + work + `"], "ops": ["a.*"]}`, `["` + work + `", "` + mail + `"]`, false, ""},
		id("fam_", "d"): {`{"connections": ["former", "work"]}`, `["` + work + `"]`, false, "dropped 1 of 2 connection names"},
		id("fam_", "e"): {`{"connections": ["elsewhere", "former"]}`, `["!none"]`, false, "it reaches no connection now"},
		id("fam_", "f"): {`{"connections": ["former"]}`, `["!none"]`, true, ""},
		id("fam_", "g"): {`{"connections": ["` + gone + `"]}`, `["` + gone + `"]`, false, ""},
		id("fam_", "i"): {`{"connections": ["retired", "mail"]}`, `["` + mail + `"]`, false, "dropped 1 of 2 connection names"},
		id("fam_", "h"): {`{"connections": ["!none"]}`, `["!none"]`, false, ""},
	}
	for f, x := range fams {
		fx.Exec(`INSERT INTO token_families (workspace_id, id, principal_id, root_principal_id, level, scopes, constraints, revoked_at)
			VALUES ($1, $2, $3, $4, 'standard', '{ops:read}', $5::jsonb, CASE WHEN $6 THEN now() END)`, wsp, f, bot, user, x.cons, x.revoked)
	}

	res, err := store.MigrateDSN(context.Background(), db.OwnerDSN, store.Options{}, only)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Applied) != 1 || res.Applied[0].Name != file {
		t.Fatalf("applied %+v", res.Applied)
	}
	notes := 0
	for f, x := range fams {
		if got := fx.Scalar(`SELECT coalesce((constraints->'connections')::text, '') FROM token_families WHERE id = $1`, f); got != x.want {
			t.Errorf("%s: %s became %v, want %s", f, x.cons, got, x.want)
		}
		if x.note == "" {
			continue
		}
		notes++
		if !strings.Contains(strings.Join(res.Notes, "\n"), "login "+f+" of "+bot+" (night-bot): dropped ") || !strings.Contains(strings.Join(res.Notes, "\n"), x.note) {
			t.Errorf("%s: not named, or not %q: %q", f, x.note, res.Notes)
		}
	}
	if len(res.Notes) != notes {
		t.Errorf("%d notes, want %d: %q", len(res.Notes), notes, res.Notes)
	}
	if n := fx.Count(`SELECT count(*) FROM token_families WHERE constraints->'ops' = '["a.*"]'`); n != 2 {
		t.Error("another limit was lost")
	}
	if n := fx.Count(`SELECT count(*) FROM pg_class WHERE relname IN ('connections', 'token_families', 'agents', 'devices', 'watches')
		AND relnamespace = current_schema()::regnamespace AND NOT relforcerowsecurity`); n != 0 {
		t.Errorf("%d tables are left without forced row-level security", n)
	}
}
