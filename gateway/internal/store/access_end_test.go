package store_test

import (
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// The update to 0035 ends no access that could still be used or renewed under the old rule, however long ago its last use
// was: it has seven days, or until its chosen end. One of which nothing lived stays ended, even with a use of late, and with
// it all that was exchanged from it or lent.
func TestTheUpdateEndsNoLivingAccess(t *testing.T) {
	ctx := t.Context()
	db, owner := databaseBefore(t, "0035")
	const wsp = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, 'w', 'w')`, wsp)
	day := 24 * time.Hour
	type family struct {
		id, parent, holder string
		expires, ceiling   time.Duration // from now; no ceiling: 0
		used               time.Duration // ago
		bearer, session    bool
		revoked            bool
		reason             string        // after the update, "": lives
		ends               time.Duration // from now, of one that lives
	}
	families := []family{
		{id: "idle", expires: 2 * day, used: 60 * day, ends: 7 * day},
		{id: "in_use", expires: 29 * day, used: time.Hour, ends: 31*day - time.Hour},
		{id: "chosen", expires: 2 * day, ceiling: 3 * day, used: 60 * day, ends: 3 * day},
		{id: "over", expires: -day, used: 2 * day, reason: "authorization_inactive"},
		{id: "past", expires: day, ceiling: -time.Hour, used: day, reason: "authorization_expired"},
		{id: "revoked", expires: day, used: day, revoked: true, reason: "signed out"},
		// Its device renewed only the token it exchanged.
		{id: "first", expires: -10 * day, used: 40 * day, ends: 7 * day},
		{id: "exchanged", parent: "first", expires: 5 * day, ends: 30 * day},
		// An agent needed the sign-in that lent it.
		{id: "lender", holder: "dev_b", expires: -day, used: 40 * day, reason: "authorization_inactive"},
		{id: "lent", parent: "lender", holder: "agt_b", expires: 5 * day, reason: "authorization_inactive"},
		{id: "deeper", parent: "lent", holder: "agt_c", expires: 5 * day, reason: "authorization_inactive"},
		{id: "bearer", expires: 20 * time.Hour, used: day, bearer: true, ends: 24 * time.Hour},
		{id: "session", expires: -time.Hour, ceiling: -time.Hour, session: true, ends: -time.Hour},
	}
	for _, f := range families {
		var parent, ceiling, jkt any
		if f.parent != "" {
			parent = "fam_" + f.parent
		}
		if f.ceiling != 0 {
			ceiling = f.ceiling.Seconds()
		}
		if !f.bearer {
			jkt = "key"
		}
		if f.holder == "" {
			f.holder = "dev_a"
		}
		exec(`INSERT INTO token_families (workspace_id, id, principal_id, parent_family_id, root_principal_id, level, depth, dpop_jkt,
				refreshable, created_at, expires_at, not_after)
			VALUES ($1, $2, $3, $4, 'usr_a', 'standard', 0, $5, $6, clock_timestamp() - interval '90 days',
				clock_timestamp() + make_interval(secs => $7), clock_timestamp() + make_interval(secs => $8))`,
			wsp, "fam_"+f.id, f.holder, parent, jkt, !f.session, f.expires.Seconds(), ceiling)
		if f.parent == "" && !f.session {
			exec(`UPDATE token_families SET last_used_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, "fam_"+f.id, f.used.Seconds())
		}
		if f.revoked {
			exec(`UPDATE token_families SET revoked_at = now(), revoked_reason = 'signed out' WHERE id = $1`, "fam_"+f.id)
		}
		if f.session {
			continue
		}
		exec(`INSERT INTO refresh_tokens (workspace_id, id, family_id, secret_hash, expires_at) VALUES ($1, $2, $3, '\x00', now())`,
			wsp, "rt_"+f.id, "fam_"+f.id)
		if f.expires > 0 { // else it was removed
			exec(`INSERT INTO `+db.IdentitySchema+`.credential_locators (kind, public_id, workspace_id, expires_at)
				VALUES ('refresh_token', $1, $2, clock_timestamp() + make_interval(secs => $3))`, "rt_"+f.id, wsp, f.expires.Seconds())
		}
	}
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	for _, f := range families {
		var reason *string
		var ends float64
		var lasts bool
		if err := db.Admin.QueryRow(ctx, `SELECT revoked_reason, extract(epoch FROM kelso_family_end(f, w) - clock_timestamp())::float8,
				EXISTS (SELECT 1 FROM `+db.IdentitySchema+`.credential_locators WHERE public_id = $2 AND expires_at IS NULL)
			FROM token_families f JOIN workspaces w USING (workspace_id) WHERE id = $1`, "fam_"+f.id, "rt_"+f.id).Scan(&reason, &ends, &lasts); err != nil {
			t.Fatal(err)
		}
		switch got := time.Duration(ends * float64(time.Second)); {
		case (reason != nil) != (f.reason != "") || reason != nil && *reason != f.reason:
			t.Errorf("%s: ended with %v, want %q", f.id, reason, f.reason)
		case f.reason == "" && (got-f.ends).Abs() > time.Minute:
			t.Errorf("%s: ends in %s, want %s", f.id, got, f.ends)
		// A client that comes back finds its workspace as long as its token is good.
		case lasts != (f.reason == "" && !f.bearer && !f.session):
			t.Errorf("%s: its refresh token is found for good: %v", f.id, lasts)
		}
	}

	// Without a limit an access never ends, also one that had its days from the update.
	exec(`UPDATE workspaces SET access_idle_default_s = NULL`)
	var never bool
	if err := db.Admin.QueryRow(ctx, `SELECT bool_and(not_before IS NOT NULL AND kelso_family_end(f, w) = 'infinity')
		FROM token_families f JOIN workspaces w USING (workspace_id) WHERE id IN ('fam_idle', 'fam_in_use')`).Scan(&never); err != nil || !never {
		t.Errorf("without a limit: ends all the same (%v)", err)
	}
}

// databaseBefore is a database as a gateway from before the migration first left it, and its owner, who updates it.
func databaseBefore(t *testing.T, first string) (*testkit.DB, *pgxpool.Pool) {
	t.Helper()
	db := emptyDB(t)
	before := fstest.MapFS{}
	if err := fs.WalkDir(migrations.FS, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || name >= first {
			return err
		}
		b, err := fs.ReadFile(migrations.FS, name)
		before[name] = &fstest.MapFile{Data: b}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner := ownerPool(t, db)
	if _, err := store.Migrate(t.Context(), owner, before); err != nil {
		t.Fatal(err)
	}
	return db, owner
}

// An agent that a person gave a login of its own, before kelso recorded any use, works on after the update without anybody
// doing something: with the same rights, key and tokens (its connection by id instead of by label) until the end that was chosen, for /v1 and for /mcp.
func TestTheUpdateCarriesOverAnAgentsOwnLogin(t *testing.T) {
	ctx := t.Context()
	db, owner := databaseBefore(t, "0027")
	const wsp = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Admin.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, 'w', 'w')`, wsp)
	work := storetest.AddConnection(t, db, wsp, "work", "")
	for _, f := range []struct {
		id     string
		parent any
		scopes string
		used   int // days ago
	}{{"api", nil, "{ops:read,ops:write}", 12}, {"mcp", "fam_api", "{ops:read}", 2}} {
		exec(`INSERT INTO token_families (workspace_id, id, principal_id, parent_family_id, root_principal_id, level, scopes, constraints,
				depth, dpop_jkt, created_at, expires_at, not_after)
			VALUES ($1, $2, 'agt_a', $3, 'usr_a', 'standard', $4, '{"connections": ["work"]}', 0, 'key', clock_timestamp() - interval '20 days',
				clock_timestamp() + interval '10 days', clock_timestamp() + interval '10 days')`, wsp, "fam_"+f.id, f.parent, f.scopes)
		exec(`INSERT INTO refresh_tokens (workspace_id, id, family_id, secret_hash, created_at, expires_at)
			VALUES ($1, $2, $3, '\x01', clock_timestamp() - make_interval(days => $4), clock_timestamp() + interval '10 days')`,
			wsp, "rt_"+f.id, "fam_"+f.id, f.used)
		exec(`INSERT INTO `+db.IdentitySchema+`.credential_locators (kind, public_id, workspace_id, expires_at)
			VALUES ('refresh_token', $1, $2, clock_timestamp() + interval '10 days')`, "rt_"+f.id, wsp)
	}
	const rights = `SELECT string_agg(concat_ws(' ', f.id, f.principal_id, f.parent_family_id, f.root_principal_id, f.level, f.scopes,
		f.constraints, f.dpop_jkt, f.not_after, r.id, encode(r.secret_hash, 'hex'), r.used_at), E'\n' ORDER BY f.id)
		FROM token_families f JOIN refresh_tokens r ON r.family_id = f.id WHERE f.revoked_at IS NULL`
	read := func() (s string) {
		t.Helper()
		if err := db.Admin.QueryRow(ctx, rights).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := strings.ReplaceAll(read(), `["work"]`, `["`+work+`"]`)
	if _, err := store.Migrate(ctx, owner, migrations.FS); err != nil {
		t.Fatal(err)
	}
	if after := read(); after != before || strings.Count(after, work) != 2 {
		t.Errorf("the update changed the login from\n%s\nto\n%s", before, after)
	}
	for _, id := range []string{"api", "mcp"} {
		var ends float64
		var counts, found, follows bool
		if err := db.Admin.QueryRow(ctx, `SELECT extract(epoch FROM kelso_family_end(f, w) - clock_timestamp())::float8 / 86400,
				f.counts_for = 'fam_api', f.with_access,
				EXISTS (SELECT 1 FROM `+db.IdentitySchema+`.credential_locators WHERE public_id = $2 AND expires_at IS NULL)
			FROM token_families f JOIN workspaces w USING (workspace_id) WHERE id = $1`, "fam_"+id, "rt_"+id).Scan(&ends, &counts, &follows, &found); err != nil {
			t.Fatal(err)
		}
		if ends < 9.9 || ends > 10 || !counts || !found || follows != (id == "mcp") {
			t.Errorf("%s: ends in %.1f days, counts for the login: %v, ends with it: %v, its token is found: %v", id, ends, counts, follows, found)
		}
	}
	// What is known of its last use is the newest token it got, also one for /mcp.
	var used float64
	if err := db.Admin.QueryRow(ctx, `SELECT extract(epoch FROM clock_timestamp() - last_used_at)::float8 / 86400
		FROM token_families WHERE id = 'fam_api'`).Scan(&used); err != nil || used < 1.9 || used > 2.1 {
		t.Errorf("last used %.1f days ago, want 2 (%v)", used, err)
	}
}
