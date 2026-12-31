package store_test

import (
	"io/fs"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// The update to 0035 ends no access that could still be used or renewed under the old rule, however long ago its last use
// was: it has seven days, or until its chosen end. One of which nothing lived stays ended, even with a use of late, and with
// it all that was exchanged from it or lent.
func TestTheUpdateEndsNoLivingAccess(t *testing.T) {
	ctx := t.Context()
	db := emptyDB(t)
	before := fstest.MapFS{}
	if err := fs.WalkDir(migrations.FS, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || name >= "0035" {
			return err
		}
		b, err := fs.ReadFile(migrations.FS, name)
		before[name] = &fstest.MapFile{Data: b}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	owner := ownerPool(t, db)
	if _, err := store.Migrate(ctx, owner, before); err != nil {
		t.Fatal(err)
	}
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
