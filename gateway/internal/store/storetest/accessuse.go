package storetest

import (
	"context"
	"github.com/jackc/pgx/v5"
	"io/fs"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

func exec(t testing.TB, db *testkit.DB, sql string, args ...any) {
	t.Helper()
	if _, err := db.Admin.Exec(t.Context(), sql, args...); err != nil {
		t.Fatal(err)
	}
}

// SetLastUse moves an access's last use that far back, recorded with a lag of so many seconds.
func SetLastUse(t testing.TB, db *testkit.DB, access string, ago time.Duration, lag int) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET last_used_at = clock_timestamp() - make_interval(secs => $2), use_lag_s = $3 WHERE id = $1`,
		access, ago.Seconds(), lag)
}

// StoredReach is what is stored of what an access reaches: its word, and its own list without what its bundles hold.
func StoredReach(t testing.TB, db *testkit.DB, access string) (reach, connections string) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT reach, coalesce(constraints->>'connections', 'none') FROM token_families WHERE id = $1`, access).
		Scan(&reach, &connections); err != nil {
		t.Fatal(err)
	}
	return reach, connections
}

// PassTime makes every token family as if d had gone by since its making, last use and renewal, for the database's clock, its
// chosen end included, and since the code for an agent's new key.
func PassTime(t testing.TB, db *testkit.DB, d time.Duration) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET last_used_at = last_used_at - make_interval(secs => $1),
		renewed_at = renewed_at - make_interval(secs => $1), not_before = not_before - make_interval(secs => $1), held_since = held_since - make_interval(secs => $1),
		not_after = not_after - make_interval(secs => $1), told_end = told_end - make_interval(secs => $1), created_at = created_at - make_interval(secs => $1)`, d.Seconds())
	exec(t, db, `UPDATE agent_key_codes SET expires_at = expires_at - make_interval(secs => $1)`, d.Seconds())
}

// SwitchedOff makes it as if kelso had been off for d until now.
func SwitchedOff(t testing.TB, db *testkit.DB, d time.Duration) {
	t.Helper()
	PassTime(t, db, d)
	Alive(t, db, d)
}

// Alive sets when a gateway last ran.
func Alive(t testing.TB, db *testkit.DB, ago time.Duration) {
	t.Helper()
	exec(t, db, `UPDATE workspaces SET alive_at = clock_timestamp() - make_interval(secs => $1)`, ago.Seconds())
}

// AliveAgo is how long ago a gateway last ran.
func AliveAgo(t testing.TB, db *testkit.DB) time.Duration {
	t.Helper()
	var s float64
	if err := db.Admin.QueryRow(t.Context(), `SELECT extract(epoch FROM clock_timestamp() - alive_at)::float8 FROM workspaces`).Scan(&s); err != nil {
		t.Fatal(err)
	}
	return time.Duration(s * float64(time.Second))
}

// NoIdleLimit makes a time without use end no access.
func NoIdleLimit(t testing.TB, db *testkit.DB) {
	t.Helper()
	exec(t, db, `UPDATE workspaces SET access_idle_default_s = NULL`)
}

// Unbind takes the key off a token family, as of a client that sends bearer tokens.
func Unbind(t testing.TB, db *testkit.DB, family string) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET dpop_jkt = NULL WHERE id = $1`, family)
}

// LastUse is how long ago the access was last used, and the lag in seconds it was recorded with.
func LastUse(t testing.TB, db *testkit.DB, access string) (ago time.Duration, lag int) {
	t.Helper()
	var s float64
	if err := db.Admin.QueryRow(t.Context(), `SELECT extract(epoch FROM clock_timestamp() - last_used_at)::float8, use_lag_s
		FROM token_families WHERE id = $1`, access).Scan(&s, &lag); err != nil {
		t.Fatal(err)
	}
	return time.Duration(s * float64(time.Second)), lag
}

// CountsFor is the access that a token family's work counts for, or "", and whether the family has a last use and is a root.
func CountsFor(t testing.TB, db *testkit.DB, family string) (access string, used, root bool) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT coalesce(counts_for, ''), last_used_at IS NOT NULL, parent_family_id IS NULL
		FROM token_families WHERE id = $1`, family).Scan(&access, &used, &root); err != nil {
		t.Fatal(err)
	}
	return access, used, root
}

// MakeFamilyOfApp gives a family to an app, and makes a family under it that is for the rest like another one.
func MakeFamilyOfApp(t testing.TB, db *testkit.DB, family, like string) (child string) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET app_id = 'app_x' WHERE id = $1`, family)
	child = ids.New(ids.PrefixFamily)
	exec(t, db, `INSERT INTO token_families (workspace_id, id, principal_id, parent_family_id, root_principal_id, level, depth)
		SELECT workspace_id, $1, principal_id, $2, root_principal_id, level, depth FROM token_families WHERE id = $3`,
		child, family, like)
	return child
}

// UseFromBefore makes every family 20 days old and without a last use, as before migration 0027, its refresh tokens as old as
// renewed says (10 days if it doesn't), and runs what that migration does for the families it finds.
func UseFromBefore(t testing.TB, db *testkit.DB, renewed map[string]time.Duration) {
	t.Helper()
	src, err := fs.ReadFile(migrations.FS, "0027_access_last_use.sql")
	if err != nil {
		t.Fatal(err)
	}
	_, fill, _ := strings.Cut(string(src), "-- The families from before")
	fill, _, ok := strings.Cut(fill, "-- +goose Down")
	if !ok {
		t.Fatal("the migration has no part for the families from before")
	}
	exec(t, db, `UPDATE token_families SET counts_for = NULL, last_used_at = NULL, use_lag_s = NULL,
		created_at = clock_timestamp() - interval '20 days'`)
	exec(t, db, `UPDATE refresh_tokens SET created_at = clock_timestamp() - interval '10 days'`)
	for family, ago := range renewed {
		exec(t, db, `UPDATE refresh_tokens SET created_at = clock_timestamp() - make_interval(secs => $2) WHERE family_id = $1`,
			family, ago.Seconds())
	}
	exec(t, db, "--"+fill)
}

// EndFamilyAt sets the end that was chosen for a token family, from now by the database's clock.
func EndFamilyAt(t testing.TB, db *testkit.DB, family string, in time.Duration) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET not_after = clock_timestamp() + make_interval(secs => $2) WHERE id = $1`, family, in.Seconds())
}

// HoldFamily keeps a token family's row locked until release, which leaves it as it was or, with revoke, revoked. waited returns once
// another transaction waits for a lock.
func HoldFamily(t testing.TB, db *testkit.DB, family string) (release func(revoke bool), waited func()) {
	t.Helper()
	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM token_families WHERE id = $1 FOR UPDATE`, family); err != nil {
		t.Fatal(err)
	}
	return func(revoke bool) {
			t.Helper()
			if revoke {
				if _, err := tx.Exec(t.Context(), `UPDATE token_families SET revoked_at = now() WHERE id = $1`, family); err != nil {
					t.Fatal(err)
				}
			}
			if err := tx.Commit(t.Context()); err != nil {
				t.Fatal(err)
			}
		}, func() {
			t.Helper()
			waitForLock(t, db)
		}
}

// waitForLock returns once some transaction waits for a lock.
func waitForLock(t testing.TB, db *testkit.DB) {
	t.Helper()
	for waits := false; !waits; time.Sleep(5 * time.Millisecond) {
		if err := db.Admin.QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM pg_stat_activity
			WHERE datname = current_database() AND wait_event_type = 'Lock')`).Scan(&waits); err != nil {
			t.Fatal(err)
		}
	}
}

// HoldFamilyUsed records a use of the access now in a transaction that release commits. waited is that of HoldFamily.
func HoldFamilyUsed(t testing.TB, db *testkit.DB, access string) (release, waited func()) {
	t.Helper()
	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(t.Context(), `UPDATE token_families SET last_used_at = clock_timestamp() WHERE id = $1`, access); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		if err := tx.Commit(t.Context()); err != nil {
			t.Fatal(err)
		}
	}, func() { t.Helper(); waitForLock(t, db) }
}

// HoldEndTakenOff takes the chosen end off an access and what hangs on it, in a transaction that release commits. waited is that of
// HoldFamily.
func HoldEndTakenOff(t testing.TB, db *testkit.DB, access string) (release, waited func()) {
	t.Helper()
	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(t.Context(), `UPDATE token_families SET not_after = NULL WHERE counts_for = $1`, access); err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := tx.Commit(t.Context()); err != nil {
			t.Error(err)
		}
	}, func() { waitForLock(t, db) }
}

// LocatorEnd is when the locator of a refresh token goes, nil for never.
func LocatorEnd(t testing.TB, db *testkit.DB, id string) (at *time.Time) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT expires_at FROM `+db.IdentitySchema+`.credential_locators
		WHERE kind = 'refresh_token' AND public_id = $1`, id).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// WatchSources makes a connection with three sources: src_a works, src_failing doesn't, and src_over has run out.
func WatchSources(t testing.TB, db *testkit.DB, wsp, owner string) {
	t.Helper()
	exec(t, db, `INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, 'bgr_a', 'a')`, wsp)
	exec(t, db, `INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
		VALUES ($1, 'con_a', 'a', 'github', 1, 'bgr_a', 'active', 'tunnel')`, wsp)
	exec(t, db, `INSERT INTO subscriptions (workspace_id, id, root_principal_id, client, key_wdek, key_kref)
		VALUES ($1, 'sub_a', $2, 'c', '\x00', 'k')`, wsp, owner)
	for id, s := range map[string]struct{ status, exp string }{"src_a": {"active", "1 hour"}, "src_failing": {"failing", "1 hour"},
		"src_over": {"active", "-1 hour"}} {
		exec(t, db, `INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp, status)
			VALUES ($1, $2, 'con_a', 'k', '\x00', convert_to($2, 'UTF8'), $3, 60, 60, 60, clock_timestamp() + $4::text::interval, $5)`,
			wsp, id, owner, s.exp, s.status)
	}
}

// AddWatch makes a watch of a family on one of WatchSources' sources, active or paused by its user.
func AddWatch(t testing.TB, db *testkit.DB, wsp, owner, family, source string, paused bool) {
	t.Helper()
	exec(t, db, `INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, cap_s,
		owner_principal_id, chain, root_principal_id, client, principal, status, paused_reason)
		VALUES ($1, $2, 'con_a', 'k', '{}', '{e}', 'sub_a', $3, 60, $4, ARRAY[$4], $4, 'c', jsonb_build_object('family', $5::text),
		CASE WHEN $6 THEN 'paused' ELSE 'active' END, CASE WHEN $6 THEN 'user' END)`,
		wsp, ids.New(ids.PrefixWatch), source, owner, family, paused)
}

// AddPausedWatch makes a watch on src_a of WatchSources, paused for reason, whose owner is principal (a core.Principal as JSON), and
// returns what it is paused for later.
func AddPausedWatch(t testing.TB, db *testkit.DB, wsp, owner, principal, reason string) func() string {
	t.Helper()
	id := ids.New(ids.PrefixWatch)
	exec(t, db, `INSERT INTO watches (workspace_id, id, connection_id, kind, args, events, subscription_id, source_id, cap_s,
		owner_principal_id, chain, root_principal_id, client, principal, status, paused_reason)
		VALUES ($1, $2, 'con_a', 'k', '{}', '{e}', 'sub_a', 'src_a', 60, $3, ARRAY[$3], $3, 'c', $4::text::jsonb, 'paused', $5)`,
		wsp, id, owner, principal, reason)
	return func() (now string) {
		t.Helper()
		if err := db.Admin.QueryRow(t.Context(), `SELECT coalesce(paused_reason, '') FROM watches WHERE id = $1`, id).Scan(&now); err != nil {
			t.Fatal(err)
		}
		return now
	}
}

// AgeFamily makes a token family as if it was made that long ago.
func AgeFamily(t testing.TB, db *testkit.DB, family string, ago time.Duration) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET created_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1`, family, ago.Seconds())
}

// KeepAccess is an access that its person keeps until they end it.
func KeepAccess(t testing.TB, db *testkit.DB, access string) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET idle_lifted = true WHERE id = $1 OR counts_for = $1`, access)
}

// AccessEnd is when an access ends if nothing more happens.
func AccessEnd(t testing.TB, db *testkit.DB, access string) (at time.Time) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT kelso_family_end(f, w, true) FROM token_families f JOIN workspaces w USING (workspace_id)
		WHERE f.id = $1`, access).Scan(&at); err != nil {
		t.Fatal(err)
	}
	return at
}

// AskAccessLimits leaves stricter limits waiting for a yes: accesses would end after so many seconds without use.
func AskAccessLimits(t testing.TB, db *testkit.DB, idle int) {
	t.Helper()
	exec(t, db, `UPDATE workspaces SET access_limits_asked = jsonb_build_object('idle_default_s', $1::int, 'idle_max_s', 0, 'age_max_s', 0)`, idle)
}

// CrowdAccesses gives the person of an access n more like it, which come before it in every list.
func CrowdAccesses(t testing.TB, db *testkit.DB, access string, n int) {
	t.Helper()
	exec(t, db, `INSERT INTO token_families SELECT (jsonb_populate_record(f, jsonb_build_object('id', 'fam_' || lpad(g::text, 26, '0')))).*
		FROM token_families f, generate_series(1, $2::int) g WHERE f.id = $1`, access, n)
}

// LivingFamilies counts the families of an access that nobody revoked, itself among them.
func LivingFamilies(t testing.TB, db *testkit.DB, access string) (n int) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `WITH RECURSIVE tree AS (
			SELECT id FROM token_families WHERE id = $1
			UNION ALL SELECT f.id FROM token_families f JOIN tree ON f.parent_family_id = tree.id)
		SELECT count(*) FROM token_families WHERE id IN (SELECT id FROM tree) AND revoked_at IS NULL`, access).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// HoldAccess locks an access. free fails the test unless something waits for it that holds none of what hangs on it, and none of
// the accesses after it.
func HoldAccess(t testing.TB, db *testkit.DB, access string, after ...string) (free func()) {
	t.Helper()
	tx := begin(t, db)
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM token_families WHERE id = $1 FOR UPDATE`, access); err != nil {
		t.Fatal(err)
	}
	return func() {
		t.Helper()
		waitForLock(t, db)
		if _, err := tx.Exec(t.Context(), `SELECT 1 FROM token_families WHERE parent_family_id = $1 OR id = ANY($2)
			FOR UPDATE NOWAIT`, access, after); err != nil {
			t.Errorf("it holds what comes after the access before the access itself: %v", err)
		}
		if err := tx.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

// DeadlockWith locks what hangs on an access. meet waits until something else has locked the access and waits for that, and asks for
// the access too: Postgres ends the other one.
func DeadlockWith(t testing.TB, db *testkit.DB, access string) (meet func()) {
	t.Helper()
	tx := begin(t, db)
	for _, sql := range []string{`SET LOCAL deadlock_timeout = '1min'`,
		`SELECT 1 FROM token_families WHERE parent_family_id = '` + access + `' FOR UPDATE`} {
		if _, err := tx.Exec(t.Context(), sql); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		waitForLock(t, db)
		if _, err := tx.Exec(t.Context(), `SELECT 1 FROM token_families WHERE id = $1 FOR UPDATE`, access); err != nil {
			t.Errorf("the other one was to be ended: %v", err)
		}
		if err := tx.Rollback(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
}

func begin(t testing.TB, db *testkit.DB) pgx.Tx {
	t.Helper()
	tx, err := db.Admin.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	return tx
}

// FillFamily gives a family a value of its own in the columns that a new one leaves empty and that say what its person knows of its end.
func FillFamily(t testing.TB, db *testkit.DB, family string) {
	t.Helper()
	exec(t, db, `UPDATE token_families SET told_end = now() + interval '3 days', told_idle_s = 86400, told_count = 3, idle_lifted = true,
		held_since = now() - interval '1 day', not_before = now() + interval '2 days' WHERE id = $1`, family)
}

// FamiliesDiffer returns the columns in which the family a and the root one of its principal that waits for a key differ.
func FamiliesDiffer(t testing.TB, db *testkit.DB, a string) (columns []string) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT array_agg(o.key ORDER BY o.key)
		FROM token_families f JOIN token_families n ON n.principal_id = f.principal_id AND n.awaits_key AND n.parent_family_id IS NULL,
		jsonb_each(to_jsonb(f)) o WHERE f.id = $1 AND o.value IS DISTINCT FROM to_jsonb(n) -> o.key`, a).Scan(&columns); err != nil {
		t.Fatal(err)
	}
	return columns
}

// HoldLeave takes a member out of the workspace, in a transaction that release commits. waited is that of HoldFamily.
func HoldLeave(t testing.TB, db *testkit.DB, user string) (release, waited func()) {
	t.Helper()
	tx := begin(t, db)
	for _, sql := range []string{`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, `UPDATE users SET status = 'left' WHERE id = $1`,
		`DELETE FROM access_bundles WHERE owner_user_id = $1`} {
		if _, err := tx.Exec(t.Context(), sql, user); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		if err := tx.Commit(t.Context()); err != nil {
			t.Error(err)
		}
	}, func() { waitForLock(t, db) }
}

// Bundles counts the access bundles of everybody.
func Bundles(t testing.TB, db *testkit.DB) (n int) {
	t.Helper()
	if err := db.Admin.QueryRow(t.Context(), `SELECT count(*) FROM access_bundles`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
