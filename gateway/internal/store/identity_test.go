package store_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"pgregory.net/rapid"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/store/migrations"
)

// openBoth returns a migrated schema, the workspace store as kelso_app and the identity store as the install's identity role.
func openBoth(t *testing.T) (*testkit.DB, *store.Store, *store.Identity) {
	t.Helper()
	db, st := open(t, 4)
	return db, st, openIdentity(t, db)
}

func openIdentity(t *testing.T, db *testkit.DB) *store.Identity {
	t.Helper()
	idn, err := store.OpenIdentity(context.Background(), db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 4})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(idn.Close)
	return idn
}

// The grants of 29 The identity schema, read back from the catalog: no workspace role reaches the identity schema,
// the identity role reaches no workspace table and runs no SECURITY DEFINER function of the workspace schema, it has
// the DML it needs on every identity table, and neither login is a member of the other's role.
func TestIdentityGrantReflection(t *testing.T) {
	db, _ := openMigrated(t, 4)
	openIdentity(t, db)
	ctx := context.Background()
	count := func(what, sql string, args ...any) int {
		t.Helper()
		var n int
		if err := db.Admin.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		return n
	}
	idSch, wsSch := db.IdentitySchema, db.Schema

	if n := count("identity tables", `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind = 'r'`, idSch); n < 9 {
		t.Fatalf("identity schema has %d tables, want 9", n)
	}
	for _, role := range []string{testkit.AppRole, "kelso_audit_ro"} {
		if n := count(role+" on identity", `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = $1 AND c.relkind IN ('r', 'v', 'm', 'S')
			  AND (has_table_privilege($2, c.oid, 'SELECT') OR has_table_privilege($2, c.oid, 'INSERT')
			    OR has_table_privilege($2, c.oid, 'UPDATE') OR has_table_privilege($2, c.oid, 'DELETE'))`, idSch, role); n != 0 {
			t.Errorf("%s has privileges on %d identity relations", role, n)
		}
		if n := count(role+" usage", `SELECT count(*) WHERE has_schema_privilege($2, $1, 'USAGE')`, idSch, role); n != 0 {
			t.Errorf("%s has USAGE on the identity schema", role)
		}
	}
	if n := count("identity on workspace tables", `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind IN ('r', 'v', 'm', 'S')
		  AND (has_table_privilege($2, c.oid, 'SELECT') OR has_table_privilege($2, c.oid, 'INSERT')
		    OR has_table_privilege($2, c.oid, 'UPDATE') OR has_table_privilege($2, c.oid, 'DELETE'))`,
		wsSch, db.IdentityRole); n != 0 {
		t.Errorf("the identity role has privileges on %d workspace relations", n)
	}
	if n := count("identity definer functions", `SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
		WHERE n.nspname = $1 AND p.prosecdef AND has_function_privilege($2, p.oid, 'EXECUTE')`,
		wsSch, db.IdentityRole); n != 0 {
		t.Errorf("the identity role may run %d SECURITY DEFINER functions of the workspace schema", n)
	}
	// The record of a deletion changes only through its functions, or a late write could lift the mark that refuses it.
	if n := count("record of a deletion", `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relname = 'workspace_removals' AND has_table_privilege($2, c.oid, 'SELECT')
		  AND NOT has_table_privilege($2, c.oid, 'INSERT, UPDATE, DELETE, TRUNCATE')`, idSch, db.IdentityRole); n != 1 {
		t.Error("the identity role can write workspace_removals, or not read it")
	}
	// A key's role is claimed once and stays, or a key that was a browser host's could become a broker's.
	if n := count("key roles", `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relname = 'key_roles' AND has_table_privilege($2, c.oid, 'SELECT')
		  AND has_table_privilege($2, c.oid, 'INSERT')
		  AND NOT has_table_privilege($2, c.oid, 'UPDATE, DELETE, TRUNCATE')`, idSch, db.IdentityRole); n != 1 {
		t.Error("the identity role can change or delete a key's role, or not claim one")
	}
	if n := count("identity DML", `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind = 'r' AND c.relname NOT IN ('workspace_removals', 'key_roles')
		  AND NOT (has_table_privilege($2, c.oid, 'SELECT') AND has_table_privilege($2, c.oid, 'INSERT')
		       AND has_table_privilege($2, c.oid, 'UPDATE') AND has_table_privilege($2, c.oid, 'DELETE'))`,
		idSch, db.IdentityRole); n != 0 {
		t.Errorf("the identity role lacks DML on %d identity tables", n)
	}
	if n := count("cross membership", `SELECT count(*) WHERE pg_has_role($1, $2, 'MEMBER') OR pg_has_role($2, $1, 'MEMBER')`,
		testkit.AppRole, db.IdentityRole); n != 0 {
		t.Error("kelso_app and the identity role are members of each other's role")
	}
	if n := count("identity RLS", `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname = $1 AND c.relkind = 'r' AND c.relrowsecurity`, idSch); n != 0 {
		t.Errorf("%d identity tables have row-level security; the protection there is the grants", n)
	}
}

// Each pool refuses the other side's login, so swapping the two connection URLs fails at start.
func TestPoolsRefuseTheOtherLogin(t *testing.T) {
	db, _ := openMigrated(t, 4)
	openIdentity(t, db)
	ctx := context.Background()
	if _, err := store.OpenIdentity(ctx, db.AppDSN, db.IdentitySchema, store.Options{}); !errors.Is(err, store.ErrIdentityRole) {
		t.Errorf("OpenIdentity as kelso_app: %v, want ErrIdentityRole", err)
	}
	if _, err := store.Open(ctx, db.IdentityDSN, store.Options{}); !errors.Is(err, store.ErrIdentityRole) {
		t.Errorf("Open as the identity login: %v, want ErrIdentityRole", err)
	}
	if _, err := store.OpenIdentity(ctx, db.OwnerDSN, db.IdentitySchema, store.Options{SearchPath: db.IdentitySchema}); !errors.Is(err, store.ErrIdentityRole) {
		t.Errorf("OpenIdentity as the owner: %v, want ErrIdentityRole", err)
	}
}

func TestIdentitySchemaName(t *testing.T) {
	db, st, _ := openBoth(t)
	got, err := st.IdentitySchema(context.Background())
	if err != nil || got != db.IdentitySchema {
		t.Fatalf("IdentitySchema = %q, %v; want %q", got, err, db.IdentitySchema)
	}
}

// Credential locators: a public id maps to its workspace, once per kind, and an unknown one is not found.
func TestCredentialLocators(t *testing.T) {
	_, _, idn := openBoth(t)
	ctx := context.Background()
	a := newWorkspace()
	exp := time.Now().Add(time.Hour)
	err := idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		if err := q.InsertCredentialLocator(ctx, "invite", "inv_aaaaaaaaaaaaaaaaaaaaaaaaaa", string(a), &exp); err != nil {
			return err
		}
		l, err := q.GetCredentialLocator(ctx, "invite", "inv_aaaaaaaaaaaaaaaaaaaaaaaaaa")
		if err != nil || l.WorkspaceID != string(a) {
			return fmt.Errorf("lookup: %+v %w", l, err)
		}
		if _, err := q.GetCredentialLocator(ctx, "pat", "inv_aaaaaaaaaaaaaaaaaaaaaaaaaa"); !store.IsNotFound(err) {
			return fmt.Errorf("another kind: %w, want not found", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	err = idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		return q.InsertCredentialLocator(ctx, "invite", "inv_aaaaaaaaaaaaaaaaaaaaaaaaaa", string(newWorkspace()), nil)
	})
	if !store.IsUniqueViolation(err) {
		t.Fatalf("a second locator for one public id: %v, want a unique violation", err)
	}
	err = idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		return q.InsertCredentialLocator(ctx, "password", "x", string(a), nil)
	})
	if err == nil {
		t.Fatal("a locator of an unknown kind was accepted")
	}
}

// The two-sided membership check (29 Two-sided membership) over random states of both sides: an account is admitted
// only when the index row is active and names an active users row of the same account; every other state denies,
// and the states where the sides disagree are reported as inconsistent.
func TestCheckMembershipProperty(t *testing.T) {
	db, st, idn := openBoth(t)
	ctx := context.Background()
	res, err := st.Bootstrap(ctx, store.BootstrapParams{
		WorkspaceName: "w", OwnerHandle: "owner",
	})
	if err != nil {
		t.Fatal(err)
	}
	wsp := res.WorkspaceID
	n := 0
	rapid.Check(t, func(rt *rapid.T) {
		n++
		acc := ids.New(ids.PrefixAccount)
		other := ids.New(ids.PrefixAccount)
		user := ids.New(ids.PrefixUser)
		index := rapid.SampledFrom([]string{"none", "active", "ended", "other_user"}).Draw(rt, "index")
		usersRow := rapid.SampledFrom([]string{"none", "active", "disabled", "left"}).Draw(rt, "users")
		owner := rapid.SampledFrom([]string{"same", "other", "null"}).Draw(rt, "account")

		if usersRow != "none" {
			var accountID any
			switch owner {
			case "same":
				accountID = acc
			case "other":
				accountID = other
			}
			if _, err := db.Admin.Exec(ctx, `INSERT INTO users (workspace_id, id, handle, status, account_id)
				VALUES ($1, $2, $3, $4, $5)`, string(wsp), user, fmt.Sprintf("u%d", n), usersRow, accountID); err != nil {
				rt.Fatal(err)
			}
		}
		if index != "none" {
			err := idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
				if _, err := q.InsertAccount(ctx, acc, ""); err != nil {
					return err
				}
				named := user
				if index == "other_user" {
					named = ids.New(ids.PrefixUser)
				}
				if _, err := q.InsertMembership(ctx, acc, string(wsp), named); err != nil {
					return err
				}
				if index == "ended" {
					_, err := q.EndMembership(ctx, time.Now(), acc, string(wsp), named)
					return err
				}
				return nil
			})
			if err != nil {
				rt.Fatal(err)
			}
		}

		got, err := store.CheckMembership(ctx, st, idn, acc, wsp)
		var want error
		switch {
		case index == "none" || index == "ended":
			want = store.ErrNotMember
		case index == "other_user": // the index names a users row that doesn't exist
			want = store.ErrMembershipInconsistent
		case usersRow == "none" || owner != "same" || usersRow == "left":
			want = store.ErrMembershipInconsistent
		case usersRow == "disabled":
			want = store.ErrNotMember
		}
		if want == nil {
			if err != nil || string(got) != user {
				rt.Fatalf("index %s, users %s, account %s: got %q %v, want admitted as %s", index, usersRow, owner, got, err, user)
			}
			return
		}
		if !errors.Is(err, want) || got != "" {
			rt.Fatalf("index %s, users %s, account %s: got %q %v, want %v", index, usersRow, owner, got, err, want)
		}
	})

	// A malformed account id is never looked up.
	if _, err := store.CheckMembership(ctx, st, idn, "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", wsp); !errors.Is(err, store.ErrNotMember) {
		t.Fatalf("malformed account: %v", err)
	}
}

// The team fixtures (conformance/testkit/team) write both sides the way the store reads them: a member is admitted
// in its own workspace only, and each one-sided or ended state is refused.
func TestTeamFixtures(t *testing.T) {
	db, st, idn := openBoth(t)
	ctx := context.Background()
	f := team.New(t, db)
	w1, w2 := f.Workspace("one"), f.Workspace("two")
	alice := f.Account("Alice")
	u1 := f.Member(w1, alice, "alice", "owner")
	if got, err := store.CheckMembership(ctx, st, idn, alice, ids.WorkspaceID(w1)); err != nil || string(got) != u1 {
		t.Fatalf("member: %q %v", got, err)
	}
	if _, err := store.CheckMembership(ctx, st, idn, alice, ids.WorkspaceID(w2)); !errors.Is(err, store.ErrNotMember) {
		t.Fatalf("other workspace: %v", err)
	}
	bob := f.Account("Bob")
	f.WorkspaceOnly(w2, bob, "bob")
	if _, err := store.CheckMembership(ctx, st, idn, bob, ids.WorkspaceID(w2)); !errors.Is(err, store.ErrNotMember) {
		t.Fatalf("workspace side only: %v", err)
	}
	carol := f.Account("Carol")
	f.IndexOnly(w2, carol, u1)
	if _, err := store.CheckMembership(ctx, st, idn, carol, ids.WorkspaceID(w2)); !errors.Is(err, store.ErrMembershipInconsistent) {
		t.Fatalf("index side only: %v", err)
	}
	u2 := f.Member(w2, alice, "alice")
	f.Disable(w2, u2)
	if _, err := store.CheckMembership(ctx, st, idn, alice, ids.WorkspaceID(w2)); !errors.Is(err, store.ErrNotMember) {
		t.Fatalf("disabled: %v", err)
	}
	f.Leave(w1, u1)
	if _, err := store.CheckMembership(ctx, st, idn, alice, ids.WorkspaceID(w1)); !errors.Is(err, store.ErrNotMember) {
		t.Fatalf("left: %v", err)
	}
	f.ManagedUser(w1, "robot")
	owner := f.Member(w1, f.Account("Dana"), "dana", "owner")
	id, token := f.Invite(w1, "member", owner, time.Hour)
	err := idn.WithIdentity(ctx, func(q *identitydb.Queries) error {
		l, err := q.GetCredentialLocator(ctx, "invite", id)
		if err == nil && l.WorkspaceID != w1 {
			err = fmt.Errorf("locator names %s", l.WorkspaceID)
		}
		return err
	})
	if err != nil || len(token) < 20 {
		t.Fatalf("invite locator: %v", err)
	}
}

// The triggers on connections and connection_members: a pending connection takes its scope and owner at adoption; after
// that the scope is fixed, a personal connection keeps its owner, and its members are its owner only.
func TestConnectionScopeTriggers(t *testing.T) {
	db, _, _ := openBoth(t)
	ctx := context.Background()
	f := team.New(t, db)
	w := f.Workspace("one")
	alice := f.Member(w, f.Account("Alice"), "alice", "owner")
	bob := f.Member(w, f.Account("Bob"), "bob")
	exec := func(sql string, args ...any) error {
		_, err := db.Admin.Exec(ctx, sql, args...)
		return err
	}
	group, con := ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixConnection)
	if err := exec(`INSERT INTO broker_groups (workspace_id, id, name) VALUES ($1, $2, 'default')`, w, group); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
	  VALUES ($1, $2, 'gh', 'github', 1, $3, 'pending', 'tunnel')`, w, con, group); err != nil {
		t.Fatal(err)
	}
	set := func(scope, owner string) error {
		var o any
		if owner != "" {
			o = owner
		}
		return exec(`UPDATE connections SET scope = $3, owner_user_id = $4 WHERE workspace_id = $1 AND id = $2`, w, con, scope, o)
	}
	member := func(principal, role any) error {
		return exec(`INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, role_id, access)
		  VALUES ($1, $2, $3, $4, $5, 'read')`, w, ids.New(ids.PrefixMember), con, principal, role)
	}
	// Adoption re-checks the members a pending connection already has: it can't become personal while anyone but
	// its new owner is a member.
	if err := member(bob, nil); err != nil {
		t.Fatalf("a member of a pending shared connection: %v", err)
	}
	if err := set("personal", alice); err == nil {
		t.Fatal("a pending connection with another user as member became personal")
	}
	if err := exec(`DELETE FROM connection_members WHERE workspace_id = $1 AND connection_id = $2`, w, con); err != nil {
		t.Fatal(err)
	}
	if err := set("personal", alice); err != nil {
		t.Fatalf("adoption of a pending connection: %v", err)
	}
	if err := exec(`UPDATE connections SET status = 'active' WHERE workspace_id = $1 AND id = $2`, w, con); err != nil {
		t.Fatal(err)
	}
	if err := set("shared", ""); err == nil {
		t.Fatal("an active personal connection turned shared")
	}
	if err := set("personal", bob); err == nil {
		t.Fatal("an active personal connection handed to another user")
	}
	// A connection never goes back to pending, so scope and owner can't be changed in two steps either.
	if err := exec(`UPDATE connections SET status = 'pending' WHERE workspace_id = $1 AND id = $2`, w, con); err == nil {
		t.Fatal("an active connection went back to pending")
	}
	if err := set("shared", ""); err == nil {
		t.Fatal("a personal connection turned shared through pending")
	}
	if err := member(alice, nil); err != nil {
		t.Fatalf("the owner as member: %v", err)
	}
	if err := member(bob, nil); err == nil {
		t.Fatal("another user as member of a personal connection")
	}
}

// Several installs on one database are kept apart by access, not only by name: each install's identity role is its
// own ("<schema>_identity"), granted only its own identity schema, so one install's identity login neither reads
// another's accounts nor opens an identity pool on them.
func TestIdentityRolePerInstall(t *testing.T) {
	ctx := context.Background()
	one, two := testkit.NewMigratedDB(t, migrations.FS), testkit.NewMigratedDB(t, migrations.FS)
	if one.IdentityRole != store.IdentityRoleFor(one.Schema) || one.IdentityRole == two.IdentityRole {
		t.Fatalf("identity roles %q and %q, want one per install", one.IdentityRole, two.IdentityRole)
	}
	var n int
	if err := one.Admin.QueryRow(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		JOIN pg_roles r ON NOT r.rolsuper AND r.rolname <> $2 AND r.rolname NOT LIKE 'pg\_%'
		WHERE n.nspname = $1 AND c.relkind = 'r' AND NOT pg_has_role(r.oid, c.relowner, 'MEMBER')
		  AND (has_table_privilege(r.oid, c.oid, 'SELECT') OR has_table_privilege(r.oid, c.oid, 'INSERT')
		    OR has_table_privilege(r.oid, c.oid, 'UPDATE') OR has_table_privilege(r.oid, c.oid, 'DELETE'))`,
		two.IdentitySchema, two.IdentityRole).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d grants on the second install's identity tables to roles other than its identity role", n)
	}
	foreign, err := pgxpool.New(ctx, one.IdentityDSN)
	if err != nil {
		t.Fatal(err)
	}
	defer foreign.Close()
	_, err = foreign.Exec(ctx, "SELECT count(*) FROM "+pgx.Identifier{two.IdentitySchema, "accounts"}.Sanitize())
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Errorf("the first install's identity login read the second's accounts: %v", err)
	}
	if _, err := store.OpenIdentity(ctx, one.IdentityDSN, two.IdentitySchema, store.Options{SearchPath: two.IdentitySchema}); !errors.Is(err, store.ErrIdentityRole) {
		t.Errorf("an identity pool on another install's schema: %v, want ErrIdentityRole", err)
	}
}

// Adopting a pending connection as personal and adding another member to it, in two concurrent transactions, never
// both commit: whichever runs second waits for the first and is refused, in either order (no write skew between
// kelso_connection_scope_fixed and kelso_personal_members_owner_only).
func TestPersonalAdoptionRacesAMember(t *testing.T) {
	for _, adoptFirst := range []bool{true, false} {
		t.Run(fmt.Sprintf("adopt first %v", adoptFirst), func(t *testing.T) {
			db, _, _ := openBoth(t)
			ctx := context.Background()
			f := team.New(t, db)
			w := f.Workspace("one")
			alice := f.Member(w, f.Account("Alice"), "alice", "owner")
			bob := f.Member(w, f.Account("Bob"), "bob")
			group, con := ids.New(ids.PrefixBrokerGroup), ids.New(ids.PrefixConnection)
			for _, sql := range []string{
				`INSERT INTO broker_groups (workspace_id, id, name) SELECT $1, $3, 'default' WHERE $2::text IS NOT NULL`,
				`INSERT INTO connections (workspace_id, id, label, connector, connector_major, broker_group_id, status, origin)
				  VALUES ($1, $2, 'gh', 'github', 1, $3, 'pending', 'tunnel')`,
			} {
				if _, err := db.Admin.Exec(ctx, sql, w, con, group); err != nil {
					t.Fatal(err)
				}
			}
			adopt := func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE connections SET status = 'active', scope = 'personal', owner_user_id = $3
				  WHERE workspace_id = $1 AND id = $2`, w, con, alice)
				return err
			}
			add := func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access)
				  VALUES ($1, $2, $3, $4, 'read')`, w, ids.New(ids.PrefixMember), con, bob)
				return err
			}
			first, second := adopt, add
			if !adoptFirst {
				first, second = add, adopt
			}
			tx1, err := db.Admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx1.Rollback(ctx) }()
			tx2, err := db.Admin.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx2.Rollback(ctx) }()
			if err := first(tx1); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				err := second(tx2)
				if err == nil {
					err = tx2.Commit(ctx)
				}
				done <- err
			}()
			select { // the second either waits for the first (fixed) or has already gone ahead (the bug)
			case err := <-done:
				done <- err
			case <-time.After(300 * time.Millisecond):
			}
			if err := tx1.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err == nil {
				t.Fatal("a personal connection was adopted while another user became its member")
			}
		})
	}
}

// An identity login that is also a member of another install's identity role could read that install's accounts by
// schema-qualified names: OpenIdentity refuses it, as it refuses a member of kelso_app.
func TestIdentityLoginOfTwoInstallsRefused(t *testing.T) {
	ctx := context.Background()
	one, two := testkit.NewMigratedDB(t, migrations.FS), testkit.NewMigratedDB(t, migrations.FS)
	if _, err := one.Admin.Exec(ctx, fmt.Sprintf("GRANT %s TO %s", pgx.Identifier{two.IdentityRole}.Sanitize(),
		pgx.Identifier{one.IdentityRole}.Sanitize())); err != nil {
		t.Fatal(err)
	}
	if idn, err := store.OpenIdentity(ctx, one.IdentityDSN, one.IdentitySchema, store.Options{}); !errors.Is(err, store.ErrIdentityRole) {
		if err == nil {
			idn.Close()
		}
		t.Fatalf("an identity login that is a member of another install's identity role: %v, want ErrIdentityRole", err)
	}
}
