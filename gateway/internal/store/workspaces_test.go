package store_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A workspace set up without an owner has every role, and no user.
func TestCreateWorkspaceHasNoOwner(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	idn := openIdentity(t, db)
	var provisioned ids.WorkspaceID
	wsp, err := s.CreateWorkspace(ctx, idn, store.WorkspaceParams{Name: "Acme", Slug: "acme",
		Provision: func(_ context.Context, _ *store.Queries, id ids.WorkspaceID) error { provisioned = id; return nil }})
	if err != nil || provisioned != wsp {
		t.Fatalf("workspace %q, provisioned %q: %v", wsp, provisioned, err)
	}
	err = s.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		if w, err := q.GetWorkspace(ctx, string(wsp)); err != nil || w.Name != "Acme" || w.Slug != "acme" {
			t.Errorf("workspace %+v %v", w, err)
		}
		if roles, err := q.ListRoles(ctx, string(wsp)); err != nil || len(roles) != len(store.BuiltinRoles) {
			t.Errorf("%d roles: %v", len(roles), err)
		}
		if us, err := q.ListUsers(ctx, string(wsp)); err != nil || len(us) != 0 {
			t.Errorf("%d users: %v", len(us), err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := s.CreateWorkspace(ctx, idn, store.WorkspaceParams{Name: "Other", Slug: "acme"}); !store.IsUniqueViolation(err) {
		t.Errorf("a slug in use: %v", err)
	}
	for _, p := range []store.WorkspaceParams{{}, {Name: "x", Slug: "-x"}} {
		if _, err := s.CreateWorkspace(ctx, idn, p); !errors.Is(err, store.ErrBootstrapInvalid) {
			t.Errorf("%+v: %v", p, err)
		}
	}
	boom := errors.New("boom")
	if _, err := s.CreateWorkspace(ctx, idn, store.WorkspaceParams{Name: "x",
		Provision: func(context.Context, *store.Queries, ids.WorkspaceID) error { return boom }}); !errors.Is(err, boom) {
		t.Errorf("a failing Provision: %v", err)
	}
	var n int
	if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM workspaces`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d workspaces after the refusals, want 1: %v", n, err)
	}
	if l, err := idn.Workspaces(ctx); err != nil || !slices.Contains(l, wsp) {
		t.Errorf("the directory lists %v, want %s among them: %v", l, wsp, err)
	}
	idn.Close()
	if _, err := s.CreateWorkspace(ctx, idn, store.WorkspaceParams{Name: "x"}); err == nil {
		t.Error("a workspace was made without its row in the directory")
	}
}

// A row of the directory is added once, stays while it is young, for its workspace may be in the making, and goes after.
func TestWorkspaceDirectory(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	idn := openIdentity(t, db)
	wsp := storetest.NewWorkspace(t, db, s, "owner", nil).ID
	never := ids.WorkspaceID(ids.New(ids.PrefixWorkspace))
	for range 2 {
		if err := idn.AddWorkspace(ctx, never); err != nil {
			t.Fatal(err)
		}
	}
	if err := idn.AddWorkspace(ctx, "usr_x"); !errors.Is(err, store.ErrBadWorkspace) {
		t.Errorf("an id of something else: %v", err)
	}
	for id, want := range map[ids.WorkspaceID]bool{wsp: true, never: false} {
		if ok, err := s.WorkspaceExists(ctx, id); err != nil || ok != want {
			t.Errorf("%s exists: %v %v, want %v", id, ok, err, want)
		}
	}
	if dropped, err := idn.DropWorkspace(ctx, never, time.Hour); err != nil || dropped {
		t.Errorf("a young row: dropped %v %v", dropped, err)
	}
	if _, err := db.Admin.Exec(ctx, `UPDATE `+db.IdentitySchema+`.workspace_directory SET created_at = now() - interval '2 hours'`); err != nil {
		t.Fatal(err)
	}
	if dropped, err := idn.DropWorkspace(ctx, never, time.Hour); err != nil || !dropped {
		t.Errorf("an old row: dropped %v %v", dropped, err)
	}
	if l, err := idn.Workspaces(ctx); err != nil || !slices.Equal(l, []ids.WorkspaceID{wsp}) {
		t.Errorf("the directory lists %v, want %s: %v", l, wsp, err)
	}
}

// The search for entries without a number answers for the workspaces it is asked about with ids only. No search leaves a
// workspace set in its transaction, neither after it returned nor after it failed.
func TestAuditWork(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 1)
	a, b := storetest.TwoWorkspaces(t, db, s, nil)
	c := storetest.NewWorkspace(t, db, s, "carol", nil)
	entry := func(wsp ids.WorkspaceID, id string) {
		if _, err := db.Admin.Exec(ctx, `INSERT INTO audit_entries (workspace_id, id, kind, body, entry, salt, commit_hash, leaf_hash, created_at)
			VALUES ($1, $2, 'system', '{}', '{}', $3, $3, $3, now())`, string(wsp), id, make([]byte, 32)); err != nil {
			t.Fatal(err)
		}
	}
	for _, w := range []ids.WorkspaceID{b.ID, c.ID} {
		entry(w, ids.New(ids.PrefixAuditEntry))
		entry(w, ids.New(ids.PrefixAuditEntry))
	}
	got, err := s.AuditWork(ctx, []ids.WorkspaceID{a.ID, b.ID}, time.Now()) // c isn't asked about
	if err != nil || !slices.Equal(got, []ids.WorkspaceID{b.ID}) {
		t.Errorf("found %v, want %s: %v", got, b.ID, err)
	}

	// A log without unnumbered entries has work once it grew past its last checkpoint and that one is old enough.
	now := time.Now()
	for _, c := range []struct {
		what   string
		size   int
		signed []time.Duration // the age of a checkpoint of each size from 1 on
		found  bool
	}{
		{"never signed", 1, nil, true},
		{"covered", 1, []time.Duration{time.Hour}, false},
		{"grew, the checkpoint is due", 2, []time.Duration{time.Hour}, true},
		{"grew, not due yet", 2, []time.Duration{time.Second}, false},
		{"only an older checkpoint is old", 3, []time.Duration{time.Hour, time.Second}, false},
	} {
		w := storetest.NewWorkspace(t, db, s, "dave", nil).ID
		if _, err := db.Admin.Exec(ctx, `INSERT INTO audit_heads (workspace_id, seq, prev_hash, tree_size) VALUES ($1, $2, '', $2)
			ON CONFLICT (workspace_id) DO UPDATE SET seq = $2, tree_size = $2`, string(w), c.size); err != nil {
			t.Fatal(err)
		}
		for i, age := range c.signed {
			if _, err := db.Admin.Exec(ctx, `INSERT INTO audit_checkpoints (workspace_id, id, tree_size, root_hash, signed_note, created_at)
				VALUES ($1, $2, $3, '', '', $4)`, string(w), ids.New(ids.PrefixCheckpoint), i+1, now.Add(-age)); err != nil {
				t.Fatal(err)
			}
		}
		if got, err := s.AuditWork(ctx, []ids.WorkspaceID{w}, now.Add(-time.Minute)); err != nil || (len(got) == 1) != c.found {
			t.Errorf("%s: found %v, %v", c.what, got, err)
		}
	}

	calls := []string{`SELECT kelso_audit_work($1, now())`, `SELECT kelso_notify_work($1, now())`, `SELECT kelso_open_executions($1)`,
		`SELECT kelso_open_starts($1)`}
	asked := []string{string(a.ID), string(b.ID)}
	inTx := func(when string, do func(tx pgx.Tx)) {
		t.Helper()
		tx, err := db.App.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		do(tx)
		var set string
		var seen int
		if err := tx.QueryRow(ctx, `SELECT coalesce(current_setting('kelso.workspace', true), ''), (SELECT count(*) FROM workspaces)`).Scan(&set, &seen); err != nil || set != "" || seen != 0 {
			t.Errorf("%s: workspace %q is set and %d are visible: %v", when, set, seen, err)
		}
	}
	for _, call := range calls {
		inTx("after "+call, func(tx pgx.Tx) {
			if _, err := tx.Exec(ctx, call, asked); err != nil {
				t.Fatal(err)
			}
		})
	}
	// Each fails once a workspace is set.
	if _, err := db.Admin.Exec(ctx, `ALTER TABLE audit_entries RENAME TO gone; ALTER TABLE approvals RENAME TO gone_too;
		ALTER TABLE notify_settings RENAME TO gone_as_well; ALTER TABLE call_starts RENAME TO gone_too_far`); err != nil {
		t.Fatal(err)
	}
	for _, call := range calls {
		inTx("after a failed "+call, func(tx pgx.Tx) {
			sp, err := tx.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := sp.Exec(ctx, call, asked); err == nil {
				t.Fatal("it ran without its table")
			}
			if err := sp.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// With several workspaces in the database, the application role still sees none until it names one, and then that one.
func TestAppRoleCannotListWorkspaces(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	a, b := storetest.TwoWorkspaces(t, db, s, nil)
	for _, tc := range []struct{ name, setting, want string }{
		{"none", "", ""}, {"first", string(a.ID), string(a.ID)}, {"second", string(b.ID), string(b.ID)},
	} {
		tx, err := db.App.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if tc.setting != "" {
			if _, err := tx.Exec(ctx, `SELECT set_config('kelso.workspace', $1, true)`, tc.setting); err != nil {
				t.Fatal(err)
			}
		}
		for _, table := range []string{"workspaces", "users", "roles"} {
			var got string
			if err := tx.QueryRow(ctx, `SELECT coalesce(string_agg(DISTINCT workspace_id, ','), '') FROM `+table).Scan(&got); err != nil || got != tc.want {
				t.Errorf("%s set, %s: rows of %q, want %q (%v)", tc.name, table, got, tc.want, err)
			}
		}
		_ = tx.Rollback(ctx)
	}
}

// A credential is found in the workspace it was added for, under its own kind, until it is dropped.
func TestLocate(t *testing.T) {
	ctx := context.Background()
	db, st, idn := openBoth(t)
	a, b := storetest.TwoWorkspaces(t, db, st, nil)
	exp := time.Now().Add(time.Hour)
	locate := func(kind store.LocatorKind, id string, want ids.WorkspaceID) {
		t.Helper()
		got, err := idn.Locate(ctx, kind, id)
		if got != want || (want == "") != errors.Is(err, store.ErrNoLocator) || (want != "" && err != nil) {
			t.Errorf("%s %.40q: %q %v, want %q", kind, id, got, err, want)
		}
	}
	kinds := []store.LocatorKind{store.LocatorRefreshToken, store.LocatorPAT, store.LocatorDeviceCode, store.LocatorUserCode,
		store.LocatorAuthorizationCode, store.LocatorJoinToken, store.LocatorInvite, store.LocatorEnrolCode,
		store.LocatorAppClient, store.LocatorOAuthFlow, store.LocatorBrokerCA}
	for i, k := range kinds { // one public id under every kind, in alternating workspaces
		w := []storetest.Workspace{a, b}[i%2]
		if err := idn.AddLocator(ctx, k, "same", w.ID, &exp); err != nil {
			t.Fatalf("%s: %v", k, err)
		}
	}
	for i, k := range kinds {
		locate(k, "same", []storetest.Workspace{a, b}[i%2].ID)
	}

	if err := idn.AddLocator(ctx, store.LocatorPAT, "same", a.ID, nil); !store.IsUniqueViolation(err) {
		t.Errorf("a locator was moved to another workspace: %v", err)
	}
	locate(store.LocatorPAT, "same", b.ID)
	if err := idn.AddLocator(ctx, store.LocatorPAT, "x", "wsp_", nil); !errors.Is(err, store.ErrBadWorkspace) {
		t.Errorf("malformed workspace: %v", err)
	}
	if err := idn.AddLocator(ctx, "password", "x", a.ID, nil); err == nil {
		t.Error("an unknown kind was accepted")
	}

	if err := idn.DropLocator(ctx, store.LocatorInvite, "same", a.ID); err != nil {
		t.Fatal(err)
	}
	locate(store.LocatorInvite, "same", "")
	locate(store.LocatorPAT, "same", b.ID)
	if err := idn.DropLocator(ctx, store.LocatorInvite, "same", a.ID); err != nil {
		t.Errorf("dropping it twice: %v", err)
	}
	// The sweep takes what expired and nothing else: a locator without an expiry is a join token's or a broker CA's.
	if err := idn.AddLocator(ctx, store.LocatorPAT, "lasting", a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := idn.SweepLocators(ctx, time.Since(exp)+time.Minute); n != 0 || err != nil {
		t.Errorf("a sweep before the expiry: %d %v", n, err)
	}
	if n, err := idn.SweepLocators(ctx, time.Since(exp)-time.Minute); n != int64(len(kinds)-1) || err != nil {
		t.Errorf("a sweep after the expiry: %d %v", n, err)
	}
	locate(store.LocatorPAT, "same", "")
	locate(store.LocatorPAT, "lasting", a.ID)
	// What an unauthenticated request can send is unknown, never a database error.
	for _, id := range []string{"", "unknown", "a\x00b", "\xff", strings.Repeat("a", 201)} {
		locate(store.LocatorPAT, id, "")
	}
}
