package store_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
)

// A workspace set up without an owner has every role, and no user.
func TestCreateWorkspaceHasNoOwner(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	var provisioned ids.WorkspaceID
	wsp, err := s.CreateWorkspace(ctx, store.WorkspaceParams{Name: "Acme", Slug: "acme",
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

	if _, err := s.CreateWorkspace(ctx, store.WorkspaceParams{Name: "Other", Slug: "acme"}); !store.IsUniqueViolation(err) {
		t.Errorf("a slug in use: %v", err)
	}
	for _, p := range []store.WorkspaceParams{{}, {Name: "x", Slug: "-x"}} {
		if _, err := s.CreateWorkspace(ctx, p); !errors.Is(err, store.ErrBootstrapInvalid) {
			t.Errorf("%+v: %v", p, err)
		}
	}
	boom := errors.New("boom")
	if _, err := s.CreateWorkspace(ctx, store.WorkspaceParams{Name: "x",
		Provision: func(context.Context, *store.Queries, ids.WorkspaceID) error { return boom }}); !errors.Is(err, boom) {
		t.Errorf("a failing Provision: %v", err)
	}
	var n int
	if err := db.Admin.QueryRow(ctx, `SELECT count(*) FROM workspaces`).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d workspaces after the refusals, want 1: %v", n, err)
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

	if err := idn.DropLocator(ctx, store.LocatorInvite, "same"); err != nil {
		t.Fatal(err)
	}
	locate(store.LocatorInvite, "same", "")
	locate(store.LocatorPAT, "same", b.ID)
	if err := idn.DropLocator(ctx, store.LocatorInvite, "same"); err != nil {
		t.Errorf("dropping it twice: %v", err)
	}
	// The sweep takes what expired and nothing else: a locator without an expiry is a join token's or a broker CA's.
	if err := idn.AddLocator(ctx, store.LocatorPAT, "lasting", a.ID, nil); err != nil {
		t.Fatal(err)
	}
	if n, err := idn.SweepLocators(ctx, exp.Add(-time.Minute)); n != 0 || err != nil {
		t.Errorf("a sweep before the expiry: %d %v", n, err)
	}
	if n, err := idn.SweepLocators(ctx, exp.Add(time.Minute)); n != int64(len(kinds)-1) || err != nil {
		t.Errorf("a sweep after the expiry: %d %v", n, err)
	}
	locate(store.LocatorPAT, "same", "")
	locate(store.LocatorPAT, "lasting", a.ID)
	// What an unauthenticated request can send is unknown, never a database error.
	for _, id := range []string{"", "unknown", "a\x00b", "\xff", strings.Repeat("a", 201)} {
		locate(store.LocatorPAT, id, "")
	}
}
