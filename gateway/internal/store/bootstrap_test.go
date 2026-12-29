package store_test

import (
	"context"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

func validParams() store.BootstrapParams {
	return store.BootstrapParams{
		WorkspaceName: "Home",
		OwnerHandle:   "alice",
		OwnerName:     "Alice",
		OwnerEmail:    "alice@kelso.test",
	}
}

// Bootstrap runs as kelso_app (not the owner, not BYPASSRLS; FORCE RLS applies) and seeds one workspace, one owner,
// the built-in roles and the owner binding (11 Tables).
func TestBootstrap(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	provisioned := false
	p := validParams()
	p.Provision = func(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID) error {
		got, err := q.CurrentWorkspace(ctx)
		if err != nil || got != string(wsp) {
			t.Errorf("Provision outside the workspace transaction: %q %v", got, err)
		}
		provisioned = true
		return nil
	}
	res, err := s.Bootstrap(ctx, p)
	if err != nil {
		t.Fatal(err)
	}
	if !provisioned || ids.Check(ids.PrefixWorkspace, string(res.WorkspaceID)) != nil || ids.Check(ids.PrefixUser, string(res.OwnerID)) != nil {
		t.Fatalf("res = %+v, provisioned = %v", res, provisioned)
	}
	wsp := string(res.WorkspaceID)
	err = s.WithWorkspace(ctx, res.WorkspaceID, func(q *store.Queries) error {
		tn, err := q.GetWorkspace(ctx, wsp)
		if err != nil || tn.Name != "Home" {
			t.Errorf("workspace %+v %v", tn, err)
		}
		u, err := q.GetUserByHandle(ctx, wsp, "alice")
		if err != nil || u.ID != string(res.OwnerID) || u.Status != "active" || u.Email == nil || *u.Email != "alice@kelso.test" {
			t.Errorf("owner %+v %v", u, err)
		}
		roles, err := q.ListRoles(ctx, wsp)
		if err != nil || len(roles) != len(store.BuiltinRoles) {
			t.Fatalf("roles %+v %v", roles, err)
		}
		for _, r := range roles {
			want := store.BuiltinRoles[r.Name]
			if !r.Builtin || len(r.Permissions) != len(want) {
				t.Errorf("role %s: %+v", r.Name, r)
			}
			for _, pm := range want {
				if !slices.Contains(r.Permissions, string(pm)) {
					t.Errorf("role %s lacks %s", r.Name, pm)
				}
			}
		}
		ur, err := q.ListUserRoles(ctx, wsp, string(res.OwnerID))
		if err != nil || len(ur) != 1 || ur[0].Name != store.RoleOwner || ur[0].Scope != "workspace" {
			t.Errorf("owner roles %+v %v", ur, err)
		}
		n, err := q.CountActiveRoleHolders(ctx, wsp, store.RoleOwner)
		if err != nil || n != 1 {
			t.Errorf("owners = %d %v", n, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	// Another workspace (or none) sees none of it.
	var other int
	if err := db.App.QueryRow(ctx, `SELECT count(*) FROM workspaces`).Scan(&other); err != nil || other != 0 {
		t.Fatalf("without kelso.workspace: %d %v", other, err)
	}
	err = s.WithWorkspace(ctx, newWorkspace(), func(q *store.Queries) error {
		if _, err := q.GetWorkspace(ctx, wsp); !store.IsNotFound(err) {
			t.Errorf("other workspace reads the workspace: %v", err)
		}
		if us, err := q.ListUsers(ctx, wsp); err != nil || len(us) != 0 {
			t.Errorf("other workspace lists %d users: %v", len(us), err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A failing Provision leaves no workspace behind.
func TestBootstrapIsAtomic(t *testing.T) {
	ctx := context.Background()
	db, s := open(t, 2)
	boom := errors.New("boom")
	p := validParams()
	p.Provision = func(context.Context, *store.Queries, ids.WorkspaceID) error { return boom }
	if _, err := s.Bootstrap(ctx, p); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	var n int
	if err := db.Admin.QueryRow(ctx, `SELECT (SELECT count(*) FROM workspaces) + (SELECT count(*) FROM users) + (SELECT count(*) FROM roles)`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left: %d %v", n, err)
	}
}

func TestBootstrapValidation(t *testing.T) {
	_, s := open(t, 1)
	for _, tc := range []struct {
		name string
		mod  func(*store.BootstrapParams)
		ok   bool
	}{
		{"valid", func(*store.BootstrapParams) {}, true},
		{"owner account", func(p *store.BootstrapParams) { p.OwnerAccount = "acc_aaaaaaaaaaaaaaaaaaaaaaaaaa" }, true},
		{"owner account not an account", func(p *store.BootstrapParams) { p.OwnerAccount = "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa" }, false},
		{"no workspace name", func(p *store.BootstrapParams) { p.WorkspaceName = "" }, false},
		{"bad handle", func(p *store.BootstrapParams) { p.OwnerHandle = "Alice" }, false},
		{"handle starts with dot", func(p *store.BootstrapParams) { p.OwnerHandle = ".a" }, false},
		{"empty handle", func(p *store.BootstrapParams) { p.OwnerHandle = "" }, false},
		{"nul in name", func(p *store.BootstrapParams) { p.OwnerName = "a\x00b" }, false},
		{"invalid utf-8", func(p *store.BootstrapParams) { p.WorkspaceName = "\xff" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := validParams()
			tc.mod(&p)
			_, err := s.Bootstrap(context.Background(), p)
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, store.ErrBootstrapInvalid)) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestValidateRelyingParty(t *testing.T) {
	for _, tc := range []struct {
		name, rp, origin string
		ok               bool
	}{
		{"valid", "kelso.test", "https://gw.kelso.test", true},
		{"rp is origin host", "gw.kelso.test", "https://gw.kelso.test", true},
		{"localhost http", "localhost", "http://localhost:8443", true},
		{"localhost subdomain", "localhost", "http://gw.localhost", true},
		{"http not local", "kelso.test", "http://gw.kelso.test", false},
		{"origin with path", "kelso.test", "https://gw.kelso.test/x", false},
		{"origin with user", "kelso.test", "https://u@gw.kelso.test", false},
		{"origin trailing slash", "kelso.test", "https://gw.kelso.test/", false},
		{"rp not a suffix", "other.test", "https://gw.kelso.test", false},
		{"rp partial label", "so.test", "https://gw.kelso.test", false},
		{"rp ip", "127.0.0.1", "https://127.0.0.1", false},
		{"http ip loopback", "localhost", "http://127.0.0.1:8443", false},
		{"ipv6 origin", "localhost", "https://[::1]", false},
		{"rp tld", "test", "https://kelso.test", false},
		{"rp empty", "", "https://gw.kelso.test", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := store.ValidateRelyingParty(tc.rp, tc.origin)
			if tc.ok != (err == nil) || (!tc.ok && !errors.Is(err, store.ErrBootstrapInvalid)) {
				t.Fatalf("err = %v, want ok=%v", err, tc.ok)
			}
		})
	}
}
