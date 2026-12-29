// Package team holds the test fixtures of team mode (29 Workspaces and teams): workspaces,
// accounts, memberships on both sides (the workspace's users row and the identity schema's index), managed users,
// invites and the one-sided states the two-sided membership check must refuse. Fixtures write through the test
// database's admin pool, as a test's setup does; the code under test reads through its own pools.
package team

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"viakelso.com/kelso/conformance/testkit"
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewID returns a fresh id with the prefix ("acc_", "usr_", …), in the gateway's id format.
func NewID(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + strings.ToLower(enc.EncodeToString(b[:]))
}

// T is a team fixture on one test database.
type T struct {
	t  testing.TB
	db *testkit.DB
}

// New returns the fixtures of db.
func New(t testing.TB, db *testkit.DB) *T { return &T{t: t, db: db} }

func (f *T) exec(sql string, args ...any) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := f.db.Admin.Exec(ctx, sql, args...); err != nil {
		f.t.Fatalf("team: %v\n%s", err, sql)
	}
}

func (f *T) ident(table string) string { return pgx.Identifier{f.db.IdentitySchema, table}.Sanitize() }

// Exec runs a test's own setup statement through the admin pool, for the states the fixtures above don't name
// (tests outside the store reach SQL only through this package).
func (f *T) Exec(sql string, args ...any) {
	f.t.Helper()
	f.exec(sql, args...)
}

// Count runs a SELECT count(*) statement through the admin pool and returns the count.
func (f *T) Count(sql string, args ...any) int {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var n int
	if err := f.db.Admin.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
		f.t.Fatalf("team: %v\n%s", err, sql)
	}
	return n
}

// Ident quotes table as a table of the identity schema.
func (f *T) Ident(table string) string { return f.ident(table) }

// Workspace creates a workspace with slug (a DNS label) and returns its id.
func (f *T) Workspace(slug string) string {
	f.t.Helper()
	id := NewID("wsp_")
	f.exec(`INSERT INTO workspaces (workspace_id, name, slug) VALUES ($1, $2, $2)`, id, slug)
	return id
}

// Account creates an active account and returns its id.
func (f *T) Account(name string) string {
	f.t.Helper()
	id := NewID("acc_")
	f.exec(`INSERT INTO `+f.ident("accounts")+` (id, display_name) VALUES ($1, $2)`, id, name)
	return id
}

// role returns the id of the workspace's role name, creating it when missing.
func (f *T) role(wsp, name string) string {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	f.exec(`INSERT INTO roles (workspace_id, id, name, builtin) VALUES ($1, $2, $3, true) ON CONFLICT (workspace_id, name) DO NOTHING`,
		wsp, NewID("rol_"), name)
	var id string
	if err := f.db.Admin.QueryRow(ctx, `SELECT id FROM roles WHERE workspace_id = $1 AND name = $2`, wsp, name).Scan(&id); err != nil {
		f.t.Fatalf("team: role %s: %v", name, err)
	}
	return id
}

// user inserts a users row (account may be "") with the roles.
func (f *T) user(wsp, account, handle string, roles []string) string {
	f.t.Helper()
	id := NewID("usr_")
	var acc any
	if account != "" {
		acc = account
	}
	f.exec(`INSERT INTO users (workspace_id, id, handle, display_name, account_id) VALUES ($1, $2, $3, $3, $4)`, wsp, id, handle, acc)
	for _, r := range roles {
		f.exec(`INSERT INTO role_bindings (workspace_id, id, user_id, role_id) VALUES ($1, $2, $3, $4)`, wsp, NewID("rbd_"), id, f.role(wsp, r))
	}
	return id
}

// Member makes account an active member of wsp on both sides (the workspace side first, then the index, as 29
// orders the writes) and returns the membership's user id.
func (f *T) Member(wsp, account, handle string, roles ...string) string {
	f.t.Helper()
	u := f.user(wsp, account, handle, roles)
	f.exec(`INSERT INTO `+f.ident("memberships")+` (account_id, workspace_id, user_id) VALUES ($1, $2, $3)`, account, wsp, u)
	return u
}

// WorkspaceOnly writes the users row of a membership without its index row: a one-sided membership.
func (f *T) WorkspaceOnly(wsp, account, handle string, roles ...string) string {
	f.t.Helper()
	return f.user(wsp, account, handle, roles)
}

// IndexOnly writes an index row that names user, whatever the workspace side holds: a one-sided membership when no
// such users row exists or it names another account.
func (f *T) IndexOnly(wsp, account, user string) {
	f.t.Helper()
	f.exec(`INSERT INTO `+f.ident("memberships")+` (account_id, workspace_id, user_id) VALUES ($1, $2, $3)`, account, wsp, user)
}

// ManagedUser creates a user without an account (27 The managed user).
func (f *T) ManagedUser(wsp, handle string, roles ...string) string {
	f.t.Helper()
	return f.user(wsp, "", handle, roles)
}

// Disable sets a user's status to disabled (the index row stays active).
func (f *T) Disable(wsp, user string) {
	f.t.Helper()
	f.exec(`UPDATE users SET status = 'disabled' WHERE workspace_id = $1 AND id = $2`, wsp, user)
}

// Leave runs the data side of the leave procedure: the users row becomes left and the index row ends.
func (f *T) Leave(wsp, user string) {
	f.t.Helper()
	f.exec(`UPDATE users SET status = 'left' WHERE workspace_id = $1 AND id = $2`, wsp, user)
	f.exec(`UPDATE `+f.ident("memberships")+` SET status = 'ended', ended_at = now() WHERE workspace_id = $1 AND user_id = $2`, wsp, user)
}

// Invite creates an open invitation to role, by createdBy, and returns its id and token ("kelso_inv_…"; only its
// SHA-256 is stored, as 29 requires).
func (f *T) Invite(wsp, role, createdBy string, ttl time.Duration) (id, token string) {
	f.t.Helper()
	id = NewID("inv_")
	var b [32]byte
	_, _ = rand.Read(b[:])
	token = "kelso_inv_" + strings.ToLower(enc.EncodeToString(b[:]))
	h := sha256.Sum256([]byte(token))
	f.exec(`INSERT INTO invites (workspace_id, id, secret_hash, role_id, created_by, expires_at) VALUES ($1, $2, $3, $4, $5, now() + $6::interval)`,
		wsp, id, h[:], f.role(wsp, role), createdBy, ttl.String())
	f.exec(`INSERT INTO `+f.ident("credential_locators")+` (public_id, kind, workspace_id, expires_at) VALUES ($1, 'invite', $2, now() + $3::interval)`,
		id, wsp, ttl.String())
	return id, token
}
