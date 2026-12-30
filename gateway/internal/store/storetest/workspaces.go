package storetest

import (
	"context"
	"testing"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/team"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// Workspace is a workspace with one owner, who is a member on both sides.
type Workspace struct {
	ID      ids.WorkspaceID
	Owner   ids.UserID
	Account string
	Handle  string // the owner's
}

// NewWorkspace creates a workspace as the product does (Store.CreateWorkspace), then its owner. provision may be nil.
func NewWorkspace(t testing.TB, db *testkit.DB, st *store.Store, handle string,
	provision func(context.Context, *store.Queries, ids.WorkspaceID) error) Workspace {
	t.Helper()
	idn, err := store.OpenIdentity(context.Background(), db.IdentityDSN, db.IdentitySchema, store.Options{MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer idn.Close()
	id, err := st.CreateWorkspace(context.Background(), idn, store.WorkspaceParams{Name: "Workspace of " + handle, Provision: provision})
	if err != nil {
		t.Fatal(err)
	}
	f := team.New(t, db)
	w := Workspace{ID: id, Account: f.Account(handle), Handle: handle}
	w.Owner = ids.UserID(f.Member(string(id), w.Account, handle, store.RoleOwner))
	return w
}

// TwoWorkspaces creates two workspaces in one database that differ in their ids only: both owners have the same handle,
// so code that finds a row by name without its workspace finds two, or the wrong one.
func TwoWorkspaces(t testing.TB, db *testkit.DB, st *store.Store,
	provision func(context.Context, *store.Queries, ids.WorkspaceID) error) (a, b Workspace) {
	t.Helper()
	return NewWorkspace(t, db, st, "owner", provision), NewWorkspace(t, db, st, "owner", provision)
}
