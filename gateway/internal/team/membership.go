package team

import (
	"context"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

// Membership implements core.Membership on the workspace store: who may see a connection (catalog visibility, pipeline
// step 2, the approver resolver and policy read it). It only narrows who sees a connection:
//
//   - a personal connection is visible only to chains rooted at its owner, while the owner is an active member (the
//     catalog's own check and the policy engine's invariant stay);
//
//   - a shared connection that lists no members is visible to every chain of a person of the workspace;
//
//   - a shared connection that lists members is visible only to chains rooted at a listed user, or at a user holding
//     a listed role workspace-wide, while that user is an active member. A member who leaves stays listed (the leave
//     procedure keeps the row), so a list whose members all left admits nobody; it never becomes "no list".
//
//   - a chain of an agent of the workspace sees the shared connections that the agent was given, by id or all of them, and of
//     those that list members only the ones that list the agent itself. It never sees a personal one.
//
// A chain with any other root sees nothing. An unknown connection, or any error, is not visible (the catalog fails closed).
type Membership struct {
	st *store.Store
}

var _ core.Membership = (*Membership)(nil)

// NewMembership returns the membership port over st.
func NewMembership(st *store.Store) *Membership { return &Membership{st: st} }

// Visible implements core.Membership.
func (m *Membership) Visible(ctx context.Context, p core.Principal, con core.ConnectionID) (bool, error) {
	root := p.Root()
	if root == "" || p.Workspace == "" {
		return false, nil
	}
	var rows []store.MemberVisibilityRow
	if err := m.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		var err error
		rows, err = q.MemberVisibility(ctx, string(root), string(p.Workspace), string(con))
		return err
	}); err != nil {
		return false, err
	}
	if len(rows) != 1 {
		return false, nil
	}
	r := rows[0]
	switch root.Kind() {
	case ids.KindUser:
		switch {
		case r.Scope == "personal":
			return r.Active && r.OwnerUserID != nil && *r.OwnerUserID == string(root), nil
		case !r.Listed:
			return true, nil
		}
		return r.Active && r.Member, nil
	case ids.KindAgent:
		return r.Scope == "shared" && r.Given && (!r.Listed || r.Member), nil
	}
	return false, nil
}

// Personal implements core.Membership: a personal connection's owner.
func (m *Membership) Personal(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (core.UserID, bool, error) {
	var rows []store.MemberVisibilityRow
	if err := m.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		var err error
		rows, err = q.MemberVisibility(ctx, "", string(wsp), string(con))
		return err
	}); err != nil {
		return "", false, err
	}
	if len(rows) != 1 || rows[0].Scope != "personal" || rows[0].OwnerUserID == nil {
		return "", false, nil
	}
	return core.UserID(*rows[0].OwnerUserID), true, nil
}
