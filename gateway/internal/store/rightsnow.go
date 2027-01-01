package store

import (
	"context"
	"slices"
)

// HoldsNow reports whether user is an active member of wsp who holds, workspace-wide, any of perms, as q's transaction
// reads the records at this moment. A change that lets a machine in checks it where it writes: what a session's scopes
// or an earlier step-up said counts no more once a role is taken away or the membership disabled or left.
func HoldsNow(ctx context.Context, q *Queries, wsp, user string, perms ...Permission) (bool, error) {
	u, err := q.GetUser(ctx, wsp, user)
	if IsNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if u.Status != "active" {
		return false, nil
	}
	roles, err := q.ListUserRoles(ctx, wsp, user)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(roles, func(r ListUserRolesRow) bool {
		return r.Scope == "workspace" && slices.ContainsFunc(perms, func(p Permission) bool { return slices.Contains(r.Permissions, string(p)) })
	}), nil
}
