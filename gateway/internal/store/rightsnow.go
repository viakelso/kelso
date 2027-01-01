package store

import (
	"context"
	"slices"
)

// HoldMember holds user's row until q's transaction ends, for what it reads of the user's rights (UserHoldForReading),
// and returns their status, "" for nobody. A transaction that reads rights and then locks a token or a host calls it
// before those locks, so that it never waits for a lock while holding one that a change of the user waits for.
func HoldMember(ctx context.Context, q *Queries, wsp, user string) (string, error) {
	rows, err := q.UserHoldForReading(ctx, wsp, user)
	if err != nil || len(rows) != 1 {
		return "", err
	}
	return rows[0], nil
}

// HoldsNow reports whether user is an active member of wsp who holds, workspace-wide, any of perms, as q's transaction
// reads the records at this moment. A change that lets a machine in checks it where it writes: what a session's scopes
// or an earlier step-up said counts no more once a role is taken away or the membership disabled or left. The user's
// row is held (HoldMember) before the roles are read: a change of the user's roles or status that is under way is
// waited for and counts, and one that comes later waits until this transaction has written what it lets in.
func HoldsNow(ctx context.Context, q *Queries, wsp, user string, perms ...Permission) (bool, error) {
	status, err := HoldMember(ctx, q, wsp, user)
	if err != nil || status != "active" {
		return false, err
	}
	roles, err := q.ListUserRoles(ctx, wsp, user)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(roles, func(r ListUserRolesRow) bool {
		return r.Scope == "workspace" && slices.ContainsFunc(perms, func(p Permission) bool { return slices.Contains(r.Permissions, string(p)) })
	}), nil
}
