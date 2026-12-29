package approvals

import (
	"context"
	"errors"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// Resolver implements core.ApproverResolver over the workspace's users (08 Who may decide, Team mode).
//
// A spec resolves to the active users it names: by workspace-wide role, by user list, and the connection's owner
// when it sets connection_owner; a spec without any of them is the default, the workspace's owners. On a personal
// connection the owner alone decides, whatever the spec names (14 Shared and personal connections): the
// resolver returns the owner, and a spec the owner alone can't meet (a quorum above one, or an owner who is no longer
// active) is refused with no_eligible_approver rather than held. A spec whose users can't reach its quorum is refused
// the same way, so no approval waits for people who don't exist.
type Resolver struct {
	store *store.Store
}

var _ core.ApproverResolver = (*Resolver)(nil)

// NewResolver returns the resolver over st.
func NewResolver(st *store.Store) *Resolver { return &Resolver{store: st} }

// errNoApprover is the refusal of a spec nobody, or too few, can meet.
func errNoApprover(why string) *kelso.Error { return kelso.New(problem.NoEligibleApprover, why) }

// Resolve implements core.ApproverResolver. con may be empty: a change held for the workspace (the two-person rule)
// names no connection.
func (r *Resolver) Resolve(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID, spec core.ApproverSpec) ([]core.UserID, error) {
	var out []core.UserID
	err := r.store.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		var err error
		out, err = resolve(ctx, q, wsp, con, spec)
		return err
	})
	var ke *kelso.Error
	switch {
	case errors.As(err, &ke):
		return nil, ke
	case err != nil:
		return nil, internal("resolve approvers", err)
	}
	return out, nil
}

// resolve is Resolve inside the caller's transaction.
func resolve(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, con core.ConnectionID, spec core.ApproverSpec) ([]core.UserID, error) {
	var owner core.UserID
	personal := false
	if con != "" {
		rows, err := q.ApprovalConnectionOwner(ctx, string(wsp), string(con))
		if err != nil {
			return nil, err
		}
		if len(rows) == 0 {
			return nil, kelso.New(problem.NotFound, "connection")
		}
		if rows[0].OwnerUserID != nil {
			owner = core.UserID(*rows[0].OwnerUserID)
		}
		personal = rows[0].Scope == "personal"
	}
	users, err := q.ApprovalActiveUsers(ctx, string(wsp))
	if err != nil {
		return nil, err
	}
	active := func(u core.UserID) bool {
		return slices.ContainsFunc(users, func(x store.ApprovalActiveUsersRow) bool { return x.ID == string(u) })
	}
	need := max(1, spec.Min)
	if personal {
		if need > 1 {
			return nil, errNoApprover("a personal connection's approvals are decided by its owner alone")
		}
		if owner == "" || !active(owner) {
			return nil, errNoApprover("the personal connection's owner is not an active member")
		}
		return []core.UserID{owner}, nil
	}
	var out []core.UserID
	for _, x := range users {
		if inSpec(spec, core.UserID(x.ID), x.Roles, owner) {
			out = append(out, core.UserID(x.ID))
		}
	}
	if len(out) < need {
		return nil, errNoApprover("fewer users than the rule's quorum may decide this call")
	}
	return out, nil
}
