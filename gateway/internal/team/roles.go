package team

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// RoleChange is what a role change did.
type RoleChange struct {
	// Offered is set when an owner offered the owner role: the grantee holds it once they take it with a step-up of
	// their own (the same request, made by the grantee), before the offer expires.
	Offered bool
	// Changed is false when the user already held (or didn't hold) the role.
	Changed bool
}

// SetRole implements core.TeamService (see GrantRole and RevokeRole).
func (s *Service) SetRole(ctx context.Context, p core.Principal, id core.UserID, role string, on bool) error {
	var err error
	if on {
		_, err = s.GrantRole(ctx, p, id, role)
	} else {
		_, err = s.RevokeRole(ctx, p, id, role)
	}
	return err
}

// GrantRole gives a user a built-in role (14 Roles). Owners and admins give the roles below owner, an admin never
// to an owner. Owner takes two people (14: "transfer needs step-up by both"): an owner offers it to an admin, and
// the admin takes it by making the same request for themselves. The route asks both for a step-up.
func (s *Service) GrantRole(ctx context.Context, p core.Principal, id core.UserID, role string) (RoleChange, error) {
	if !builtinRole(role) {
		return RoleChange{}, kelso.New(problem.NotFound, "role")
	}
	var out RoleChange
	var held *MemberChange
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		c, err := managerOf(ctx, q, p)
		if err != nil {
			return err
		}
		t, err := lockTarget(ctx, q, p.Workspace, id)
		if err != nil {
			return err
		}
		if t.status != core.UserActive {
			return kelso.New(problem.Conflict, "the user isn't an active member")
		}
		if slices.Contains(t.roles, role) {
			return nil
		}
		if err := ownerStepUp(ctx, t, role); err != nil {
			return err
		}
		if role == store.RoleOwner {
			return s.ownerGrant(ctx, q, p, c, t, &out, &held)
		}
		if t.owner() && !c.owner() {
			return kelso.New(problem.LevelRequired, "only an owner changes an owner")
		}
		// Giving another member admin is held under the two-person rule.
		if managerRole(role) && id != c.id {
			if held, err = s.gated(ctx, q, p, MemberChange{Change: MemberGrant, User: id, Role: role}); err != nil || held != nil {
				return err
			}
		}
		if err := grant(ctx, q, p.Workspace, id, role); err != nil {
			return err
		}
		out.Changed = true
		// An admin may give themselves a role below owner (approver, auditor). It is its own event, actor and target
		// the same user, so owners see it apart from other changes.
		if id == c.id {
			return s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserRoleSelfGranted,
				map[string]any{"user": string(id), "role": role, "change": "granted"})
		}
		return s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserRoleChanged,
			map[string]any{"user": string(id), "role": role, "change": "granted"})
	})
	if err == nil && held != nil {
		return RoleChange{}, s.hold(ctx, p, held)
	}
	return out, internal(err)
}

// ownerGrant offers owner (the caller is an owner, the grantee an admin) or takes an offer (the caller is the
// grantee). The offer is held under the two-person rule (*held); taking it is the grantee's own act on an offer
// already made.
func (s *Service) ownerGrant(ctx context.Context, q *store.Queries, p core.Principal, c caller, t target, out *RoleChange,
	held **MemberChange) error {
	now := s.now()
	if c.id == t.id {
		offers, err := q.TeamTakeOwnerOffer(ctx, string(p.Workspace), string(t.id))
		if err != nil {
			return err
		}
		if len(offers) != 1 || !now.Before(offers[0].ExpiresAt) || !slices.Contains(t.roles, store.RoleAdmin) {
			return kelso.New(problem.LevelRequired, "owner is granted by an owner's offer to an admin, which this user doesn't hold (or it expired)")
		}
		// The offer is the offering owner's act: it holds only while they are an active owner. The owner bindings'
		// lock orders this check after a demotion, disable or leave of the offerer that committed first, and before
		// one that hasn't (each takes the lock).
		if _, err := q.TeamLockOwnerBindings(ctx, string(p.Workspace)); err != nil {
			return err
		}
		if ok, err := activeOwner(ctx, q, p.Workspace, core.UserID(offers[0].OfferedBy)); err != nil || !ok {
			if err != nil {
				return err
			}
			return kelso.New(problem.LevelRequired, "the owner who offered the role is no active owner any more")
		}
		if err := grant(ctx, q, p.Workspace, t.id, store.RoleOwner); err != nil {
			return err
		}
		out.Changed = true
		return s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserRoleChanged,
			map[string]any{"user": string(t.id), "role": store.RoleOwner, "change": "granted", "offered_by": offers[0].OfferedBy})
	}
	if !c.owner() {
		return kelso.New(problem.LevelRequired, "only an owner offers the owner role")
	}
	if !slices.Contains(t.roles, store.RoleAdmin) {
		return kelso.New(problem.InvalidInput, "owner is offered to an admin, who takes it with a step-up of their own")
	}
	h, err := s.gated(ctx, q, p, MemberChange{Change: MemberGrant, User: t.id, Role: store.RoleOwner})
	if err != nil || h != nil {
		*held = h
		return err
	}
	set, err := settings(ctx, q, p.Workspace)
	if err != nil {
		return err
	}
	exp := now.Add(set.InviteTTL)
	if err := q.TeamPutOwnerOffer(ctx, store.TeamPutOwnerOfferParams{WorkspaceID: string(p.Workspace), UserID: string(t.id),
		OfferedBy: string(c.id), ExpiresAt: exp, Now: now}); err != nil {
		return err
	}
	out.Offered = true
	return s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserRoleChanged,
		map[string]any{"user": string(t.id), "role": store.RoleOwner, "change": "offered", "expires_at": exp})
}

// RevokeRole takes a built-in role from a user. Only an owner changes an owner; taking owner from the last active
// owner is last_owner.
func (s *Service) RevokeRole(ctx context.Context, p core.Principal, id core.UserID, role string) (RoleChange, error) {
	if !builtinRole(role) {
		return RoleChange{}, kelso.New(problem.NotFound, "role")
	}
	var out RoleChange
	var revoked []core.InviteID
	var held *MemberChange
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		c, err := managerOf(ctx, q, p)
		if err != nil {
			return err
		}
		t, err := lockTarget(ctx, q, p.Workspace, id)
		if err != nil {
			return err
		}
		if !slices.Contains(t.roles, role) {
			return nil
		}
		if err := ownerStepUp(ctx, t, role); err != nil {
			return err
		}
		if (t.owner() || role == store.RoleOwner) && !c.owner() {
			return kelso.New(problem.LevelRequired, "only an owner changes an owner")
		}
		if role == store.RoleOwner && t.status == core.UserActive {
			if err := lastOwnerCheck(ctx, q, p.Workspace, id); err != nil {
				return err
			}
		}
		// Taking owner or admin from another member is held under the two-person rule (taking your own isn't).
		if managerRole(role) && id != c.id {
			if held, err = s.gated(ctx, q, p, MemberChange{Change: MemberRevoke, User: id, Role: role}); err != nil || held != nil {
				return err
			}
		}
		rid, err := roleID(ctx, q, p.Workspace, role)
		if err != nil {
			return err
		}
		if _, err := q.TeamRevokeRole(ctx, string(p.Workspace), string(id), rid); err != nil {
			return err
		}
		out.Changed = true
		if err := s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserRoleChanged,
			map[string]any{"user": string(id), "role": role, "change": "revoked"}); err != nil {
			return err
		}
		// An owner offer goes to an admin: it ends when they stop being one, and doesn't come back with the role.
		if role == store.RoleAdmin {
			if _, err := q.TeamDropOwnerOfferTo(ctx, string(p.Workspace), string(id)); err != nil {
				return err
			}
		}
		// A user who is no owner or admin any more can't invite: the invites they made end with that standing.
		left := slices.DeleteFunc(slices.Clone(t.roles), func(r string) bool { return r == role })
		if t.manager() && !(caller{roles: left}).manager() {
			revoked, err = s.revokeInvitesBy(ctx, q, p, id, "creator_demoted")
		}
		return err
	})
	if err == nil && held != nil {
		return RoleChange{}, s.hold(ctx, p, held)
	}
	if err == nil {
		s.dropLocators(ctx, p.Workspace, revoked)
	}
	return out, internal(err)
}

// activeOwner reports whether user is an active member holding owner workspace-wide.
func activeOwner(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID) (bool, error) {
	rows, err := q.TeamGetUser(ctx, string(wsp), string(user))
	if err != nil {
		return false, err
	}
	return len(rows) == 1 && rows[0].Status == core.UserActive && slices.Contains(rows[0].Roles, store.RoleOwner), nil
}

func roleID(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, name string) (string, error) {
	rows, err := q.TeamRoleID(ctx, string(wsp), name)
	if err != nil {
		return "", err
	}
	if len(rows) != 1 {
		return "", kelso.New(problem.NotFound, "role")
	}
	return rows[0], nil
}

func grant(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID, role string) error {
	rid, err := roleID(ctx, q, wsp, role)
	if err != nil {
		return err
	}
	_, err = q.TeamGrantRole(ctx, string(wsp), ids.New(ids.PrefixRoleBinding), string(user), rid)
	return err
}

// lastOwnerCheck is the last-owner rule (29 Leaving, removal and the last-owner rule) for a change that ends user's
// standing as an active owner: it locks every owner binding of the workspace (held until the transaction ends), then,
// in a statement of its own that sees whatever a change that held the lock before committed, counts the other active
// owners. None left is last_owner.
func lastOwnerCheck(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user core.UserID) error {
	if _, err := q.TeamLockOwnerBindings(ctx, string(wsp)); err != nil {
		return err
	}
	n, err := q.TeamCountActiveOwners(ctx, string(wsp), string(user))
	if err != nil {
		return err
	}
	if n == 0 {
		return kelso.New(problem.LastOwner, "the workspace would have no active owner: make someone else owner first")
	}
	return nil
}
