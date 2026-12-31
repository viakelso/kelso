package team

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
)

// The member changes the two-person rule covers. While the rule holds, one owner or admin can't change who else is an
// owner or admin alone: otherwise they could demote, disable or remove the other one, or give a second account of their
// own admin, and then widen the policy or turn the rule off with nobody to ask. Nor can they alone make themselves, or a
// second account of their own, somebody who decides approvals or reads the audit log.
const (
	MemberGrant   = "grant"   // give a role: owner (the offer), or one heldGrant names
	MemberRevoke  = "revoke"  // take owner or admin from another member
	MemberDisable = "disable" // disable another owner or admin
	MemberEnable  = "enable"  // re-enable a disabled member who has more than the member role
	MemberRemove  = "remove"  // remove an owner or admin
	MemberJoin    = "join"    // a new user, invited or managed, with more than the member role: refused while the rule holds
)

// MemberChange is one change to a member's standing that the two-person rule covers.
type MemberChange struct {
	Change string      `json:"change"`
	User   core.UserID `json:"user,omitempty"`
	Role   string      `json:"role,omitempty"`
}

// Gate is the two-person rule over member changes (twoperson.Service). CheckMember decides inside the change's
// transaction q, after the member's row is locked, and opens none of its own: true holds the change, which then
// isn't made. HoldMember is called once that transaction has ended, for a change CheckMember held, and returns the
// approval of kelso.team.member@1 a second owner or admin decides; when it is approved, the change is made as its
// requester. A MemberJoin that CheckMember holds is refused, as an invite's token can't wait for an approval:
// the person joins as a member and is given the role afterwards, which the rule holds.
type Gate interface {
	CheckMember(ctx context.Context, q *store.Queries, p core.Principal, c MemberChange) (bool, error)
	HoldMember(ctx context.Context, p core.Principal, c MemberChange) (core.Approval, error)
}

// ownerStepUp guards the owner's role: any change to an owner's role (giving or taking owner, an owner offer or taking
// one, any role of an owner, disabling, re-enabling or removing an owner, an owner leaving) needs a fresh step-up,
// whatever path the request came by (core.WithStepUp: the API's verified Kelso-Step-Up, or the approver's touch when a
// held change runs). It is asked before the two-person rule, so nothing is held without one.
func ownerStepUp(ctx context.Context, t target, role string) error {
	if (t.owner() || role == store.RoleOwner) && !core.SteppedUp(ctx) {
		return kelso.New(problem.StepUpRequired, "a change to an owner's role needs a fresh step-up")
	}
	return nil
}

// managerRole reports whether role makes an owner or admin.
func managerRole(role string) bool { return role == store.RoleOwner || role == store.RoleAdmin }

// aboveMember reports whether role gives more than any new user may start with.
func aboveMember(role string) bool { return role != store.RoleMember }

// heldGrant reports whether the two-person rule covers giving role. The member role is free for others, or nobody could be
// invited, but not for oneself: it carries the right to decide approvals, which the admin role lacks.
func heldGrant(role string, self bool) bool { return aboveMember(role) || self }

// gated asks the gate (if any) about c inside q: the change to hold, or nil to go ahead.
func (s *Service) gated(ctx context.Context, q *store.Queries, p core.Principal, c MemberChange) (*MemberChange, error) {
	if s.cfg.TwoPerson == nil {
		return nil, nil
	}
	hold, err := s.cfg.TwoPerson.CheckMember(ctx, q, p, c)
	if err != nil || !hold {
		return nil, err
	}
	return &c, nil
}

// hold holds c once its transaction has ended and returns the core.HeldError the caller answers.
func (s *Service) hold(ctx context.Context, p core.Principal, c *MemberChange) error {
	a, err := s.cfg.TwoPerson.HoldMember(ctx, p, *c)
	if err != nil {
		return err
	}
	return &core.HeldError{Approval: a}
}

// joinGated refuses a new user with more than the member role while the two-person rule holds.
func (s *Service) joinGated(ctx context.Context, q *store.Queries, p core.Principal, roles []string) error {
	i := slices.IndexFunc(roles, aboveMember)
	if i < 0 {
		return nil
	}
	held, err := s.gated(ctx, q, p, MemberChange{Change: MemberJoin, Role: roles[i]})
	if err != nil || held == nil {
		return err
	}
	return kelso.New(problem.Conflict, "while the two-person rule is on, a new user joins as a member: give them "+roles[i]+
		" once they joined, which a second owner or admin approves")
}
