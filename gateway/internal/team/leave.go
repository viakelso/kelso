package team

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
)

// Left is what the leave procedure did for one membership.
type Left struct {
	User core.UserID
	// Connections are the member's personal connections it disabled; Told those whose broker applied the narrowing
	// change at once (the others learn it at their next sync).
	Connections []core.ConnectionID
	Told        []core.ConnectionID
	// Drafts is what became of the drafts kelso made with those connections.
	Drafts core.KeptEnded
	// RevokeAt lists the services (connector ids) where the member's credentials should also be revoked: kelso
	// disables the connections, it can't revoke an account at the service (14 Members leaving, step 2).
	RevokeAt []string
	// Families counts the token families it revoked.
	Families int
}

// Leave implements core.TeamService: the caller's own membership ends (the route asks for a fresh confirmation).
func (s *Service) Leave(ctx context.Context, p core.Principal) error {
	_, err := s.LeaveSelf(ctx, p)
	return err
}

// LeaveSelf runs the leave procedure for the caller's own membership.
func (s *Service) LeaveSelf(ctx context.Context, p core.Principal) (Left, error) {
	root := p.Root()
	if root.Kind() != ids.KindUser {
		return Left{}, kelso.New(problem.LevelRequired, "a person leaves a workspace")
	}
	return s.leave(ctx, p, core.UserID(root), false, "")
}

// Remove implements core.TeamService: an owner or admin removes another member (an admin never an owner).
func (s *Service) Remove(ctx context.Context, p core.Principal, id core.UserID) error {
	_, err := s.RemoveUser(ctx, p, id)
	return err
}

// RemoveUser runs the leave procedure for another member's membership.
func (s *Service) RemoveUser(ctx context.Context, p core.Principal, id core.UserID) (Left, error) {
	if core.PrincipalID(id) == p.Root() {
		return Left{}, kelso.New(problem.InvalidInput, "to leave the workspace yourself, use POST /v1/me/memberships/{workspace}/leave")
	}
	return s.leave(ctx, p, id, true, "")
}

// leave is the leave procedure of 14 Members leaving for one membership (29 Leaving, removal and the last-owner
// rule). The workspace side runs in one transaction: the last-owner rule under its lock, the users row left (it
// stays, so the audit log keeps resolving usr_), every token family rooted at the member revoked with their agents,
// devices and PATs, the member taken out of owner offers, the open invites they made revoked, their personal
// connections disabled, and user.left. Their connection_members rows stay: a left user's row admits nobody, and
// deleting the last row of a list would widen it to everyone (step 4 is a narrowing). After it commits: the index
// row and the session grants end on the identity side (a web session already stops at the two-sided membership
// check; Reconcile finishes both when this step fails), the brokers get the narrowing change, pending approvals are
// reassigned, and the member's subscriptions and watches go. The account stays; a rejoin is a new membership, whose
// old personal connections stay disabled. reason, when set, is user.left's (join_failed: UndoJoin).
func (s *Service) leave(ctx context.Context, p core.Principal, id core.UserID, removal bool, reason string) (Left, error) {
	out := Left{User: id}
	var account *string
	var conns []store.Connection
	var invites []core.InviteID
	var held *MemberChange
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		var c caller
		var err error
		if removal {
			if c, err = managerOf(ctx, q, p); err != nil {
				return err
			}
		}
		t, err := lockTarget(ctx, q, p.Workspace, id)
		if err != nil {
			return err
		}
		if t.status == core.UserLeft {
			return kelso.New(problem.NotFound, "user")
		}
		if removal && t.owner() && !c.owner() {
			return kelso.New(problem.LevelRequired, "only an owner removes an owner")
		}
		if err := ownerStepUp(ctx, t, ""); err != nil {
			return err
		}
		if t.owner() && t.status == core.UserActive {
			if err := lastOwnerCheck(ctx, q, p.Workspace, id); err != nil {
				return err
			}
		}
		// Removing an owner or admin is held under the two-person rule (leaving yourself isn't).
		if removal && t.manager() {
			if held, err = s.gated(ctx, q, p, MemberChange{Change: MemberRemove, User: id}); err != nil || held != nil {
				return err
			}
		}
		account = t.account
		now := s.now()
		wsp, user := string(p.Workspace), string(id)
		if _, err := q.MemberLeave(ctx, now, wsp, user); err != nil {
			return err
		}
		fams, err := q.MemberRevokeFamilies(ctx, now, "member_left", wsp, user)
		if err != nil {
			return err
		}
		out.Families = len(fams)
		// PATs first: they are found through the agents and devices revoked next.
		if _, err := q.MemberRevokePATs(ctx, now, wsp, user); err != nil {
			return err
		}
		if _, err := q.MemberRevokeAgents(ctx, wsp, user); err != nil {
			return err
		}
		if _, err := q.MemberRevokeDevices(ctx, wsp, user); err != nil {
			return err
		}
		offers, err := q.MemberDropOwnerOffers(ctx, wsp, user)
		if err != nil {
			return err
		}
		if invites, err = s.revokeInvitesBy(ctx, q, p, id, "creator_left"); err != nil {
			return err
		}
		if conns, err = q.MemberPersonalConnections(ctx, wsp, user); err != nil {
			return err
		}
		for i, cn := range conns {
			out.Connections = append(out.Connections, core.ConnectionID(cn.ID))
			if !slices.Contains(out.RevokeAt, cn.Connector) {
				out.RevokeAt = append(out.RevokeAt, cn.Connector)
			}
			stops, err := q.MemberDisableConnection(ctx, now, wsp, cn.ID)
			if err != nil {
				return err
			}
			if len(stops) == 1 {
				conns[i].Stops = stops[0] // for disableAtBroker
				if err := s.audit(ctx, q, p, core.AuditAdmin, "connection.disabled",
					map[string]any{"connection": cn.ID, "label": cn.Label, "reason": "member_left", "user": user}); err != nil {
					return err
				}
			}
		}
		if err := keeper.MarkEnding(ctx, q, p.Workspace, stringIDs(out.Connections), now); err != nil {
			return err
		}
		slices.Sort(out.RevokeAt)
		f := map[string]any{"user": user, "removed": removal, "families_revoked": out.Families,
			"owner_offers_dropped": offers,
			"connections_disabled": out.Connections, "revoke_at": out.RevokeAt}
		if !removal {
			f["chain"] = map[string]any{"root": user, "leaf": string(p.ID)}
		}
		if reason != "" {
			f["reason"] = reason
		}
		return s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserLeft, f)
	})
	if err != nil {
		return Left{}, internal(err)
	}
	if held != nil {
		return Left{}, s.hold(ctx, p, held)
	}
	dctx, cancel := audit.Outlive(ctx)
	s.dropLocators(dctx, p.Workspace, invites)
	cancel()
	s.afterLeave(ctx, p.Workspace, id, account, conns, &out)
	return out, nil
}

// afterLeave runs the steps of the leave procedure outside the workspace transaction. The membership has ended when
// it starts: a failure here is logged, and each step's own sweep finishes it (the reconcile for the index, the
// brokers' sync, the watch service's loop). It goes on though the caller has gone, each step within a time limit.
func (s *Service) afterLeave(ctx context.Context, wsp core.WorkspaceID, id core.UserID, account *string, conns []store.Connection, out *Left) {
	step := func(run func(ctx context.Context)) {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), audit.DetachedTimeout)
		defer cancel()
		run(ctx)
	}
	if s.cfg.Identity != nil && account != nil {
		step(func(ctx context.Context) {
			if err := s.cfg.Identity.WithIdentityFor(ctx, wsp, func(q *identitydb.Queries) error {
				if _, err := q.EndMembership(ctx, s.now(), *account, string(wsp), string(id)); err != nil {
					return err
				}
				_, err := q.EndSessionGrants(ctx, s.now(), "member_left", *account, string(wsp))
				return err
			}); err != nil {
				s.cfg.Log.Warn("leave: membership index", "user", string(id), "err", err.Error())
			}
		})
	}
	unknown := false
	if s.cfg.Drafts != nil && len(out.Connections) > 0 {
		// Before the brokers disable the connections: deleting a draft needs the credential. The connections already
		// serve nobody.
		var err error
		lim := keeper.RequestLimits
		lim.Tell = true // the caller may be the one who left
		if out.Drafts, err = s.cfg.Drafts.End(ctx, wsp, out.Connections, lim); err != nil {
			// They are marked (keeper.MarkEnding): the keeper goes on, and the brokers are told after.
			unknown = true
			s.cfg.Log.Error("leave: delete the drafts", "user", string(id), "err", err.Error())
		}
	}
	for _, c := range conns {
		if unknown || out.Drafts.Retrying(core.ConnectionID(c.ID)) {
			continue // the keeper tells its broker once it is through
		}
		step(func(ctx context.Context) {
			if s.disableAtBroker(ctx, wsp, c) {
				out.Told = append(out.Told, core.ConnectionID(c.ID))
			}
		})
	}
	if s.cfg.CatalogChanged != nil {
		s.cfg.CatalogChanged()
	}
	if s.cfg.Reassigner != nil {
		step(func(ctx context.Context) {
			if err := s.cfg.Reassigner.ReassignFor(ctx, wsp, id); err != nil {
				s.cfg.Log.Warn("leave: reassign approvals", "user", string(id), "err", err.Error())
			}
		})
	}
	if s.cfg.Subscriptions != nil {
		step(func(ctx context.Context) {
			if _, err := s.cfg.Subscriptions.DeleteForChain(ctx, wsp, core.PrincipalID(id), ""); err != nil {
				s.cfg.Log.Warn("leave: subscriptions", "user", string(id), "err", err.Error())
			}
		})
	}
	if s.cfg.Watches != nil {
		step(func(ctx context.Context) {
			if _, err := s.cfg.Watches.Enforce(ctx, wsp); err != nil {
				s.cfg.Log.Warn("leave: watches", "user", string(id), "err", err.Error())
			}
		})
	}
}

func stringIDs(cons []core.ConnectionID) []string {
	out := make([]string, len(cons))
	for i, c := range cons {
		out[i] = string(c)
	}
	return out
}
