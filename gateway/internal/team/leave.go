package team

import (
	"context"
	"slices"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/pkg/brokerlocal"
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
	return s.leave(ctx, p, core.UserID(root), leaving{})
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
	return s.leave(ctx, p, id, leaving{removal: true})
}

// leaving is how a membership ends: removal by another member, or by the managing app, whose right its own caller has checked.
// reason, when set, is user.left's (join_failed: UndoJoin).
type leaving struct {
	removal bool
	app     *core.ManagingCaller
	reason  string
}

// leave is the leave procedure of 14 Members leaving for one membership (29 Leaving, removal and the last-owner
// rule). The workspace side runs in one transaction: the last-owner rule under its lock, the users row left (it
// stays, so the audit log keeps resolving usr_), every token family rooted at the member revoked with their agents,
// devices and PATs, the member taken out of owner offers, their offers of agents to the workspace dropped, the open invites they made revoked, their personal
// connections disabled, and user.left. Their connection_members rows stay: a left user's row admits nobody, and
// deleting the last row of a list would widen it to everyone (step 4 is a narrowing). After it commits: the index
// row and the session grants end on the identity side (a web session already stops at the two-sided membership
// check; Reconcile finishes both when this step fails), the brokers get the narrowing change, pending approvals are
// reassigned, and the member's subscriptions and watches go. The account stays; a rejoin is a new membership, whose
// old personal connections stay disabled.
func (s *Service) leave(ctx context.Context, p core.Principal, id core.UserID, how leaving) (Left, error) {
	out := Left{User: id}
	var account *string
	var conns []store.Connection
	var invites []core.InviteID
	var held *MemberChange
	err := s.tx(ctx, p.Workspace, func(q *store.Queries) error {
		var c caller
		var err error
		if how.removal && how.app == nil {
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
		if how.removal && t.owner() && !c.owner() {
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
		if how.removal && t.manager() {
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
		if err := store.EndConnectSessionsForUser(ctx, q, p.Workspace, id, now); err != nil {
			return err
		}
		fams, err := q.MemberRevokeFamilies(ctx, now, "member_left", wsp, user)
		if err != nil {
			return err
		}
		out.Families = len(fams)
		if err := q.MemberDeleteBundles(ctx, wsp, user); err != nil {
			return err
		}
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
		agentOffers, err := q.MemberDropAgentOffers(ctx, wsp, user)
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
		if how.app != nil && s.cfg.Destroy != nil {
			if err := s.cfg.Destroy(ctx, q, p.Workspace, conns); err != nil {
				return err
			}
		}
		slices.Sort(out.RevokeAt)
		f := map[string]any{"user": user, "removed": how.removal, "families_revoked": out.Families,
			"owner_offers_dropped": offers, "agent_offers_dropped": agentOffers,
			"connections_disabled": out.Connections, "revoke_at": out.RevokeAt}
		if how.app != nil {
			how.app.Fields(f)
		} else if !how.removal {
			f["chain"] = map[string]any{"root": user, "leaf": string(p.ID)}
		}
		if how.reason != "" {
			f["reason"] = how.reason
		}
		return s.audit(ctx, q, p, core.AuditAdmin, audit.EventUserLeft, f)
	})
	if err != nil {
		return Left{}, internal(err)
	}
	if held != nil {
		return Left{}, s.hold(ctx, p, held)
	}
	// The membership has ended: a failure in a step is logged, and each step's own sweep finishes it (the reconcile for the
	// index, the keeper for drafts and brokers, the watch service's loop). Except for the requests: one that couldn't be
	// cancelled stays until it expires, and can't run, because its chain has ended. The steps go on though the caller has
	// gone, and the answer waits for all of them together no longer than keeper.FollowUpTime.
	since := time.Now()
	ended, _ := keeper.FollowUp(ctx, keeper.FollowUpTime, s.cfg.Log, func(ctx context.Context) stopped {
		s.step(ctx, func(ctx context.Context) { s.dropLocators(ctx, p.Workspace, invites) })
		s.endIndex(ctx, p.Workspace, id, account)
		return s.endConnections(ctx, p.Workspace, id, conns, out.Connections)
	})
	out.Told, out.Drafts = ended.told, ended.drafts
	keeper.FollowUp(ctx, max(0, keeper.FollowUpTime-time.Since(since)), s.cfg.Log, func(ctx context.Context) struct{} {
		s.endRest(ctx, p.Workspace, id)
		return struct{}{}
	})
	return out, nil
}

// step runs one step after a membership ended, within a time limit of its own.
func (s *Service) step(ctx context.Context, run func(ctx context.Context)) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), audit.DetachedTimeout)
	defer cancel()
	run(ctx)
}

// endIndex ends a membership and its session grants on the identity side.
func (s *Service) endIndex(ctx context.Context, wsp core.WorkspaceID, id core.UserID, account *string) {
	if s.cfg.Identity != nil && account != nil {
		s.step(ctx, func(ctx context.Context) {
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
}

// stopped is what became of the connections of a member who left.
type stopped struct {
	told   []core.ConnectionID // whose brokers disabled them
	drafts core.KeptEnded
}

// endConnections deletes the drafts of the personal connections of a member who left, and has their brokers disable them.
func (s *Service) endConnections(ctx context.Context, wsp core.WorkspaceID, id core.UserID, conns []store.Connection, ids []core.ConnectionID) (out stopped) {
	// All at once and within one limit: a broker that doesn't answer keeps none of the others from being told.
	tell := func(cons []store.Connection) {
		ctx, cancel := context.WithTimeout(ctx, keeper.TellTime)
		defer cancel()
		told := make([]bool, len(cons))
		turns := make(chan struct{}, 8)
		var wg sync.WaitGroup
		for i, c := range cons {
			wg.Go(func() {
				select {
				case turns <- struct{}{}:
					defer func() { <-turns }()
					told[i] = s.disableAtBroker(ctx, wsp, c)
				case <-ctx.Done():
				}
			})
		}
		wg.Wait()
		for i, c := range cons {
			if told[i] {
				out.told = append(out.told, core.ConnectionID(c.ID))
			}
		}
	}
	// A connection that was stopped before its owner left, by a stop its broker hasn't confirmed, waits for nothing: whoever
	// disabled it wanted that at once. The others keep their brokers' credential until their drafts are deleted.
	var early, held []store.Connection
	for _, c := range conns {
		if c.StopsConfirmed < c.Stops-1 || c.Status == brokerlocal.StatusDisabled && c.StopsConfirmed < c.Stops {
			early = append(early, c)
		} else {
			held = append(held, c)
		}
	}
	tell(early)
	if s.cfg.Drafts != nil && len(ids) > 0 {
		// Before the brokers disable the connections: deleting a draft needs the credential. The connections already
		// serve nobody.
		var err error
		if out.drafts, err = s.cfg.Drafts.End(ctx, wsp, ids, keeper.RequestLimits); err != nil {
			// The connections are marked (keeper.MarkEnding): the keeper goes on, and tells the brokers after.
			s.cfg.Log.Error("leave: delete the drafts", "user", string(id), "err", err.Error())
			return out
		}
	}
	// Of those whose drafts are still tried the keeper tells the broker once it is through.
	tell(slices.DeleteFunc(held, func(c store.Connection) bool { return out.drafts.Retrying(core.ConnectionID(c.ID)) }))
	return out
}

// withdrawRequests cancels the requests of a member who left: their chains are revoked (08 State machine).
func (s *Service) withdrawRequests(ctx context.Context, wsp core.WorkspaceID, id core.UserID) error {
	var waiting []string
	if err := s.tx(ctx, wsp, func(q *store.Queries) (err error) {
		waiting, err = q.MemberWaitingRequests(ctx, string(wsp), string(id), s.now())
		return err
	}); err != nil {
		return err
	}
	return s.cfg.Reassigner.WithdrawAll(ctx, wsp, waiting, "system", "the person who asked, or whose agent or app did, has left the workspace")
}

// endRest cancels the requests of a member who left, reassigns the pending approvals they could decide, and ends their
// subscriptions and watches.
func (s *Service) endRest(ctx context.Context, wsp core.WorkspaceID, id core.UserID) {
	if s.cfg.CatalogChanged != nil {
		s.cfg.CatalogChanged()
	}
	if s.cfg.Reassigner != nil {
		s.step(ctx, func(ctx context.Context) {
			if err := s.withdrawRequests(ctx, wsp, id); err != nil {
				s.cfg.Log.Warn("leave: withdraw requests", "user", string(id), "err", err.Error())
			}
		})
		s.step(ctx, func(ctx context.Context) {
			if err := s.cfg.Reassigner.ReassignFor(ctx, wsp, id); err != nil {
				s.cfg.Log.Warn("leave: reassign approvals", "user", string(id), "err", err.Error())
			}
		})
	}
	if s.cfg.Subscriptions != nil {
		s.step(ctx, func(ctx context.Context) {
			if _, err := s.cfg.Subscriptions.DeleteForChain(ctx, wsp, core.PrincipalID(id), ""); err != nil {
				s.cfg.Log.Warn("leave: subscriptions", "user", string(id), "err", err.Error())
			}
		})
	}
	if s.cfg.Watches != nil {
		s.step(ctx, func(ctx context.Context) {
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
