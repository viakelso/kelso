package tokens

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// Signed-in devices and agents (22 Screens: Account). A user sees, in the web admin, every device they approved and
// every agent registered under them or their devices that still holds a live token family: what it may do (the
// scopes, level and connections of its families), when it signed in, and when and from where it was last used. A
// device or agent is "used" when it signs in or refreshes a family; access tokens live minutes, so that is accurate
// to about their lifetime without a database write per request. Signing one out revokes every family it holds
// with their subtrees (narrowing: the session suffices).
//
// A user can also give an agent a login of its own, from the web admin or with `kelso agent token`: the page or the CLI
// generates the agent's key, registers the agent with its thumbprint, and asks for a login with a step-up. The agent then
// belongs to the user, so signing the CLI out doesn't end it. The gateway mints a refreshable family per resource bound to that key, rooted at the user (chain
// user → agent), within the user's roles and today without admin or deciding scopes.

var _ core.DeviceAdmin = (*Service)(nil)

// touchEvery limits last-use writes to one per device or agent per interval.
const touchEvery = time.Minute

// Agent logins.
const (
	maxAgentLoginTTL = 30 * 24 * time.Hour
	minAgentLoginTTL = time.Minute
)

// agentDefaultScopes is what an agent gets unless the request narrows it (the CLI's `kelso agent token` default).
var agentDefaultScopes = []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeApprovalsWait}

// touch records that principal signed in or refreshed from addr.
func (s *Service) touch(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, principal, addr string) error {
	now := s.now()
	before := now.Add(-touchEvery)
	var err error
	switch core.PrincipalID(principal).Kind() {
	case ids.KindDevice:
		err = q.TouchDevice(ctx, store.TouchDeviceParams{Now: &now, Address: addr, WorkspaceID: string(wsp), ID: principal, Before: &before})
	case ids.KindAgent:
		err = q.TouchAgent(ctx, store.TouchAgentParams{Now: &now, Address: addr, WorkspaceID: string(wsp), ID: principal, Before: &before})
	}
	if err != nil {
		return oauthInternal(err)
	}
	return nil
}

// accountUser is the user whose devices p may list and sign out: the user of a web session, or of a device's
// top-level family (`kelso login --admin`, a fresh passkey). A device's or agent's ordinary token may not: the list
// shows where the user's tokens are, and signing out other devices is account management.
func accountUser(p core.Principal) (string, error) {
	if webUser(p) == nil {
		return string(p.ID), nil
	}
	// The top level acts as the user itself (05 Access levels): chain [user].
	if p.Family != "" && p.Level == core.LevelTop && p.Kind == ids.KindUser && len(p.Chain.IDs) == 1 && p.Chain.IDs[0] == p.ID &&
		ids.Check(ids.PrefixUser, string(p.ID)) == nil {
		return string(p.ID), nil
	}
	return "", kelso.New(problem.InsufficientScope, "devices are managed from the web admin or after kelso login --admin")
}

// ListSignedIn implements core.DeviceAdmin.
func (s *Service) ListSignedIn(ctx context.Context, p core.Principal) ([]core.SignedInDevice, error) {
	user, err := accountUser(p)
	if err != nil {
		return nil, err
	}
	var out []core.SignedInDevice
	err = s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		fams, err := q.ListLiveTokenFamiliesByRoot(ctx, string(p.Workspace), &user)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		stopped, err := q.ListStoppedFamilies(ctx, string(p.Workspace), []string{user})
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		ends, err := accessEnds(ctx, q, p.Workspace, user)
		if err != nil {
			return err
		}
		refused := unreadable(fams)
		byPrincipal := map[string][]store.ListLiveTokenFamiliesByRootRow{}
		all := make([]store.TokenFamily, len(fams))
		for i, f := range fams {
			all[i] = f.TokenFamily
		}
		bundles, err := followed(ctx, q, p.Workspace, all)
		if err != nil {
			return err
		}
		for _, f := range fams {
			id := f.TokenFamily.PrincipalID
			byPrincipal[id] = append(byPrincipal[id], f)
		}
		devices, err := q.ListUserDevices(ctx, string(p.Workspace), user)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, d := range devices {
			live := byPrincipal[d.ID]
			if len(live) == 0 {
				continue
			}
			v := core.SignedInDevice{ID: core.PrincipalID(d.ID), Kind: "device", Name: d.Name, CreatedAt: d.CreatedAt,
				LastUsedAt: d.LastSeenAt, LastAddress: d.LastSeenAddress, WithoutAgentAt: d.WithoutAgentAt}
			if da, err := q.GetDeviceAuthorizationByDevice(ctx, string(p.Workspace), &d.ID); err == nil {
				v.ClientID, v.ClientName = da.ClientID, s.clients[da.ClientID].Name
				if v.LastAddress == "" {
					v.LastAddress = da.ClientAddress
				}
			} else if !store.IsNotFound(err) {
				return kelso.Wrap(problem.Internal, err, "")
			}
			summarise(&v, live, ends, stopped, bundles, refused)
			out = append(out, v)
		}
		agents, err := q.ListUserAgents(ctx, string(p.Workspace), user)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		apps, err := appNames(ctx, q, p.Workspace, agents)
		if err != nil {
			return err
		}
		offers, err := q.ListAgentOffers(ctx, string(p.Workspace), &user)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, a := range agents {
			live := byPrincipal[a.ID]
			if len(live) == 0 {
				continue
			}
			v := core.SignedInDevice{ID: core.PrincipalID(a.ID), Kind: "agent", Name: a.Name, Parent: core.PrincipalID(a.ParentID),
				AppName: apps[deref(a.AppID)], CreatedAt: a.CreatedAt, LastUsedAt: a.LastSeenAt, LastAddress: a.LastSeenAddress}
			summarise(&v, live, ends, stopped, bundles, refused)
			if i := slices.IndexFunc(offers, func(o store.ListAgentOffersRow) bool { return o.AgentOffer.AgentID == a.ID }); i >= 0 {
				o, err := s.offerView(ctx, q, p, offers[i].AgentOffer, a.Name, false)
				if err != nil {
					return err
				}
				v.Offer = &o
			}
			out = append(out, v)
		}
		notes, err := q.ListAgentBundles(ctx, string(p.Workspace), user)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for i := range out {
			for _, n := range notes {
				if n.AgentID == string(out[i].ID) {
					out[i].Bundles = append(out[i].Bundles, core.Named{ID: n.BundleID, Name: n.BundleName})
				}
			}
		}
		return nameConnections(ctx, q, p.Workspace, user, out)
	})
	return out, asKelso(err)
}

// unreadable are the families of fams, a user's live ones, that this gateway refuses because it can't read the limits stored for
// them or for one they were lent from.
func unreadable(fams []store.ListLiveTokenFamiliesByRootRow) map[string]bool {
	parent, out := map[string]string{}, map[string]bool{}
	for _, r := range fams {
		parent[r.TokenFamily.ID] = deref(r.TokenFamily.ParentFamilyID)
		if familyView(r.TokenFamily, r.EndsAt, nil).LimitsUnreadable {
			out[r.TokenFamily.ID] = true
		}
	}
	for id := range parent {
		for up := parent[id]; up != ""; up = parent[up] {
			if out[up] {
				out[id] = true
				break
			}
		}
	}
	return out
}

// nameConnections fills the present labels of the connections of list that user can use. One they can't use any more
// stays without a label.
func nameConnections(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, user string, list []core.SignedInDevice) error {
	var all []string
	for _, v := range list {
		all = append(all, v.Connections...)
	}
	if len(all) == 0 {
		return nil
	}
	rows, err := q.ListUsableConnections(ctx, string(wsp), false, all, user)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	label := map[string]string{}
	for _, r := range rows {
		label[r.ID] = r.Label
	}
	for i := range list {
		for _, id := range list[i].Connections {
			if l, ok := label[id]; ok {
				if list[i].ConnectionLabels == nil {
					list[i].ConnectionLabels = map[string]string{}
				}
				list[i].ConnectionLabels[id] = l
			}
		}
	}
	return nil
}

// appNames are the names of the apps that registered agents, by id.
func appNames(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, agents []store.Agent) (map[string]string, error) {
	var apps []string
	for _, a := range agents {
		if a.AppID != nil && !slices.Contains(apps, *a.AppID) {
			apps = append(apps, *a.AppID)
		}
	}
	if len(apps) == 0 {
		return nil, nil
	}
	rows, err := q.NotifyNames(ctx, string(wsp), apps)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	names := map[string]string{}
	for _, r := range rows {
		names[r.ID] = cmp.Or(r.Name, r.ID)
	}
	return names, nil
}

// summarise fills what a principal's live families allow, together: the union of their scopes, the highest level,
// the union of their connection lists (nil when one family is unrestricted) and of what they may do there, and the latest
// expiry (nil when one family has none), which is never after the end of the principal's own access. A family of refused
// (unreadable) reaches nothing.
func summarise(v *core.SignedInDevice, fams []store.ListLiveTokenFamiliesByRootRow, ends map[string]core.AccessEnd, stopped []string,
	bundles map[string][]store.ListFollowedBundlesRow, refused map[string]bool) {
	scopes := map[string]bool{}
	conns := map[string]bool{}
	may, open := map[string][]string{}, map[string]bool{} // open: a family has no limit of what it may do there
	unrestricted, never := false, false
	v.Level, v.Stopped, v.Reach = core.LevelStandard, true, core.ReachFixed
	for _, row := range fams {
		f, exp := row.TokenFamily, endOf(row.EndsAt, nil)
		v.Stopped = v.Stopped && slices.Contains(stopped, f.ID)
		v.AwaitsKey = v.AwaitsKey || f.AwaitsKey
		for _, sc := range f.Scopes {
			scopes[sc] = true
		}
		view := familyView(f, row.EndsAt, bundles[f.ID])
		if !refused[f.ID] {
			if f.Reach == core.ReachAll || f.Reach == core.ReachPersonal && v.Reach != core.ReachAll || f.Reach == core.ReachBundles && v.Reach == core.ReachFixed { // the widest of them
				v.Reach = f.Reach
			}
			for _, b := range view.Follows {
				if !slices.Contains(v.Follows, b) {
					v.Follows = append(v.Follows, b)
				}
			}
		}
		if f.Level == string(core.LevelTop) || (f.Level == string(core.LevelReviewer) && v.Level == core.LevelStandard) {
			v.Level = core.Level(f.Level)
		}
		cs := view.Constraints
		if v.Kind == "agent" && f.Refreshable && !slices.Contains(stopped, f.ID) && (f.ParentFamilyID == nil || f.WithAccess) && len(cs.May) > 0 {
			v.HandoverNamedConnections = true
		}
		if refused[f.ID] {
			v.LimitsUnreadable = true
			cs = core.Constraints{Connections: []string{emptyMark}}
		}
		if len(cs.Connections) == 0 && f.Reach != core.ReachPersonal {
			unrestricted = true
		}
		for _, c := range cs.Connections {
			if c == emptyMark {
				continue
			}
			conns[c] = true
			m, limited := cs.May[c]
			may[c], open[c] = inOrder(append(may[c], m...)), open[c] || !limited
		}
		if never = never || exp.IsZero(); never {
			v.ExpiresAt = nil
		} else if v.ExpiresAt == nil || exp.After(*v.ExpiresAt) {
			v.ExpiresAt = &exp
		}
		if v.ClientID == "" {
			v.ClientID = deref(f.ClientID)
		}
	}
	v.Scopes = slices.Sorted(maps.Keys(scopes))
	if !unrestricted {
		v.Connections = append([]string{}, slices.Sorted(maps.Keys(conns))...)
		maps.DeleteFunc(may, func(c string, _ []string) bool { return open[c] })
		if len(may) > 0 {
			v.May = may
		}
	}
	if v.Reach == core.ReachPersonal && len(v.Connections) == 0 {
		v.Connections = nil
	}
	v.Families = len(fams)
	if end, ok := ends[string(v.ID)]; ok {
		v.Access = &end
		if end.At != nil && (v.ExpiresAt == nil || v.ExpiresAt.After(*end.At)) {
			v.ExpiresAt = end.At
		}
	}
}

// RevokeSignedIn implements core.DeviceAdmin.
func (s *Service) RevokeSignedIn(ctx context.Context, p core.Principal, id core.PrincipalID) error {
	user, err := accountUser(p)
	if err != nil {
		return err
	}
	kind := id.Kind()
	if (kind != ids.KindDevice || ids.Check(ids.PrefixDevice, string(id)) != nil) &&
		(kind != ids.KindAgent || ids.Check(ids.PrefixAgent, string(id)) != nil) {
		return errNotFound("device")
	}
	err = s.stop(ctx, p.Workspace, func(q *store.Queries) error {
		now := s.now()
		reason := "signed out by " + string(p.ID)
		var targets []string
		switch kind {
		case ids.KindDevice:
			d, err := q.GetDevice(ctx, string(p.Workspace), string(id))
			if err != nil || d.UserID != user || d.Status != "active" {
				if err != nil && !store.IsNotFound(err) {
					return kelso.Wrap(problem.Internal, err, "")
				}
				return errNotFound("device")
			}
			t, err := retireDevice(ctx, q, p.Workspace, d.ID)
			if err != nil {
				return err
			}
			targets = append(targets, t...)
		default:
			a, err := q.GetAgent(ctx, string(p.Workspace), string(id))
			if err != nil || deref(a.OwnerUserID) != user || a.Status != "active" {
				if err != nil && !store.IsNotFound(err) {
					return kelso.Wrap(problem.Internal, err, "")
				}
				return errNotFound("device")
			}
			if _, err := q.RevokeAgent(ctx, string(p.Workspace), a.ID); err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			targets = append(targets, a.ID)
		}
		var revoked []string
		for _, t := range targets {
			r, err := q.RevokePrincipalFamilyTrees(ctx, &now, &reason, string(p.Workspace), t)
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			revoked = append(revoked, r...)
		}
		if err := s.afterRevoke(ctx, q, p.Workspace, revoked, reason); err != nil {
			return err
		}
		event := "device.signed_out"
		if kind == ids.KindAgent {
			event = "agent.deleted"
		}
		return s.appendAudit(ctx, q, p.Workspace, event, map[string]any{"principal": string(id), "by": string(p.ID), "user": user,
			"revoked_principals": targets, "families": revoked})
	})
	return asKelso(err)
}

// retireDevice marks a device signed out, and its agents with it (their keys were handed out from it), and returns
// their ids. The caller revokes their token families.
func retireDevice(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, device string) ([]string, error) {
	if _, err := q.RevokeDevice(ctx, string(wsp), device); err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	targets := []string{device}
	for after := ""; ; {
		agents, err := q.ListAgentsByParent(ctx, string(wsp), device, after, maxPageSize)
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		for _, a := range agents {
			if _, err := q.RevokeAgent(ctx, string(wsp), a.ID); err != nil {
				return nil, kelso.Wrap(problem.Internal, err, "")
			}
			targets = append(targets, a.ID)
		}
		if len(agents) < maxPageSize {
			return targets, nil
		}
		after = agents[len(agents)-1].ID
	}
}

// signOutDevice is the holder's revocation of a device's own sign-in family (kelso logout, kelso profile remove): the
// device is signed out as the admin's sign-out does it (RevokeSignedIn), so it no longer lists as active. fam is the
// revoked family; any other family (a top-level session, a child, an agent's) leaves the device as it is. Callers hold
// the workspace transaction.
func (s *Service) signOutDevice(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, fam, reason string) error {
	f, err := q.GetTokenFamily(ctx, string(wsp), fam)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if f.ParentFamilyID != nil || ids.PrincipalID(f.PrincipalID).Kind() != ids.KindDevice {
		return nil
	}
	d, err := q.GetDevice(ctx, string(wsp), f.PrincipalID)
	if err != nil {
		if store.IsNotFound(err) {
			return nil
		}
		return kelso.Wrap(problem.Internal, err, "")
	}
	if d.Status != "active" {
		return nil
	}
	return s.retireSignedOut(ctx, q, wsp, d, d.ID, reason)
}

// signOutAgent is the holder's revocation of an agent's family by its refresh token (kelso logout in the agent's config
// directory): when the agent holds no live family after it, the agent itself is removed, as `kelso agent remove`
// removes it, so it no longer lists and its name is free again; agent.deleted is audited by the agent. The agents it
// registered keep their registrations: the person signed out this agent only. fam is the revoked family; a family of
// any other principal, or an agent with another live family (its /mcp family, a second login), changes nothing here.
func (s *Service) signOutAgent(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, fam string) error {
	f, err := q.GetTokenFamily(ctx, string(wsp), fam)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if ids.PrincipalID(f.PrincipalID).Kind() != ids.KindAgent {
		return nil
	}
	a, err := q.GetAgent(ctx, string(wsp), f.PrincipalID)
	if err != nil {
		if store.IsNotFound(err) {
			return nil
		}
		return kelso.Wrap(problem.Internal, err, "")
	}
	if a.Status != "active" {
		return nil
	}
	// Locked as a refresh takes them, so a refresh in flight is waited for and its renewal read.
	fams, err := q.LockPrincipalFamilies(ctx, string(wsp), a.ID)
	if err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	for _, f := range fams {
		if f.Live {
			return nil
		}
	}
	if _, err := q.RevokeAgent(ctx, string(wsp), a.ID); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return s.appendAudit(ctx, q, wsp, "agent.deleted", withOwner("user", a, map[string]any{"agent": a.ID, "by": a.ID,
		"reason": "signed out by holder"}))
}

// retireSignedOut signs device d out, its agents with it, revokes every family they hold with their subtrees, and
// audits device.signed_out by by. Callers hold the workspace transaction and checked d is active.
func (s *Service) retireSignedOut(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, d store.Device, by, reason string) error {
	targets, err := retireDevice(ctx, q, wsp, d.ID)
	if err != nil {
		return err
	}
	now := s.now()
	var revoked []string
	for _, t := range targets {
		r, err := q.RevokePrincipalFamilyTrees(ctx, &now, &reason, string(wsp), t)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		revoked = append(revoked, r...)
	}
	if err := s.afterRevoke(ctx, q, wsp, revoked, reason); err != nil {
		return err
	}
	return s.appendAudit(ctx, q, wsp, "device.signed_out", map[string]any{"principal": d.ID, "by": by, "user": d.UserID,
		"revoked_principals": targets, "families": revoked})
}

// lapsedReason is the revocation reason the sweep records for a device it signs out.
const lapsedReason = "signed out: no live sign-in"

// recordAlive stores that kelso runs, and allows for a pause that no start noticed, as when the machine slept.
func (s *Service) recordAlive(ctx context.Context, wsp core.WorkspaceID) error {
	var n int64
	if err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
		n, err = allowForPause(ctx, q, wsp)
		return err
	}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	if n > 0 {
		s.log.InfoContext(ctx, "kelso was off for more than a day; that doesn't count as time without use", "workspace", string(wsp), "accesses", n)
	}
	return nil
}

// endAccesses revokes the accesses whose end has passed (05 The clock), each with all that hangs on it and the reason. A
// request is refused from the end on, before this comes by.
func (s *Service) endAccesses(ctx context.Context, wsp core.WorkspaceID) error {
	return s.ending.Each(ctx, wsp, func(ctx context.Context, after string) (ended []string, err error) {
		err = s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) (err error) {
			ended, err = q.ListEndedAccesses(ctx, string(wsp), after, maxPageSize)
			return err
		})
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		return ended, nil
	}, func(ctx context.Context, id string) error {
		err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			_, err := markEndedAccess(ctx, q, s.audit, wsp, id, s.now())
			return err
		})
		if err != nil {
			return asKelso(err)
		}
		return nil
	})
}

// SweepSignedOut ends the accesses whose time is over, then signs out every active device that holds no live token family of its own, as a sign-out does (its
// agents with it, device.signed_out audited by "system"), and returns how many. Such a device can never mint again: its
// sign-in lapsed, or was revoked before a holder's revocation signed devices out. Devices lists only devices with a
// live family, so this keeps the stored status, and what reads it, in step with that list. A gateway runs it in its
// minute sweep.
//
// The candidates are read without locks; each is then checked again, and signed out, in a transaction of its own on
// locked rows (sweepDevice), so a refresh that renewed a family as the sweep read it keeps the device.
func (s *Service) SweepSignedOut(ctx context.Context, wsp core.WorkspaceID) (int, error) {
	if err := s.recordAlive(ctx, wsp); err != nil {
		return 0, err
	}
	ended := s.endAccesses(ctx, wsp)
	total := 0
	err := s.lapsing.Each(ctx, wsp, func(ctx context.Context, after string) (devices []string, err error) {
		err = s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
			lapsed, err := q.ListLapsedDevices(ctx, string(wsp), after, maxPageSize)
			devices = nil
			for _, d := range lapsed {
				devices = append(devices, d.ID)
			}
			return err
		})
		if err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "")
		}
		return devices, nil
	}, func(ctx context.Context, id string) error {
		done, err := s.sweepDevice(ctx, wsp, id)
		if done {
			total++
		}
		return err
	})
	return total, errors.Join(ended, err)
}

// sweepDevice signs device out if, on its locked rows, it is active and holds no live family, and reports whether it
// did. The families are locked first, as a refresh takes them (it renews its family, then touches the device): a
// refresh in flight is waited for and its renewal read, and the two can't deadlock. The device row is skipped when
// another transaction holds it (a sign-out, another gateway's sweep); a later sweep takes it.
func (s *Service) sweepDevice(ctx context.Context, wsp core.WorkspaceID, device string) (bool, error) {
	done := false
	err := s.st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		fams, err := q.LockPrincipalFamilies(ctx, string(wsp), device)
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		for _, f := range fams {
			if f.Live {
				return nil
			}
		}
		d, err := q.LockActiveDevice(ctx, string(wsp), device)
		if err != nil {
			if store.IsNotFound(err) {
				return nil
			}
			return kelso.Wrap(problem.Internal, err, "")
		}
		done = true
		return s.retireSignedOut(ctx, q, wsp, d, "system", lapsedReason)
	})
	if err != nil {
		return false, asKelso(err)
	}
	return done, nil
}

// agentLogin is what a request for an agent's login comes to.
type agentLogin struct {
	agent       store.Agent
	by          string
	root        core.PrincipalID
	scopes      []string
	cons        constraintSet
	connections []store.ListUsableConnectionsRow // those of cons, in label order; nil: every one the user can use
	bundles     []core.Bundle                    // that it follows, its own connections beside them
	resources   map[string]bool
}

// askedOf is what a request for a login names itself: its resources and scopes, nil for the default, once its form was checked.
func askedOf(req core.AgentLoginRequest) (l agentLogin, err error) {
	if req.TTL != 0 && (req.TTL < minAgentLoginTTL || req.TTL > maxAgentLoginTTL) {
		return l, kelso.New(problem.InvalidInput, "ttl: 1m to 720h")
	}
	l.resources = map[string]bool{}
	for _, r := range req.Resources {
		if r != "api" && r != "mcp" {
			return l, kelso.New(problem.InvalidInput, "resources")
		}
		l.resources[r] = true
	}
	if len(l.resources) == 0 {
		l.resources = map[string]bool{"api": true, "mcp": true}
	}
	if req.Scopes != nil {
		if _, ok := parseScope(strings.Join(req.Scopes, " ")); !ok || len(req.Scopes) == 0 {
			return l, kelso.New(problem.InvalidInput, "scopes")
		}
	}
	l.scopes = req.Scopes
	return l, nil
}

// checkAgentLogin checks a request for an agent's login in q's transaction: the caller, the agent, and that the login gets no more
// than the caller has to give. It changes nothing.
func (s *Service) checkAgentLogin(ctx context.Context, q *store.Queries, p core.Principal, st core.Standing, agent core.AgentID,
	req core.AgentLoginRequest) (l agentLogin, err error) {
	if err := webUser(p); err != nil && !isDevice(p) {
		return l, err
	}
	if ids.Check(ids.PrefixAgent, string(agent)) != nil {
		return l, errNotFound("agent")
	}
	if l, err = askedOf(req); err != nil {
		return l, err
	}
	ask := ConstraintRequest{}
	if req.Ops != nil {
		if ask.Ops, err = checkList(req.Ops, validGlob); err != nil {
			return l, kelso.New(problem.InvalidInput, "ops")
		}
	}
	c, err := s.admitted(ctx, q, p, st)
	if err != nil {
		return l, err
	}
	l.by, l.root = c.by(), c.root
	a, err := q.GetAgent(ctx, string(p.Workspace), string(agent))
	if err != nil {
		if store.IsNotFound(err) {
			return l, errNotFound("agent")
		}
		return l, kelso.Wrap(problem.Internal, err, "")
	}
	// Only one that the caller registered: of another one it doesn't know who holds the key.
	if !belongsTo(a, c.root) || a.ParentID != string(p.ID) || a.AppID != nil || a.Status != "active" {
		return l, errNotFound("agent")
	}
	if !c.web {
		taken, err := q.HasOwnAgentNamed(ctx, string(p.Workspace), deref(a.OwnerUserID), a.Name, a.ID)
		if err != nil {
			return l, kelso.Wrap(problem.Internal, err, "")
		}
		if taken {
			return l, errAgentNameTaken
		}
	}
	l.agent = a
	_, bound, err := userBound(ctx, q, p.Workspace, string(c.root))
	if err != nil {
		return l, err
	}
	var parent constraintSet
	if c.lin != nil { // a login that was narrowed hands out no more than it holds
		bound, parent = intersectScopes(bound, c.lin.scopes), c.lin.eff
	}
	if l.scopes == nil {
		l.scopes = intersectScopes(agentDefaultScopes, bound)
	} else if !subsetScopes(l.scopes, bound) || slices.ContainsFunc(l.scopes, agentForbidden) {
		return l, kelso.New(problem.InsufficientScope, "scopes beyond what you may give an agent")
	}
	if len(l.scopes) == 0 {
		return l, kelso.New(problem.InsufficientScope, "your roles allow an agent no scope")
	}
	if l.resources["mcp"] && len(intersectScopes(l.scopes, core.MCPScopes)) == 0 {
		return l, kelso.New(problem.InvalidInput, "no scope the MCP endpoint serves")
	}
	if ask.Connections, ask.May, err = connectionIDs(ctx, q, p.Workspace, c.root, parent.Connections, req.Connections, req.May); err != nil {
		var le limitError
		if errors.As(err, &le) {
			return l, kelso.New(problem.InvalidInput, le.Error())
		}
		return l, err
	}
	if l.cons, err = narrow(parent, ask); err != nil {
		return l, kelso.New(problem.InvalidInput, fieldOf(err)+": more than your own login has")
	}
	if req.Follow != nil {
		if checkFollow(req.Follow) != nil {
			return l, kelso.New(problem.InvalidInput, "follow")
		}
		if parent.Connections != nil { // it doesn't end with that login, so nothing would keep it within these later on
			return l, kelso.New(problem.InvalidInput, "follow: your own login is limited to some connections, so only a login lent from it can follow a bundle")
		}
		ask.Follow = req.Follow
		if _, l.bundles, err = follow(ctx, q, p, string(c.root), ask); err != nil {
			return l, err
		}
		l.cons.Connections = append([]string{}, ask.Connections...)
	}
	if len(l.cons.Connections) > 0 {
		if l.connections, err = q.ListUsableConnections(ctx, string(p.Workspace), false, l.cons.Connections, string(c.root)); err != nil {
			return l, kelso.Wrap(problem.Internal, err, "")
		}
	}
	return l, nil
}

var errAgentNameTaken = kelso.New(problem.Conflict, "you have an agent with this name already; choose another one or remove it first")

// AgentLoginStepUpDetails says what a person confirms when their CLI asks for an agent's login. They may read it on a phone, away from
// the machine that asks: which agent, on which machine, what it may do, for which connections and until when. The page of the web admin
// has said it.
func (s *Service) AgentLoginStepUpDetails(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentLoginRequest) ([]string, error) {
	if !isDevice(p) && req.Follow == nil {
		return nil, nil
	}
	var out []string
	st := s.standing(ctx, p.Workspace)
	err := s.st.WithWorkspace(ctx, p.Workspace, func(q *store.Queries) error {
		l, err := s.checkAgentLogin(ctx, q, p, st, agent, req)
		if err != nil {
			return err
		}
		out, err = l.lines(ctx, q, p, req)
		return err
	})
	return out, st.Fault(asKelso(err), p.DPoP)
}

// lines are what a person confirms of l. They say what l really gives, also where the request leaves it out: the rest comes from the
// sign-in that asks, and a change of it before the confirmation is used changes the lines.
func (l agentLogin) lines(ctx context.Context, q *store.Queries, p core.Principal, req core.AgentLoginRequest) ([]string, error) {
	if !isDevice(p) { // the page has said the rest
		return l.bundleLines(), nil
	}
	d, err := q.GetDevice(ctx, string(p.Workspace), string(p.ID))
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "")
	}
	out := []string{
		"Agent: " + l.agent.Name + " (" + l.agent.ID + "), with a login of its own",
		"Machine: " + d.Name + " (" + d.ID + "), where you signed kelso in",
		"Rights: " + rightsLine(l.scopes),
	}
	limit := func(what string, list []string) {
		switch {
		case list == nil:
		case len(list) == 0 || slices.Contains(list, emptyMark):
			out = append(out, what+": none")
		default:
			out = append(out, what+": "+strings.Join(list, ", "))
		}
	}
	limit("Only these operations", l.cons.Ops)
	limit("Only from these addresses", l.cons.IPAllow)
	switch {
	case !l.resources["mcp"]:
		out = append(out, "Only over the API, not over MCP")
	case !l.resources["api"]:
		out = append(out, "Only over MCP, not over the API")
	}
	switch {
	case l.bundles != nil:
		out = append(out, l.bundleLines()...)
	case l.cons.Connections == nil:
		out = append(out, "Connections: all that you can use, also those you add later")
	case len(l.connections) == 0: // the CLI's own login is limited to some that are gone
		out = append(out, "Connections: none that you can use now")
	}
	for _, c := range l.connections {
		out = append(out, "Connection: "+c.Label+" ("+c.Connector+", "+c.ID+")"+l.limitOn(c.ID))
	}
	switch {
	case req.TTL != 0:
		out = append(out, "Until: "+req.TTL.String()+" after it is made, used or not")
	case req.UntilEnded:
		out = append(out, "Until: you end it, also if the agent doesn't work for a long time, unless a longest time of this kelso or your workspace is over")
	default:
		out = append(out, "Until: you end it, or the agent hasn't worked for 30 days (or the time that whoever runs kelso or your workspace has set)")
	}
	return out, nil
}

// limitOn is what l says of a connection where it may not do everything, "" for the others.
func (l agentLogin) limitOn(id string) string {
	may, limited := l.cons.May[id]
	if !limited {
		return ""
	}
	return ", " + mayLine(may)
}

// mayLine says in words what a login may do on a connection that has a limit of its own.
func mayLine(may []string) string {
	words := map[string]string{manifest.CategoryRead: "read", manifest.CategoryWrite: "change things",
		manifest.CategoryOutward: "send to others", manifest.CategoryHighRisk: "do what is high risk"}
	var out []string
	for _, c := range inOrder(may) {
		out = append(out, words[c])
	}
	if len(out) == 0 {
		return "where it may do nothing"
	}
	return "where it may only " + strings.Join(out, ", ")
}

// bundleLines say which bundles l follows, and what is in them now.
func (l agentLogin) bundleLines() []string {
	var out []string
	for _, b := range l.bundles {
		out = append(out, "Follows the access bundle "+strconv.QuoteToGraphic(b.Name)+" ("+b.ID+"): what is in it now, and what you add to it later")
		for _, e := range b.Entries {
			if e.State == core.EntryUsable {
				out = append(out, "In it now: "+e.Label+" ("+string(e.Connection)+")"+l.limitOn(string(e.Connection)))
			}
		}
	}
	return out
}

// follows are the ids of the bundles that l follows, nil for none.
func (l agentLogin) follows() []string {
	var out []string
	for _, b := range l.bundles {
		out = append(out, b.ID)
	}
	return out
}

// rightsLine says in words what scopes allow, and names them unless they are what an agent gets by default.
func rightsLine(scopes []string) string {
	read, write := slices.Contains(scopes, core.ScopeOpsRead), slices.Contains(scopes, core.ScopeOpsWrite)
	words := "may neither read nor write"
	switch {
	case read && write:
		words = "may read and write"
	case read:
		words = "may read, not write"
	case write:
		words = "may write, not read"
	}
	sorted := slices.Sorted(slices.Values(scopes))
	if slices.Equal(sorted, slices.Sorted(slices.Values(agentDefaultScopes))) {
		return words
	}
	return words + " (" + strings.Join(sorted, ", ") + ")"
}

// CreateAgentLogin implements core.DeviceAdmin. The HTTP layer has verified the step-up over the exact request.
func (s *Service) CreateAgentLogin(ctx context.Context, p core.Principal, agent core.AgentID, req core.AgentLoginRequest) (core.AgentLogin, error) {
	var out core.AgentLogin
	st, err := s.withLiveRefreshIDs(ctx, p.Workspace, func(q *store.Queries, st core.Standing, fresh *refreshIDs) error {
		l, err := s.checkAgentLogin(ctx, q, p, st, agent, req)
		if err != nil {
			return err
		}
		lines, err := l.lines(ctx, q, p, req)
		if err != nil {
			return err
		}
		if err := core.ShownMatches(ctx, lines); err != nil {
			return err
		}
		a, err := q.LockAgent(ctx, string(p.Workspace), l.agent.ID) // its key may have changed since l was read
		if err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		}
		if waits, err := q.AgentAwaitsKey(ctx, string(p.Workspace), a.ID); err != nil {
			return kelso.Wrap(problem.Internal, err, "")
		} else if waits {
			return kelso.New(problem.Conflict, "the agent waits for a new key: bind it with the code first")
		}
		if a.ParentID != deref(a.OwnerUserID) { // else it would end with the CLI's login, as what is lent does
			n, err := q.AgentToOwner(ctx, string(p.Workspace), a.ID, a.ParentID)
			switch {
			case store.IsUniqueViolation(err):
				return errAgentNameTaken
			case err != nil:
				return kelso.Wrap(problem.Internal, err, "")
			case n == 0:
				return errNotFound("agent")
			}
			a.ParentID = deref(a.OwnerUserID)
		}
		l.agent = a
		out, err = s.issueAgentLogin(ctx, q, fresh, p, st, l, req)
		return err
	})
	if err != nil {
		return core.AgentLogin{}, st.Fault(asKelso(err), p.DPoP)
	}
	// No access token is returned: the agent refreshes with its own key.
	return out, nil
}

// issueAgentLogin makes the families of an access of its own for l.agent, one for each resource, and returns their refresh tokens.
func (s *Service) issueAgentLogin(ctx context.Context, q *store.Queries, fresh *refreshIDs, p core.Principal, st core.Standing, l agentLogin,
	req core.AgentLoginRequest) (out core.AgentLogin, err error) {
	a, root, scopes, resources := l.agent, l.root, l.scopes, l.resources
	at, err := q.DatabaseClock(ctx, string(p.Workspace))
	if err != nil {
		return out, err
	}
	var notAfter *time.Time
	if req.TTL != 0 {
		end := at.Add(req.TTL)
		notAfter = &end
	}
	if req.UntilEnded { // the agent's other logins too, or one of them would end while the list says that none does
		if _, err := s.keepAll(ctx, q, p, string(root), a.ID, core.KeepUntilEnded, nil); err != nil {
			return out, err
		}
	}
	grant := "web-agent-login"
	if isDevice(p) {
		grant = "cli-agent-login"
	}
	var parent *lineage
	out = core.AgentLogin{Agent: agentView(a), Scopes: scopes, ExpiresAt: notAfter,
		RefreshTokens: map[string]string{}}
	for _, res := range []string{"api", "mcp"} {
		if !resources[res] {
			continue
		}
		aud := s.issuer + "/v1"
		famScopes := scopes
		if res == "mcp" {
			aud = s.issuer + "/mcp"
			famScopes = intersectScopes(scopes, core.MCPScopes)
		}
		famID := ids.New(ids.PrefixFamily)
		wsid := ""
		if parent == nil {
			// The first family starts the agent's work session, as kelso_session=new does for a device's agent.
			if wsid, err = s.resolveSession(ctx, q, sessionReq{wsp: p.Workspace, minter: ids.KindUser, newFamily: famID,
				root: root, session: "new"}); err != nil {
				return out, err
			}
		} else {
			wsid = deref(parent.leaf().Wsid)
		}
		m, err := s.createFamily(ctx, q, fresh, familySpec{
			wsp: p.Workspace, id: famID, principal: core.PrincipalID(a.ID), parent: parent, root: root,
			level: core.LevelStandard, scopes: famScopes, cons: l.cons, follows: l.follows(), wsid: wsid, jkt: a.Jkt, aud: aud,
			notAfter: notAfter, refreshable: true, grant: grant, kept: req.UntilEnded && parent == nil,
		})
		if err != nil {
			return out, err
		}
		out.RefreshTokens[map[string]string{"api": "/v1", "mcp": "/mcp"}[res]] = m.refresh
		out.Session = core.SessionID(wsid)
		// The /mcp family is a child of the /v1 one (05 Resource exchange): revoking the login revokes both.
		if parent == nil {
			out.UntilEnded = m.kept
			if parent, err = s.loadLineage(ctx, q, p.Workspace, famID, st); err != nil {
				return out, err
			}
			out.Connections, out.May, out.Reach = parent.reaches(), parent.eff.May, parent.leaf().Reach
			for _, b := range l.bundles {
				out.Follows = append(out.Follows, core.Named{ID: b.ID, Name: b.Name})
			}
		}
	}
	fields := map[string]any{"agent": a.ID, "by": l.by, "scopes": scopes, "connections": l.cons.Connections, "reach": out.Reach}
	if len(l.cons.May) > 0 {
		fields["may"] = l.cons.May
	}
	if l.bundles != nil {
		fields["follows"] = l.follows()
	}
	if l.cons.Ops != nil {
		fields["ops"] = l.cons.Ops
	}
	if out.UntilEnded {
		fields["until_ended"] = true
	}
	if notAfter != nil {
		fields["not_after"] = notAfter.UTC().Format(time.RFC3339)
	}
	return out, s.appendAudit(ctx, q, p.Workspace, "agent.login_issued", fields)
}
