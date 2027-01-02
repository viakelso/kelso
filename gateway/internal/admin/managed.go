package admin

import (
	"context"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/managed"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The connections of a managed workspace for its app (37 API, Destroying a credential). Whether the app may do this is checked by
// the caller, package managed.

// eventDestroyOrdered is an order to destroy the credential of a connection that has ended already.
const eventDestroyOrdered = "connection.destroy_ordered"

// confirmTime is how long a store that is there may leave an order unconfirmed before a connection that it once confirmed counts as
// not destroyed again: it may have come back from a backup.
const confirmTime = 10 * time.Minute

// maxManagedPage is the longest page of a list.
const maxManagedPage = 200

// OrderDestroyed orders every credential of these connections destroyed, in the transaction that ends them. So no sign-in under way
// brings one back, and whoever stops right after the commit loses nothing: SendOrders sends what is recorded. What a store held that the
// workspace has no more can't be ordered destroyed.
func (a *Admin) OrderDestroyed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, cons []store.Connection) error {
	_, err := a.orderDestroyed(ctx, q, wsp, cons)
	return err
}

// orderDestroyed returns the connections for which something was ordered.
func (a *Admin) orderDestroyed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, cons []store.Connection) (ordered []string, err error) {
	if len(cons) == 0 {
		return nil, nil
	}
	places, err := q.SignInPlaces(ctx, string(wsp))
	if err != nil {
		return nil, internal(err)
	}
	for _, c := range cons {
		slots := a.credentialSlots(c)
		for _, p := range places {
			if p.ConnectionID == c.ID {
				slots = append(slots, p.Slot)
			}
		}
		done, err := a.cfg.Hub.OrderDestroyed(ctx, q, wsp, core.BrokerID(value(c.BrokerID)), c.ID, accountSlots(slots))
		if errors.Is(err, brokerpools.ErrUnknown) {
			return nil, nil // without a store nobody ever signed in
		} else if err != nil {
			return nil, err
		}
		if done {
			ordered = append(ordered, c.ID)
		}
	}
	return ordered, nil
}

// accountSlots are those of slots, and the default one, that can hold something of an account. The others are an OAuth app's, which no
// order can name.
func accountSlots(slots []string) []string {
	slots = slices.DeleteFunc(append(slices.Clone(slots), brokerlocal.SlotDefault), brokerlocal.IsAppSlot)
	slices.Sort(slots)
	return slices.Compact(slots)
}

// ManagedConnections lists the connections of the workspace's users, by id.
func (a *Admin) ManagedConnections(ctx context.Context, wsp core.WorkspaceID, f core.ManagedConnectionFilter) (out []core.ManagedConnection, more bool, err error) {
	if f.Limit <= 0 || f.Limit > maxManagedPage {
		f.Limit = maxManagedPage
	}
	out, err = a.managedConnections(ctx, wsp, store.ManagedConnectionsParams{ExternalID: f.User, After: string(f.After), Lim: int32(f.Limit) + 1}) //nolint:gosec // G115: at most maxManagedPage
	if more = len(out) > f.Limit; more {
		out = out[:f.Limit]
	}
	return out, more, err
}

// ManagedConnection returns one connection, not_found for one that the list doesn't have.
func (a *Admin) ManagedConnection(ctx context.Context, wsp core.WorkspaceID, id core.ConnectionID) (core.ManagedConnection, error) {
	list, err := a.managedConnections(ctx, wsp, store.ManagedConnectionsParams{ID: string(id), Lim: 1})
	if err != nil {
		return core.ManagedConnection{}, err
	}
	if len(list) != 1 {
		return core.ManagedConnection{}, kelso.New(problem.NotFound, "connection")
	}
	return list[0], nil
}

func (a *Admin) managedConnections(ctx context.Context, wsp core.WorkspaceID, arg store.ManagedConnectionsParams) ([]core.ManagedConnection, error) {
	// Before the rows: an order that comes in between is seen with the next look, and never one that isn't recorded.
	of, err := a.cfg.Hub.Orders(ctx, wsp)
	if err != nil {
		return nil, err
	}
	orders := map[string][]tunnelhub.Order{}
	for _, o := range of.Orders {
		if o.Stands {
			orders[o.Connection] = append(orders[o.Connection], o)
		}
	}
	arg.WorkspaceID = string(wsp)
	var out []core.ManagedConnection
	err = a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		out = nil
		rows, err := q.ManagedConnections(ctx, arg)
		if err != nil || len(rows) == 0 {
			return internal(err)
		}
		ids, cons := make([]string, len(rows)), make([]store.Connection, len(rows))
		for i, r := range rows {
			ids[i], cons[i] = r.Connection.ID, r.Connection
		}
		hs, err := a.healthSources(ctx, q, wsp, true, cons...)
		if err != nil {
			return err
		}
		left, err := q.ScheduledLeft(ctx, string(wsp), ids, core.MaxScheduledLeft)
		if err != nil {
			return internal(err)
		}
		scheduled := map[string]core.ScheduledLeft{}
		for _, l := range left {
			s := scheduled[l.ConnectionID]
			s.Count = int(l.Total)
			s.Items = append(s.Items, core.ScheduledItem{Connection: core.ConnectionID(l.ConnectionID), ActsAt: l.ActsAt})
			scheduled[l.ConnectionID] = s
		}
		// How long the store owes what it hasn't confirmed: with its tunnel up, or connected without having caught up.
		here := false
		if of.Epoch != 0 && len(of.Destroyed) > 0 {
			brks, err := q.BrokerGet(ctx, string(wsp), string(of.Broker))
			if err != nil {
				return internal(err)
			}
			here = len(brks) == 1 && keeper.ReachOf(brks[0], a.now()) == keeper.Elsewhere
		}
		owed := func(o tunnelhub.Order) bool {
			since := of.Behind
			if here {
				since = o.Since
			}
			return o.ConfirmedAt == nil && !since.IsZero() && a.now().Sub(since) >= confirmTime
		}
		for _, r := range rows {
			v := a.managedView(r.Connection, orders[r.Connection.ID])
			if at, ok := of.Destroyed[r.Connection.ID]; ok && !slices.ContainsFunc(orders[r.Connection.ID], owed) {
				v.State, v.Destroyed, v.Ordered = core.ManagedDestroyed, &at, true // the orders go with their store
			}
			v.Beyond = v.State != core.ManagedActive && value(r.Connection.BrokerID) != string(of.Broker)
			v.User, v.Scheduled = r.ExternalID, scheduled[r.Connection.ID]
			switch v.State {
			case core.ManagedActive:
				v.Health = string(connectionState(r.Connection, report(hs.input(a, r.Connection, a.now()))))
			case core.ManagedDestructionPending: // not sent while its drafts still need it (SendOrders)
				held, err := q.KeptHoldsStop(ctx, string(wsp), r.Connection.ID)
				if err != nil {
					return internal(err)
				}
				if held {
					v.State = core.ManagedDisabled
				}
			}
			v.ServiceAccess = a.serviceAccess(r, v)
			out = append(out, v)
		}
		return nil
	})
	return out, err
}

// serviceAccess says that nothing ended the access at the service, and why, once the app disconnected the account or removed its user.
// It is nil where the deletion of the workspace ended the connection: the workspace's own answer says what came of those.
func (a *Admin) serviceAccess(r store.ManagedConnectionsRow, v core.ManagedConnection) *core.ManagedServiceAccess {
	disconnected := r.Connection.Status == catalog.StatusRemoved
	if !v.Ordered && !v.Beyond || !disconnected && !r.UserRemoved {
		return nil
	}
	out := &core.ManagedServiceAccess{State: "not_attempted", Reason: "user_removed"}
	if !v.Ordered {
		out.Reason = "credential_out_of_reach"
	} else if disconnected {
		out.Reason = "individual_disconnect_not_supported"
	}
	if m, ok := a.cfg.Registry.Manifest(r.Connection.Connector, int(r.Connection.ConnectorMajor)); ok && m.EndAccess != nil {
		out.Page, out.Instructions = m.EndAccess.Page, m.EndAccess.Instructions
	}
	return out
}

// managedView is a connection with what its orders say, confirmed by the store at its pool's present connection. What it confirmed at an
// earlier one is for the caller.
func (a *Admin) managedView(c store.Connection, orders []tunnelhub.Order) core.ManagedConnection {
	v := core.ManagedConnection{ID: core.ConnectionID(c.ID), Connector: c.Connector, State: core.ManagedActive, AccountID: value(c.AccountID),
		AccountLabel: value(c.AccountLabel), Created: c.CreatedAt, Ordered: len(orders) > 0}
	if m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor)); ok && m.Account != nil {
		v.AccountHost, _ = a.Account(c)
		v.AccountIDSteady = accountIDSteady(m.Account, c)
	}
	if c.EndStop == nil && c.Status != catalog.StatusRemoved {
		if c.BrokerID != nil {
			mgmt, _ := a.cfg.Hub.Management(core.WorkspaceID(c.WorkspaceID), core.BrokerID(*c.BrokerID))
			_, locked := mgmt.Locks[c.ID]
			v.Limited = locked || a.clipped(c)
			for _, cs := range mgmt.Credentials[c.ID] {
				if cs.Slot == brokerlocal.SlotDefault {
					v.SignIn, v.SignInReported = cs.Variant, true
					if cs.Variant == "" && cs.Kind == "token" { // the broker says no way for a typed secret
						v.SignIn = managed.SealedWay(c.Connector)
					}
				}
			}
		}
		return v
	}
	if v.State = core.ManagedDisabled; len(orders) == 0 {
		return v
	}
	v.State = core.ManagedDestroyed
	for _, o := range orders {
		if o.ConfirmedAt == nil {
			v.State, v.Destroyed = core.ManagedDestructionPending, nil
			return v
		}
		if v.Destroyed == nil || o.ConfirmedAt.After(*v.Destroyed) {
			v.Destroyed = o.ConfirmedAt
		}
	}
	v.Confirmed = true
	return v
}

func value(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// EndManaged disconnects an account for the app: in one transaction every use ends and the destruction is ordered, again when it was
// before. The credential goes once its drafts are deleted at the service, or with now at once: then the drafts that are left post by
// themselves, and the connection says so from then on.
func (a *Admin) EndManaged(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, id core.ConnectionID, now bool) (core.ManagedConnection, error) {
	if _, err := a.ManagedConnection(ctx, wsp, id); err != nil {
		return core.ManagedConnection{}, err
	}
	var c store.Connection
	if err := a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		event := "connection.removed"
		rows, err := q.ConnectionEnd(ctx, a.now(), string(wsp), string(id))
		if err == nil && len(rows) == 0 {
			event = eventDestroyOrdered
			rows, err = q.ConnectionGetForUpdate(ctx, string(wsp), string(id))
		}
		if err != nil {
			return internal(err)
		}
		if len(rows) != 1 {
			return kelso.New(problem.NotFound, "connection")
		}
		c = rows[0]
		if event == "connection.removed" {
			host, _ := a.Account(c)
			if err := store.EndConnectSessionsForConnection(ctx, q, c, host, a.now()); err != nil {
				return internal(err)
			}
		}
		if err := keeper.MarkEnding(ctx, q, wsp, []string{c.ID}, a.now()); err != nil {
			return internal(err)
		}
		if now {
			if err := q.ConnectionEndsAtOnce(ctx, string(wsp), c.ID); err != nil {
				return internal(err)
			}
		}
		if ordered, err := a.orderDestroyed(ctx, q, wsp, []store.Connection{c}); err != nil {
			return err
		} else if len(ordered) == 0 && event == eventDestroyOrdered {
			return nil // nothing was done
		}
		return a.auditIn(ctx, q, wsp, event, core.PrincipalID(by.App), by.Fields(map[string]any{"connection": c.ID, "label": c.Label, "at_once": now}))
	}); err != nil {
		return core.ManagedConnection{}, err
	}
	lim := keeper.RequestLimits
	if now {
		lim.GiveUp = core.KeptDisconnected
	}
	keeper.FollowUp(ctx, keeper.FollowUpTime, a.cfg.Log, func(ctx context.Context) struct{} {
		_, retrying := a.finishEnding(ctx, wsp, c, lim)
		if !retrying {
			if _, err := a.sendOrders(ctx, wsp, c.ID); err != nil { // the job goes on
				a.cfg.Log.Warn("order a disconnected account's credential destroyed", "connection", c.ID, "err", err.Error())
			}
		}
		return struct{}{}
	})
	return a.ManagedConnection(ctx, wsp, id)
}

// DestroyAgain orders the credentials of a removed user's connections destroyed once more.
func (a *Admin) DestroyAgain(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, user core.UserID) error {
	return a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		cons, err := q.ConnectionsOwnedBy(ctx, string(wsp), string(user))
		if err != nil || len(cons) == 0 {
			return internal(err)
		}
		ids, err := a.orderDestroyed(ctx, q, wsp, cons)
		if err != nil || len(ids) == 0 {
			return err
		}
		return a.auditIn(ctx, q, wsp, eventDestroyOrdered, core.PrincipalID(by.App), by.Fields(map[string]any{"user": string(user), "connections": ids}))
	})
}

// clipped reports whether the broker holds a connection to less than was asked for when it was made: its host allows no more
// for new connections, or the ceiling was narrowed since.
func (a *Admin) clipped(c store.Connection) bool {
	asked, stored := apiCeiling(c.RequestedCeiling), apiCeiling(c.StoredCeiling)
	if asked == nil || stored == nil {
		return false
	}
	want, err := localCeiling(*asked)
	if err != nil {
		return false
	}
	has, err := localCeiling(*stored)
	if err != nil {
		return false
	}
	most := uint64(brokerlocal.MaxFileBytes)
	if m, ok := a.cfg.Registry.Manifest(c.Connector, int(c.ConnectorMajor)); ok {
		most = m.FileMaxBytes() // a limit on downloads above the connector's own takes nothing away
	}
	return brokerlocal.WiderThanCap(has, want, most)
}
