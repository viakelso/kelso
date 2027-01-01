package admin

import (
	"context"
	"errors"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The connections of a managed workspace for its app (37 API, Destroying a credential). Whether the app may do this is checked by
// the caller, package managed.

// eventDestroyOrdered is an order to destroy the credential of a connection that has ended already.
const eventDestroyOrdered = "connection.destroy_ordered"

// maxManagedPage is the longest page of a list.
const maxManagedPage = 200

// OrderDestroyed orders every credential of these connections destroyed, in the transaction that ends them. So no sign-in under way
// brings one back, and whoever stops right after the commit loses nothing: SendOrders sends what is recorded.
func (a *Admin) OrderDestroyed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, cons []store.Connection) error {
	if len(cons) == 0 {
		return nil
	}
	places, err := q.SignInPlaces(ctx, string(wsp))
	if err != nil {
		return internal(err)
	}
	for _, c := range cons {
		slots := append(a.credentialSlots(c), brokerlocal.SlotDefault)
		for _, p := range places {
			if p.ConnectionID == c.ID {
				slots = append(slots, p.Slot)
			}
		}
		slots = slices.DeleteFunc(slots, func(s string) bool { return s == brokerlocal.SlotApp }) // the app's own, of no account
		slices.Sort(slots)
		if err := a.cfg.Hub.OrderDestroyed(ctx, q, wsp, c.ID, slices.Compact(slots)); errors.Is(err, brokerpools.ErrUnknown) {
			return nil // without a store nobody ever signed in
		} else if err != nil {
			return err
		}
	}
	return nil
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
		var one *store.Connection
		if len(rows) == 1 {
			one = &rows[0].Connection
		}
		hs, err := a.healthSources(ctx, q, wsp, one)
		if err != nil {
			return err
		}
		for _, r := range rows {
			v := a.managedView(r.Connection, orders[r.Connection.ID])
			v.User = r.ExternalID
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
			out = append(out, v)
		}
		return nil
	})
	return out, err
}

// managedView is a connection with what its orders say. A destruction counts once the store has confirmed every one at its pool's
// present connection: a pool that came back from a backup confirms anew.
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
			_, v.Limited = mgmt.Locks[c.ID]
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
// themselves, and the answer names them.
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
		if err := keeper.MarkEnding(ctx, q, wsp, []string{c.ID}, a.now()); err != nil {
			return internal(err)
		}
		if now {
			if err := q.ConnectionEndsAtOnce(ctx, string(wsp), c.ID); err != nil {
				return internal(err)
			}
		}
		if err := a.OrderDestroyed(ctx, q, wsp, []store.Connection{c}); err != nil {
			return err
		}
		return a.auditIn(ctx, q, wsp, event, core.PrincipalID(by.App), by.Fields(map[string]any{"connection": c.ID, "label": c.Label, "at_once": now}))
	}); err != nil {
		return core.ManagedConnection{}, err
	}
	lim := keeper.RequestLimits
	if now {
		lim.GiveUp = core.KeptDisconnected
	}
	drafts, _ := keeper.FollowUp(ctx, keeper.FollowUpTime, a.cfg.Log, func(ctx context.Context) core.KeptEnded {
		drafts, retrying := a.finishEnding(ctx, wsp, c, lim)
		if !retrying {
			if _, err := a.sendOrders(ctx, wsp, c.ID); err != nil { // the job goes on
				a.cfg.Log.Warn("order a disconnected account's credential destroyed", "connection", c.ID, "err", err.Error())
			}
		}
		return drafts
	})
	v, err := a.ManagedConnection(ctx, wsp, id)
	v.Drafts = drafts
	return v, err
}

// DestroyAgain orders the credentials of a removed user's connections destroyed once more.
func (a *Admin) DestroyAgain(ctx context.Context, wsp core.WorkspaceID, by core.ManagingCaller, user core.UserID) error {
	return a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		cons, err := q.ConnectionsOwnedBy(ctx, string(wsp), string(user))
		if err != nil || len(cons) == 0 {
			return internal(err)
		}
		if err := a.OrderDestroyed(ctx, q, wsp, cons); err != nil {
			return err
		}
		ids := make([]string, len(cons))
		for i, c := range cons {
			ids[i] = c.ID
		}
		return a.auditIn(ctx, q, wsp, eventDestroyOrdered, core.PrincipalID(by.App), by.Fields(map[string]any{"user": string(user), "connections": ids}))
	})
}
