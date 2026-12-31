package tunnelhub

import (
	"context"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/poolwire"
)

// This file is about the sign-ins in a workspace's store in a pool: their numbers, the orders to destroy them, and what became of
// those (37 Destroying a credential).

// Order is an order to destroy every sign-in of a slot up to a number.
type Order struct {
	Connection, Slot string
	UpTo             uint64
	Since            time.Time // when it got this number
	// ConfirmedAt is when the store confirmed it, nil if it didn't at its pool's present connection.
	ConfirmedAt *time.Time
	// Unheard: the store has never confirmed it.
	Unheard bool
}

// StoreOrders are the orders for a workspace's store.
type StoreOrders struct {
	Broker core.BrokerID
	Orders []Order
	// Epoch is that of the pool's present connection if the store caught up in it. Only then an order can go over the store's
	// tunnel. 0: it hears every order before it is used again.
	Epoch int64
}

// orderErr is what somebody who orders something, or begins a sign-in, is told.
func orderErr(err error) error {
	var ke *kelso.Error
	switch {
	case err == nil, errors.As(err, &ke):
		return err
	case errors.Is(err, poolwire.ErrTooMuch):
		return kelso.New(problem.Conflict, "the workspace has as many sign-ins and orders as its store can keep")
	case errors.Is(err, poolwire.ErrInvalid):
		return kelso.New(problem.InvalidInput, "connection, slot or number")
	case store.IsDeleting(err):
		return kelso.New(problem.Conflict, "the workspace is being deleted")
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// RecordOrder records that every sign-in of a slot up to a number is destroyed. In an ordinary workspace only the number is kept,
// so that it isn't given again. It is an error when no more orders can be kept: nothing is recorded then.
func (h *Hub) RecordOrder(ctx context.Context, wsp core.WorkspaceID, connection, slot string, upTo uint64) error {
	_, err := h.learn(ctx, wsp, poolwire.List{Highest: upTo, Retired: []poolwire.Retirement{{Connection: connection, Slot: slot, UpTo: upTo}}})
	return orderErr(err)
}

// OrderDestroyed orders whatever is in these slots of a connection destroyed, in the caller's transaction, a sign-in under way too.
// brokerpools.ErrUnknown: the workspace has no store in a pool. An ordinary workspace's store takes no order, and that is a
// conflict. After the commit the caller wakes the job that sends the order.
func (h *Hub) OrderDestroyed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, connection string, slots []string) error {
	row, have, err := known(ctx, q, wsp)
	if err != nil {
		return orderErr(err)
	}
	if row.Ordinary {
		return kelso.New(problem.Conflict, "the store of an ordinary workspace takes no order: its host destroys credentials")
	}
	// The next number and not the highest one: so this order differs from one before, and a sign-in under way sees that it came
	// (SignInNumbered).
	l := poolwire.List{Highest: have.Highest + 1}
	for _, s := range slots {
		l.Retired = append(l.Retired, poolwire.Retirement{Connection: connection, Slot: s, UpTo: l.Highest})
	}
	_, err = h.learnIn(ctx, q, wsp, l, func(l poolwire.List) error {
		places, err := q.SignInPlaces(ctx, string(wsp))
		if err != nil {
			return err
		}
		return room(l, places)
	})
	return orderErr(err)
}

// room returns ErrTooMuch if the orders there are and those that each place is kept for would be more than a store keeps.
func room(l poolwire.List, places []store.SignInPlacesRow) error {
	ordered := make(map[[2]string]bool, len(l.Retired))
	for _, r := range l.Retired {
		ordered[[2]string{r.Connection, r.Slot}] = true
	}
	all := poolwire.List{Retired: slices.Clone(l.Retired)}
	for _, p := range places {
		if !ordered[[2]string{p.ConnectionID, p.Slot}] {
			all.Retired = append(all.Retired, poolwire.Retirement{Connection: p.ConnectionID, Slot: p.Slot})
		}
	}
	if all.Size() > poolwire.MaxList {
		return poolwire.ErrTooMuch
	}
	return nil
}

// inStore runs fn in a transaction if brk is the workspace's store in a pool. Every other broker numbers no sign-in, and there is
// nothing to do for it.
func (h *Hub) inStore(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, fn func(q *store.Queries, have poolwire.List) error) error {
	row, err := h.brokerRow(ctx, wsp, brk)
	if err != nil || !ofPool(row) {
		return err
	}
	return orderErr(h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		st, have, err := known(ctx, q, wsp)
		switch {
		case errors.Is(err, brokerpools.ErrUnknown) || err == nil && st.BrokerID != string(brk):
			return kelso.New(problem.BrokerUnavailable, "the workspace has another store now")
		case err != nil:
			return err
		}
		return fn(q, have)
	}))
}

// SignInBegins is asked before a broker is sent a credential for a slot, or begins a sign-in there. For a pool's store it keeps the
// place for the slot's order, and is an error if there is none left or the workspace is being deleted: then nothing may be sent.
func (h *Hub) SignInBegins(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, connection, slot string) error {
	if !brokerlocal.ValidConnectionID(connection) || !brokerlocal.ValidSlot(slot) || slot == brokerlocal.SlotApp {
		return nil // no sign-in is there, and no order can name it
	}
	return h.inStore(ctx, wsp, brk, func(q *store.Queries, have poolwire.List) error {
		if err := q.SignInPlaceDrop(ctx, string(wsp), connection, slot); err != nil {
			return err
		}
		if err := q.SignInPlaceAdd(ctx, string(wsp), connection, slot, int64(orderedUpTo(have, connection, slot))); err != nil { //nolint:gosec // G115: read from a bigint
			return err
		}
		places, err := q.SignInPlaces(ctx, string(wsp))
		if err != nil {
			return err
		}
		return room(have, places)
	})
}

func orderedUpTo(l poolwire.List, connection, slot string) uint64 {
	for _, r := range l.Retired {
		if r.Connection == connection && r.Slot == slot {
			return r.UpTo
		}
	}
	return 0
}

// SignInNumbered stores the number that a broker gave a sign-in, before anybody gets its address or hears that it is done. If the
// slot was ordered destroyed since SignInBegins, the order covers this one too, and that is an error. So is a number that an order
// covers already: the store hadn't heard of that when it gave the number.
func (h *Hub) SignInNumbered(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, connection, slot string, number uint64) error {
	if slot == brokerlocal.SlotApp {
		return nil
	}
	ended := false
	err := h.inStore(ctx, wsp, brk, func(q *store.Queries, have poolwire.List) error {
		if number == 0 {
			return kelso.New(problem.UnknownOutcome, "the store gave the sign-in no number")
		}
		places, err := q.SignInPlaces(ctx, string(wsp))
		if err != nil {
			return err
		}
		i := slices.IndexFunc(places, func(p store.SignInPlacesRow) bool { return p.ConnectionID == connection && p.Slot == slot })
		if i < 0 {
			return kelso.New(problem.UnknownOutcome, "nothing began in this slot")
		}
		l, upTo := poolwire.List{Highest: number}, orderedUpTo(have, connection, slot)
		since := upTo > uint64(places[i].Ordered) //nolint:gosec // G115: >= 0 by the schema
		if ended = since || number <= upTo; number > upTo && since {
			l.Retired = []poolwire.Retirement{{Connection: connection, Slot: slot, UpTo: number}}
		}
		_, err = h.learnIn(ctx, q, wsp, l, nil)
		return err
	})
	if err == nil && ended {
		return kelso.New(problem.Conflict, "the credential that was here is still to be destroyed, and this sign-in goes with it: begin another one")
	}
	return err
}

// Orders returns every order for the workspace's store, none if it has no store in a pool. When the pool doesn't hold the store any
// more, none is confirmed.
func (h *Hub) Orders(ctx context.Context, wsp core.WorkspaceID) (out StoreOrders, err error) {
	if h.cfg.Pools == nil {
		return out, nil
	}
	var rows []store.CredentialOrdersRow
	var permit *int64
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		st, err := q.StoreStandingGet(ctx, string(wsp))
		if err != nil || len(st) == 0 {
			return err
		}
		out.Broker, permit = core.BrokerID(st[0].BrokerID), st[0].Epoch
		rows, err = q.CredentialOrders(ctx, string(wsp))
		return err
	}); err != nil {
		return StoreOrders{}, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return out, nil
	}
	// Read after the orders: a connection that began since makes confirmations count less, never more.
	epoch, holds, err := h.cfg.Pools.Holds(ctx, wsp, out.Broker)
	if err != nil {
		return StoreOrders{}, kelso.Wrap(problem.Internal, err, "")
	}
	if holds && permit != nil && *permit == epoch {
		out.Epoch = epoch
	}
	for _, r := range rows {
		o := Order{Connection: r.ConnectionID, Slot: r.Slot, UpTo: uint64(r.UpTo), Since: r.ChangedAt, Unheard: r.ConfirmedAt == nil} //nolint:gosec // G115: > 0 by the schema
		if holds && r.ConfirmedEpoch != nil && *r.ConfirmedEpoch == epoch {
			o.ConfirmedAt = r.ConfirmedAt
		}
		out.Orders = append(out.Orders, o)
	}
	return out, nil
}

// OrderConfirmed notes that the store carried out an order that it got over its tunnel. of is what Orders returned before the order
// was sent. It reports false, and notes nothing, if the pool connected again since: the store may have come back from a backup in
// between. So it does if the order has a higher number by now.
func (h *Hub) OrderConfirmed(ctx context.Context, wsp core.WorkspaceID, of StoreOrders, o Order) (noted bool, err error) {
	if of.Epoch == 0 {
		return false, nil
	}
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		st, err := q.StoreStandingLock(ctx, string(wsp))
		if err != nil || len(st) != 1 || st[0].BrokerID != string(of.Broker) || st[0].Epoch == nil || *st[0].Epoch != of.Epoch {
			return err
		}
		n, err := q.CredentialOrderConfirm(ctx, store.CredentialOrderConfirmParams{Epoch: of.Epoch, Now: h.cfg.Clock.Now(), WorkspaceID: string(wsp),
			ConnectionID: o.Connection, Slot: o.Slot, UpTo: int64(o.UpTo)}) //nolint:gosec // G115: from Orders
		noted = n == 1
		return err
	})
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	return noted, nil
}
