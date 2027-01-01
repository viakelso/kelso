package tunnelhub

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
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
	// Stands: somebody ordered it, and nobody has signed in there since. Otherwise it is what the store itself reported.
	Stands bool
}

// StoreOrders are the orders for a workspace's store.
type StoreOrders struct {
	Broker core.BrokerID
	Orders []Order
	// Epoch is that of the pool's present connection if the store caught up in it. Only then an order can go over the store's
	// tunnel. 0: it hears every order before it is used again, except one that waits (wordFor).
	Epoch int64
	// Behind is since when the pool is connected without the store having caught up, zero if it has or no pool holds it.
	Behind time.Time
	// Destroyed is when the store first confirmed that everything of an ended connection is destroyed, for those of which it did.
	Destroyed map[string]time.Time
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
	return orderErr(h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		_, err := h.learnIn(ctx, q, wsp, poolwire.List{Highest: upTo, Retired: []poolwire.Retirement{{Connection: connection, Slot: slot, UpTo: upTo}}}, 1, nil)
		return err
	}))
}

// OrderDestroyed orders whatever is in these slots of a connection destroyed, in the caller's transaction, a sign-in under way too.
// brokerpools.ErrUnknown: the workspace has no store in a pool. An ordinary workspace's store takes no order, and that is a
// conflict. brk is the connection's broker: if the workspace has another store since, nothing is ordered, because that one never had
// the credential and would confirm the order all the same. After the commit the caller wakes the job that sends the order.
func (h *Hub) OrderDestroyed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, connection string, slots []string) (ordered bool, err error) {
	row, have, err := known(ctx, q, wsp)
	if err != nil {
		return false, orderErr(err)
	}
	if row.BrokerID != string(brk) {
		return false, nil
	}
	if row.Ordinary {
		return false, kelso.New(problem.Conflict, "the store of an ordinary workspace takes no order: its host destroys credentials")
	}
	// The next number and not the highest one: so this order differs from one before, and a sign-in under way sees that it came
	// (SignInNumbered).
	l := poolwire.List{Highest: have.Highest + 1}
	for _, s := range slots {
		l.Retired = append(l.Retired, poolwire.Retirement{Connection: connection, Slot: s, UpTo: l.Highest})
	}
	_, err = h.learnIn(ctx, q, wsp, l, 1, func(l poolwire.List) error {
		places, err := q.SignInPlaces(ctx, string(wsp))
		if err != nil {
			return err
		}
		return room(l, places)
	})
	return err == nil, orderErr(err)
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

// SignInTime is the longest that a sign-in counts as under way: the longest wait for a broker's answer, and two minutes for storing its
// number and for the difference between the clocks of two gateways.
const SignInTime = grant.MaxTimeoutMillis*time.Millisecond + 2*time.Minute

// openSince is when a sign-in that is still under way began at the earliest. One that nobody settled by then is given up: its gateway
// was stopped, or its answer lost.
func (h *Hub) openSince() time.Time { return h.cfg.Clock.Now().Add(-SignInTime) }

// SignInBegins is asked before a broker is sent a credential for a slot, or begins a sign-in there. For a pool's store it keeps the
// place for the slot's order, and is an error if there is none left or the workspace is being deleted: then nothing may be sent.
// It counts as under way until SignInNumbered or SignInRefused gets what this returns.
func (h *Hub) SignInBegins(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, connection, slot string) (began core.SignInStart, err error) {
	if !brokerlocal.ValidConnectionID(connection) || !brokerlocal.ValidSlot(slot) || brokerlocal.IsAppSlot(slot) {
		return began, nil // no sign-in is there, and no order can name it
	}
	err = h.inStore(ctx, wsp, brk, func(q *store.Queries, have poolwire.List) error {
		// Under the lock that an order takes too: whoever ends the connection orders its slots in the same transaction.
		if n, err := q.ConnectionGoesOn(ctx, string(wsp), connection); err != nil {
			return err
		} else if len(n) == 0 {
			return kelso.New(problem.Conflict, "the connection has ended")
		}
		_, ordered, err := orderOf(ctx, q, wsp, connection, slot)
		if err != nil {
			return err
		}
		places, err := q.SignInPlaces(ctx, string(wsp))
		if err != nil {
			return err
		}
		if placeOf(places, connection, slot) < 0 {
			places = append(places, store.SignInPlacesRow{ConnectionID: connection, Slot: slot})
		}
		if err := q.SignInPlaceAdd(ctx, string(wsp), connection, slot); err != nil {
			return err
		}
		if err := q.SignInsGivenUp(ctx, string(wsp), h.openSince()); err != nil {
			return err
		}
		began = core.SignInStart{ID: rand.Text(), Ordered: ordered}
		if err := q.SignInUnderWay(ctx, store.SignInUnderWayParams{WorkspaceID: string(wsp), ID: began.ID, ConnectionID: connection, Slot: slot,
			Ordered: ordered, Now: h.cfg.Clock.Now()}); err != nil {
			return err
		}
		return room(have, places)
	})
	return began, err
}

// GiveUpSignIns removes the sign-ins whose time is over. They have counted for nothing since then.
func (h *Hub) GiveUpSignIns(ctx context.Context, wsp core.WorkspaceID) error {
	return h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if _, err := q.StoreStandingLock(ctx, string(wsp)); err != nil {
			return err
		}
		return q.SignInsGivenUp(ctx, string(wsp), h.openSince())
	})
}

// SignInRefused notes that the store has nothing of a sign-in that began, and gets nothing of it any more. When that isn't known,
// nobody says so, and the sign-in is given up with the time.
func (h *Hub) SignInRefused(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, connection, slot string, began core.SignInStart) error {
	if brokerlocal.IsAppSlot(slot) {
		return nil
	}
	return h.inStore(ctx, wsp, brk, func(q *store.Queries, _ poolwire.List) error {
		return q.SignInSettled(ctx, string(wsp), began.ID)
	})
}

func placeOf(places []store.SignInPlacesRow, connection, slot string) int {
	return slices.IndexFunc(places, func(p store.SignInPlacesRow) bool { return p.ConnectionID == connection && p.Slot == slot })
}

// orderOf returns up to where a slot's sign-ins are retired, and how many times somebody ordered that.
func orderOf(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, connection, slot string) (upTo uint64, ordered int64, err error) {
	rows, err := q.CredentialOrderGet(ctx, string(wsp), connection, slot)
	if err != nil || len(rows) == 0 {
		return 0, 0, err
	}
	return uint64(rows[0].UpTo), rows[0].Ordered, nil //nolint:gosec // G115: > 0 by the schema
}

// SignInNumbered stores the number that a broker gave a sign-in, before anybody gets its address or hears that it is done. began is
// what SignInBegins returned for this very sign-in, nil when its number was stored before. If somebody ordered the slot destroyed
// since then, the order covers this one too, and that is an error. So is a number that is retired already: the store hadn't heard
// of that when it gave the number.
func (h *Hub) SignInNumbered(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, connection, slot string, began *core.SignInStart, number uint64) error {
	if brokerlocal.IsAppSlot(slot) {
		return nil
	}
	ended := false
	err := h.inStore(ctx, wsp, brk, func(q *store.Queries, _ poolwire.List) error {
		if number == 0 {
			return kelso.New(problem.UnknownOutcome, "the store gave the sign-in no number")
		}
		places, err := q.SignInPlaces(ctx, string(wsp))
		if err != nil {
			return err
		}
		if placeOf(places, connection, slot) < 0 {
			return kelso.New(problem.UnknownOutcome, "nothing began in this slot")
		}
		upTo, ordered, err := orderOf(ctx, q, wsp, connection, slot)
		if err != nil {
			return err
		}
		l, since := poolwire.List{Highest: number}, began != nil && ordered > began.Ordered
		if began != nil {
			if err := q.SignInSettled(ctx, string(wsp), began.ID); err != nil {
				return err
			}
		}
		if ended = since || number <= upTo; number > upTo && since {
			l.Retired = []poolwire.Retirement{{Connection: connection, Slot: slot, UpTo: number}}
		}
		if !ended {
			if err := q.SignInPlaceNumbered(ctx, ordered, string(wsp), connection, slot); err != nil {
				return err
			}
		}
		_, err = h.learnIn(ctx, q, wsp, l, 0, nil)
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
		gone, err := q.DestroyedConnections(ctx, string(wsp))
		if err != nil {
			return err
		}
		out.Destroyed = make(map[string]time.Time, len(gone))
		for _, g := range gone {
			out.Destroyed[g.ConnectionID] = g.DestroyedAt
		}
		rows, err = q.CredentialOrders(ctx, string(wsp))
		return err
	}); err != nil {
		return StoreOrders{}, kelso.Wrap(problem.Internal, err, "")
	}
	if len(rows) == 0 {
		return out, nil
	}
	// Read after the orders: a connection that began since makes confirmations count less, never more.
	link, err := h.cfg.Pools.Holds(ctx, wsp, out.Broker)
	if err != nil {
		return StoreOrders{}, kelso.Wrap(problem.Internal, err, "")
	}
	if link != nil && permit != nil && *permit == link.Epoch {
		out.Epoch = link.Epoch
	} else if link != nil {
		out.Behind = link.Since
	}
	for _, r := range rows {
		o := Order{Connection: r.ConnectionID, Slot: r.Slot, UpTo: uint64(r.UpTo), Since: r.ChangedAt, Unheard: r.ConfirmedAt == nil, Stands: r.Stands} //nolint:gosec // G115: > 0 by the schema
		if link != nil && r.ConfirmedEpoch != nil && *r.ConfirmedEpoch == link.Epoch {
			o.ConfirmedAt = r.ConfirmedAt
		}
		out.Orders = append(out.Orders, o)
	}
	return out, nil
}

// OrderConfirmed notes that the store carried out an order that it got over its tunnel. of is what Orders returned before the order
// was sent. It reports false, and notes nothing, if the pool connected again since: the store may have come back from a backup in
// between. So it does if the order has a higher number by now. newer is the number of a newer sign-in that the slot still holds, 0
// for none: unless the gateway numbered one there since the order, or one is under way, that one is ordered destroyed too, and nothing is noted.
func (h *Hub) OrderConfirmed(ctx context.Context, wsp core.WorkspaceID, of StoreOrders, o Order, newer uint64) (noted bool, err error) {
	if of.Epoch == 0 {
		return false, nil
	}
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		st, err := q.StoreStandingLock(ctx, string(wsp))
		if err != nil || len(st) != 1 || st[0].BrokerID != string(of.Broker) || st[0].Epoch == nil || *st[0].Epoch != of.Epoch {
			return err
		}
		if newer > o.UpTo {
			if _, err := h.learnIn(ctx, q, wsp, poolwire.List{Highest: newer}, 0, nil); err != nil {
				return err
			}
			if n, err := q.CredentialOrdersRaise(ctx, store.CredentialOrdersRaiseParams{UpTo: int64(newer), Now: h.cfg.Clock.Now(), //nolint:gosec // G115: learnIn checked it
				WorkspaceID: string(wsp), ConnectionID: o.Connection, Slot: o.Slot, OpenSince: h.openSince()}); err != nil || n > 0 {
				return err
			}
			// Not raised: a sign-in since the order. While it is under way, nobody knows yet whether the newer number is its.
			_, ordered, err := orderOf(ctx, q, wsp, o.Connection, o.Slot)
			if err != nil {
				return err
			}
			places, err := q.SignInPlaces(ctx, string(wsp))
			if err != nil {
				return err
			}
			if i := placeOf(places, o.Connection, o.Slot); i >= 0 && places[i].After < ordered {
				return nil
			}
		}
		n, err := q.CredentialOrderConfirm(ctx, store.CredentialOrderConfirmParams{Epoch: of.Epoch, Now: h.cfg.Clock.Now(), WorkspaceID: string(wsp),
			ConnectionID: o.Connection, Slot: o.Slot, UpTo: int64(o.UpTo)}) //nolint:gosec // G115: from Orders
		if noted = n == 1; err != nil || !noted {
			return err
		}
		return q.ConnectionsDestroyed(ctx, h.cfg.Clock.Now(), string(wsp), o.Connection, of.Epoch)
	})
	if err != nil {
		return false, kelso.Wrap(problem.Internal, err, "")
	}
	return noted, nil
}

// RetireGeneration records cleanup of one late activation in the caller's transaction. It does not cover a newer
// sign-in, or turn the fixed boundary into a standing order that grows with later sign-ins.
func (h *Hub) RetireGeneration(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, connection, slot string, generation uint64) error {
	row, _, err := known(ctx, q, wsp)
	if err != nil {
		return orderErr(err)
	}
	if row.Ordinary || row.BrokerID != string(brk) {
		return kelso.New(problem.Conflict, "the workspace's store changed")
	}
	_, err = h.learnIn(ctx, q, wsp, poolwire.List{Highest: generation, Retired: []poolwire.Retirement{{Connection: connection, Slot: slot, UpTo: generation}}}, 0, nil)
	return orderErr(err)
}
