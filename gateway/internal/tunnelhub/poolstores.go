package tunnelhub

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/poolwire"
	"viakelso.com/kelso/pkg/sas"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// This file is a workspace's store in a pool: whose it is, what it has to catch up with, and when its tunnel is let in
// (37 Pool and gateway). The identity side has the pool's epoch and the store's enrolment. The workspace side has the numbers,
// the orders and the permit, all in one place, because no transaction spans both: a permit is given in the transaction that
// compares what the store carried out with what is known at that moment. It counts while its epoch is the pool's present one.

// prefixEnrolment is that of an enrolment id, which a store's broker row has in place of a join token's.
const prefixEnrolment = "enr_"

// poolBrokerGroups are the names of the group that a store's broker is in: the first one that is free, or whose group requires no
// assurance. A store has none, and policy takes what the group requires for what its brokers have.
func poolBrokerGroups(yield func(string) bool) {
	if !yield("default") || !yield("broker-pool") {
		return
	}
	for i := 2; yield(fmt.Sprintf("broker-pool-%d", i)); i++ {
	}
}

var (
	errNoPermit    = connect.NewError(connect.CodePermissionDenied, errors.New("no permit of the pool's present connection"))
	errStoreGone   = connect.NewError(connect.CodePermissionDenied, errors.New("the pool doesn't hold this store any more"))
	errOtherRun    = connect.NewError(connect.CodePermissionDenied, errors.New("another copy of the pool connected since"))
	errPoolsKey    = connect.NewError(connect.CodePermissionDenied, errors.New("the key is a broker pool's"))
	errStoreTaken  = errors.New("tunnelhub: another broker or store has the key, or the store is revoked")
	errPermitStale = errors.New("tunnelhub: a newer connection gave a permit")
)

func ofPool(b store.Broker) bool { return strings.HasPrefix(b.JoinTokenID, prefixEnrolment) }

// poolStoreStands checks that the pool still holds the store that row is the broker of, and returns the pool's newest
// connection, nil for an ordinary broker. An ordinary broker's key must not be a pool's in the same workspace: Register asks that too, but the two are
// kept on two sides that share no transaction, so a key that joins twice at once gets both.
func (h *Hub) poolStoreStands(ctx context.Context, row store.Broker) (*brokerpools.Link, error) {
	if h.cfg.Pools == nil {
		if ofPool(row) {
			return nil, errStoreGone
		}
		return nil, nil //nolint:nilnil // an ordinary broker
	}
	if !ofPool(row) {
		switch pool, err := h.cfg.Pools.Get(ctx, core.BrokerID(row.ID)); {
		case err != nil:
			return nil, errStore
		case pool != nil && pool.WorkspaceID == row.WorkspaceID:
			return nil, errPoolsKey
		}
		return nil, nil //nolint:nilnil // an ordinary broker
	}
	link, err := h.cfg.Pools.Holds(ctx, core.WorkspaceID(row.WorkspaceID), core.BrokerID(row.ID))
	if err != nil {
		return nil, errStore
	}
	if link == nil {
		return nil, errStoreGone
	}
	return link, nil
}

// checkPermit lets the tunnel of a pool's store in only with the permit that its pool got for it in its newest connection. Every
// other broker has none. It returns the run of that pool, "" for another broker.
func (h *Hub) checkPermit(ctx context.Context, row store.Broker, permit []byte) (poolRun string, err error) {
	link, err := h.poolStoreStands(ctx, row)
	if err != nil {
		return "", err
	}
	if !ofPool(row) {
		if len(permit) > 0 {
			return "", errNoPermit
		}
		return "", nil
	}
	var known []store.StoreStanding
	if err := h.cfg.Tx(ctx, core.WorkspaceID(row.WorkspaceID), func(q *store.Queries) (err error) {
		known, err = q.StoreStandingGet(ctx, row.WorkspaceID)
		return err
	}); err != nil {
		return "", errStore
	}
	if len(known) != 1 || known[0].BrokerID != row.ID || known[0].Epoch == nil || *known[0].Epoch != link.Epoch || len(known[0].Permit) != poolwire.NonceSize ||
		subtle.ConstantTimeCompare(known[0].Permit, permit) != 1 {
		return "", errNoPermit
	}
	return link.Run, nil
}

// WantStore asks a pool for the store of a workspace that has none, or whose store is gone: it was removed, or its pool was revoked.
// The new one has nothing of the old one, whose accounts have to be connected again. The app that runs the workspace, if any, stays
// the store's.
func (h *Hub) WantStore(ctx context.Context, wsp core.WorkspaceID, pool core.BrokerID) error {
	if h.cfg.Pools == nil {
		return errNoPools
	}
	var app string
	if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		side, err := q.GetManagedSide(ctx, string(wsp))
		app = side.Manager
		return err
	}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	st, err := h.cfg.Pools.Want(ctx, wsp, pool, app, h.cfg.Clock.Now())
	if err != nil {
		return err
	}
	if st.BrokerID != nil {
		switch row, err := h.brokerRow(ctx, wsp, core.BrokerID(*st.BrokerID)); {
		case kelso.CodeOf(err) == problem.NotFound: // the pool offers it again, and then it becomes one
		case err != nil:
			return err
		case row.Status != "active":
			return kelso.New(problem.Conflict, "the workspace's store was revoked: have it removed before you ask for another one")
		}
	}
	h.lookAgain(pool)
	return nil
}

// ErrNoPool is returned while no pool is there that could make a store.
var ErrNoPool = errors.New("tunnelhub: no broker pool is paired and approved (kelso-gateway admin broker-pools)")

// ProvideStore sees to it that a workspace gets a store, and reports whether it has one that is enrolled. It asks the approved
// pool whose join token is the oldest. Once a pool is asked the workspace waits for that one, however long it is away: only after its pool was revoked another
// one is asked.
func (h *Hub) ProvideStore(ctx context.Context, wsp core.WorkspaceID) (ready bool, err error) {
	if h.cfg.Pools == nil {
		return false, errNoPools
	}
	pools, err := h.cfg.Pools.List(ctx)
	if err != nil {
		return false, err
	}
	have, err := h.cfg.Pools.Store(ctx, wsp)
	if err != nil {
		return false, err
	}
	var pool core.BrokerID
	for _, p := range pools { // the oldest first
		if p.Status != brokerpools.Active {
			continue
		}
		if its := have != nil && have.PoolID == *p.ID; its || pool == "" {
			if pool = core.BrokerID(*p.ID); its {
				break
			}
		}
	}
	if pool == "" {
		return false, ErrNoPool
	}
	if have == nil || have.PoolID != string(pool) || have.State != brokerpools.StoreActive {
		if have == nil || have.PoolID != string(pool) {
			h.cfg.Log.InfoContext(ctx, "asking a broker pool for a workspace's store", "workspace", string(wsp), "pool", string(pool))
		}
		return false, h.WantStore(ctx, wsp, pool)
	}
	switch row, err := h.brokerRow(ctx, wsp, core.BrokerID(*have.BrokerID)); {
	case kelso.CodeOf(err) == problem.NotFound: // its enrolment broke off; the pool offers it again
		return false, nil
	case err != nil:
		return false, err
	case row.Status != "active":
		return false, kelso.New(problem.Conflict, "the workspace's store was revoked")
	}
	return true, nil
}

// EndStore orders the workspace's store in a pool removed for good, with every credential and key in it, and doesn't wait for that.
// The store of an ordinary workspace is its host's to remove. The caller has made sure that nothing begins in the workspace any
// more. It can be repeated, and is while StoreEnded has no answer: a pool that connected again since it called the store gone is
// asked anew. The workspace's brokers and connections must still be there.
func (h *Hub) EndStore(ctx context.Context, wsp core.WorkspaceID) error {
	if h.cfg.Pools == nil {
		return errNoPools
	}
	have, err := h.cfg.Pools.Store(ctx, wsp)
	if err != nil {
		return err
	}
	fields := map[string]any{}
	if have != nil && have.BrokerID != nil {
		var n int64
		if err := h.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
			n, err = q.ConnectionsAtBroker(ctx, string(wsp), *have.BrokerID)
			return err
		}); err != nil {
			return err
		}
		// Nothing is revoked at a service yet (40 Revoking at the service), and whoever reads the entry has to know that.
		fields["ended_at_service"], fields["not_ended_at_service"] = 0, n
	}
	st, err := h.cfg.Pools.Remove(ctx, wsp, h.cfg.Clock.Now(), fields)
	if err != nil {
		return err
	}
	if st.BrokerID != nil {
		h.Disconnect(wsp, core.BrokerID(*st.BrokerID))
	}
	h.lookAgain(core.BrokerID(st.PoolID))
	return nil
}

// StoreEnded returns when the keys in the workspace's store went: the pool said so at its present connection, or the operator settled
// it without the pool. It is nil while neither is so, also once more after the pool has connected again. It says nothing of
// backups that the pool's operator keeps.
func (h *Hub) StoreEnded(ctx context.Context, wsp core.WorkspaceID) (*time.Time, error) {
	if h.cfg.Pools == nil {
		return nil, errNoPools
	}
	return h.cfg.Pools.Ended(ctx, wsp)
}

// WorkspaceStoresEnded is StoreEnded for a deletion, which also waits for every former store.
func (h *Hub) WorkspaceStoresEnded(ctx context.Context, wsp core.WorkspaceID) (*time.Time, error) {
	if h.cfg.Pools == nil {
		return nil, errNoPools
	}
	return h.cfg.Pools.EndedAll(ctx, wsp)
}

// known reads what the store has to have heard, under the lock on its row.
func known(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (store.StoreStanding, poolwire.List, error) {
	rows, err := q.StoreStandingLock(ctx, string(wsp))
	if err != nil {
		return store.StoreStanding{}, poolwire.List{}, err
	}
	if len(rows) != 1 {
		return store.StoreStanding{}, poolwire.List{}, brokerpools.ErrUnknown
	}
	orders, err := q.CredentialOrders(ctx, string(wsp))
	l := poolwire.List{Highest: uint64(rows[0].Highest), Retired: make([]poolwire.Retirement, 0, len(orders))} //nolint:gosec // G115: >= 0 by the schema
	for _, o := range orders {
		l.Retired = append(l.Retired, poolwire.Retirement{Connection: o.ConnectionID, Slot: o.Slot, UpTo: uint64(o.UpTo)}) //nolint:gosec // G115: > 0 by the schema
	}
	return rows[0], l, err
}

// wordFor is what a store hears before it is used: what is known, without the orders that wait for what kelso still has to end at a
// service with the credential (KeptHoldsStop). The store would destroy it first. They go over its tunnel once that is done. An order that was
// confirmed before never waits: the store may have come back from a backup. waiting are the connections of those left out.
func wordFor(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (st store.StoreStanding, l poolwire.List, waiting []string, err error) {
	st, l, err = known(ctx, q, wsp)
	if err != nil || len(l.Retired) == 0 {
		return st, l, nil, err
	}
	if waiting, err = q.KeptHolding(ctx, string(wsp)); err != nil || len(waiting) == 0 {
		return st, l, nil, err
	}
	orders, err := q.CredentialOrders(ctx, string(wsp))
	if err != nil {
		return st, l, nil, err
	}
	confirmed := map[[2]string]bool{}
	for _, o := range orders {
		confirmed[[2]string{o.ConnectionID, o.Slot}] = o.ConfirmedAt != nil
	}
	l.Retired = slices.DeleteFunc(l.Retired, func(r poolwire.Retirement) bool {
		return slices.Contains(waiting, r.Connection) && !confirmed[[2]string{r.Connection, r.Slot}]
	})
	return st, l, waiting, nil
}

// reported takes over what the store says of itself, all of it or nothing, and returns what it has to hear then. That is no order: a
// slot counts as retired up to the number before the credential that it holds. But what was ordered destroyed before may be there
// under a number that the gateway didn't know, because the gateway came back from a backup or the pool's host set the credential.
func (h *Hub) reported(ctx context.Context, wsp core.WorkspaceID, l poolwire.List) (out poolwire.List, err error) {
	err = h.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		if _, err := h.learnIn(ctx, q, wsp, l, 0, nil); err != nil {
			return err
		}
		if _, err := q.CredentialOrdersRaise(ctx, store.CredentialOrdersRaiseParams{UpTo: int64(l.Highest), Now: h.cfg.Clock.Now(), //nolint:gosec // G115: learnIn checked it
			WorkspaceID: string(wsp), OpenSince: h.openSince()}); err != nil {
			return err
		}
		_, out, _, err = wordFor(ctx, q, wsp)
		return err
	})
	return out, err
}

// learnIn adds a list to what is known of the workspace's store and returns what is known then. times is 1 if somebody ordered
// what the list retires, else 0. room, which may be nil, looks at the list as it would be before it is kept.
func (h *Hub) learnIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, l poolwire.List, times int64, room func(poolwire.List) error) (poolwire.List, error) {
	row, have, err := known(ctx, q, wsp)
	if err != nil {
		return poolwire.List{}, err
	}
	if row.Ordinary {
		l.Retired = nil
	}
	out := poolwire.List{Highest: max(have.Highest, l.Highest), Retired: slices.Clone(have.Retired)}
	at := make(map[[2]string]int, len(out.Retired))
	for i, r := range out.Retired {
		at[[2]string{r.Connection, r.Slot}] = i
	}
	put := store.CredentialOrdersPutParams{WorkspaceID: string(wsp), Now: h.cfg.Clock.Now(), Times: times}
	for _, r := range l.Retired {
		k := [2]string{r.Connection, r.Slot}
		if i, ok := at[k]; !ok {
			at[k] = len(out.Retired)
			out.Retired = append(out.Retired, r)
		} else if r.UpTo > out.Retired[i].UpTo {
			out.Retired[i].UpTo = r.UpTo
		} else {
			continue
		}
		put.ConnectionIds, put.Slots = append(put.ConnectionIds, r.Connection), append(put.Slots, r.Slot)
		put.UpTos = append(put.UpTos, int64(r.UpTo)) //nolint:gosec // G115: Check bounds it
	}
	if err := out.Check(); err != nil {
		return out, err
	}
	if room != nil && len(out.Retired) > len(have.Retired) {
		if err := room(out); err != nil {
			return out, err
		}
	}
	if len(put.Slots) > 0 {
		if err := q.CredentialOrdersPut(ctx, put); err != nil {
			return out, err
		}
		if times > 0 {
			if err := q.SignInsCovered(ctx, string(wsp), put.ConnectionIds, put.Slots); err != nil {
				return out, err
			}
		}
	}
	if out.Highest > have.Highest {
		return out, q.StoreHighest(ctx, int64(out.Highest), string(wsp)) //nolint:gosec // G115: Check bounds it
	}
	return out, nil
}

func names(st brokerpools.Store, pool core.BrokerID, ref *brokerv1.StoreRef) bool {
	return st.PoolID == string(pool) && st.EnrolmentID != nil && *st.EnrolmentID == ref.GetEnrolmentId() && st.BrokerID != nil && *st.BrokerID == ref.GetBrokerId()
}

// former answers a frame about a store that the workspace had before its present one, and reports whether it is about one. The pool has
// it, whatever it said before, so a deletion doesn't count it as gone until the pool has said so again.
func (l *poolLink) former(ctx context.Context, ref *brokerv1.StoreRef) (bool, error) {
	f, err := l.h.cfg.Pools.Former(ctx, core.WorkspaceID(ref.GetWorkspace()), ref.GetEnrolmentId())
	if err != nil || f == nil {
		return false, err
	}
	switch {
	case f.PoolID != string(l.p.brk) || f.BrokerID != ref.GetBrokerId():
		l.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
		return true, nil
	}
	if err := l.h.cfg.Pools.FormerBack(ctx, core.WorkspaceID(ref.GetWorkspace()), f.EnrolmentID, l.epoch); err != nil {
		return false, err
	}
	switch f.AppID {
	case "": // its host removes it
		l.refuse(ref, brokerv1.StoreRefusal_CODE_REMOVED)
	default:
		purpose, err := l.removalPurpose(ctx, core.WorkspaceID(ref.GetWorkspace()))
		if err != nil {
			return false, err
		}
		l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Remove{Remove: &brokerv1.RemoveStore{Store: ref, Purpose: purpose}}})
	}
	return true, nil
}

// bound returns the store that a frame is about. For one that isn't this, or may not go on, it answers itself and returns nil.
func (l *poolLink) bound(ctx context.Context, ref *brokerv1.StoreRef) (*brokerpools.Store, error) {
	st, err := l.h.cfg.Pools.Store(ctx, core.WorkspaceID(ref.GetWorkspace()))
	if err != nil {
		return nil, err
	}
	if st != nil && !names(*st, l.p.brk, ref) {
		if was, err := l.former(ctx, ref); was || err != nil {
			return nil, err
		}
	}
	switch {
	case st == nil || st.EnrolmentID == nil:
		l.refuse(ref, brokerv1.StoreRefusal_CODE_UNKNOWN)
	case !names(*st, l.p.brk, ref):
		l.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
	case st.State != brokerpools.StoreActive: // it came back, from a backup
		if still, err := l.cameBack(ctx, ref); err != nil || !still {
			return nil, err
		}
		st.State = brokerpools.StoreRemoving
		delete(l.asked, st.WorkspaceID)
		if err := l.ask(ctx, *st); err != nil {
			return nil, err
		}
	default:
		return st, nil
	}
	return nil, nil //nolint:nilnil // answered
}

// cameBack notes that the pool has the store that ref names, which was ordered removed. It returns false if that is another
// by now, or the pool has a newer connection.
func (l *poolLink) cameBack(ctx context.Context, ref *brokerv1.StoreRef) (bool, error) {
	return l.h.cfg.Pools.CameBack(ctx, core.WorkspaceID(ref.GetWorkspace()), l.epoch, l.h.cfg.Clock.Now(), l.meant(ref))
}

// meant tells the store that ref names from another of its workspace.
func (l *poolLink) meant(ref *brokerv1.StoreRef) func(brokerpools.Store) bool {
	return func(st brokerpools.Store) bool { return names(st, l.p.brk, ref) }
}

// judge returns why an offer for the workspace's store is refused, or 0. The first offer is kept, and the same one again is
// answered alike.
func (l *poolLink) judge(st brokerpools.Store, o *brokerv1.StoreOffer) brokerv1.StoreRefusal_Code {
	ref := o.GetStore()
	switch {
	case st.State == brokerpools.StoreRemoving || st.State == brokerpools.StoreRemoved:
		return brokerv1.StoreRefusal_CODE_REMOVED
	case st.PoolID != string(l.p.brk) || st.AppID != o.GetApp() || ref.GetBrokerId() != grant.BrokerID(o.GetIdentityPub()),
		st.EnrolmentID != nil && (!names(st, l.p.brk, ref) || !bytes.Equal(st.SealingPub, o.GetSealingPub())):
		return brokerv1.StoreRefusal_CODE_CONFLICT
	}
	return 0
}

// offered takes the pool's offer of a store.
func (l *poolLink) offered(ctx context.Context, o *brokerv1.StoreOffer) error {
	h, ref := l.h, o.GetStore()
	wsp, brk := core.WorkspaceID(ref.GetWorkspace()), core.BrokerID(ref.GetBrokerId())
	st, err := h.cfg.Pools.Store(ctx, wsp)
	if err != nil {
		return err
	}
	if st == nil {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_UNKNOWN)
		return nil
	}
	if !poolwire.VerifyOffer(poolwire.Offer{Pool: string(l.p.brk), Epoch: uint64(l.epoch), Nonce: l.nonce, Enrolment: ref.GetEnrolmentId(), //nolint:gosec // G115: counts up from 1
		Workspace: ref.GetWorkspace(), Broker: ref.GetBrokerId(), App: o.GetApp(), Identity: o.GetIdentityPub(), Sealing: o.GetSealingPub(),
		SealingSig: o.GetSealingPubSig(), CSR: o.GetCsr()}, o.GetSignature()) ||
		!sas.VerifySealingKey(o.GetIdentityPub(), o.GetSealingPub(), o.GetSealingPubSig()) {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_BAD_SIGNATURE)
		return nil
	}
	code := l.judge(*st, o)
	if was, err := h.cfg.Pools.Former(ctx, wsp, ref.GetEnrolmentId()); err != nil {
		return err
	} else if was != nil {
		code = brokerv1.StoreRefusal_CODE_REMOVED
	}
	if code == 0 && !validCSR(o.GetCsr(), brk, o.GetIdentityPub()) {
		code = brokerv1.StoreRefusal_CODE_CONFLICT
	}
	if code != 0 {
		l.refuse(ref, code)
		if st.State != brokerpools.StoreRemoving || st.MissingAt == nil {
			return nil
		}
		if still, err := l.cameBack(ctx, ref); err != nil || !still { // it said before that it doesn't have it
			return err
		}
		return l.askAgain(ctx, ref.GetWorkspace())
	}
	// Whatever can fail for the workspace comes before its store is bound for good.
	bundle, _, ca, err := h.trust.bundle(ctx, wsp)
	if err != nil {
		return err
	}
	if row, err := h.brokerRow(ctx, wsp, brk); err == nil && row.JoinTokenID != ref.GetEnrolmentId() {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT) // the key is a broker's of the workspace
		return nil
	} else if err != nil && kelso.CodeOf(err) != problem.NotFound {
		return err
	}
	if code, err = l.keep(ctx, o); err != nil {
		return err
	} else if code != 0 {
		l.refuse(ref, code)
		return nil
	}
	group, err := l.storeBroker(ctx, o)
	if errors.Is(err, errStoreTaken) {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_CONFLICT)
		return nil
	}
	if err != nil {
		return err
	}
	der, err := h.issue(ctx, wsp, ca, brk, o.GetIdentityPub(), o.GetCsr(), nil)
	if err != nil {
		return err
	}
	gc, err := groupConfig(group)
	if err != nil {
		return err
	}
	if h.cfg.StoreEnrolled != nil {
		if err := h.cfg.StoreEnrolled(ctx, wsp); err != nil {
			return err
		}
	}
	l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Binding{Binding: &brokerv1.StoreBinding{Store: ref, Certificate: der,
		TrustBundle: bundle, GroupConfig: gc}}})
	return nil
}

// keep binds the workspace to the offer, unless it is bound already. It returns why the offer is refused, or 0.
func (l *poolLink) keep(ctx context.Context, o *brokerv1.StoreOffer) (code brokerv1.StoreRefusal_Code, err error) {
	ref := o.GetStore()
	err = l.h.cfg.Pools.Bind(ctx, brokerpools.Offer{Workspace: core.WorkspaceID(ref.GetWorkspace()), Pool: l.p.brk, Enrolment: ref.GetEnrolmentId(),
		Broker: core.BrokerID(ref.GetBrokerId()), SealingPub: o.GetSealingPub()}, l.h.cfg.Clock.Now(), func(st brokerpools.Store) bool {
		code = l.judge(st, o)
		return code == 0
	})
	switch {
	case errors.Is(err, brokerpools.ErrUnknown):
		return brokerv1.StoreRefusal_CODE_UNKNOWN, nil
	case errors.Is(err, brokerpools.ErrTaken):
		return brokerv1.StoreRefusal_CODE_CONFLICT, nil
	}
	return code, err
}

// storeBroker makes the store a broker of its workspace, unless it is one already, and returns its group.
func (l *poolLink) storeBroker(ctx context.Context, o *brokerv1.StoreOffer) (group string, err error) {
	h, ref, now := l.h, o.GetStore(), l.h.cfg.Clock.Now()
	wsp := ref.GetWorkspace()
	code, err := sas.Derive(o.GetIdentityPub(), o.GetSealingPub(), h.cfg.GID, ref.GetEnrolmentId())
	if err != nil {
		return "", err
	}
	if c, err := h.claim(ctx, core.WorkspaceID(wsp), core.BrokerID(ref.GetBrokerId()), store.KeyBroker, ref.GetBrokerId()); err != nil {
		return "", err
	} else if c.Role != store.KeyBroker {
		return "", errStoreTaken
	}
	err = h.cfg.Tx(ctx, core.WorkspaceID(wsp), func(q *store.Queries) error {
		bs, err := q.BrokerGet(ctx, wsp, ref.GetBrokerId())
		if err != nil {
			return err
		}
		if len(bs) == 1 {
			if group = bs[0].GroupID; bs[0].JoinTokenID != ref.GetEnrolmentId() || bs[0].Status != "active" { // revoked is for good
				return errStoreTaken
			}
			return nil
		}
		if group, err = storeGroup(ctx, q, wsp, now); err != nil {
			return err
		}
		if _, err := q.BrokerInsert(ctx, store.BrokerInsertParams{WorkspaceID: wsp, ID: ref.GetBrokerId(), GroupID: group,
			IdentityPub: o.GetIdentityPub(), SealingPub: o.GetSealingPub(), SealingPubSig: o.GetSealingPubSig(), Status: "active",
			Assurance: "none", Version: l.version, Sas: code, HostClaims: json.RawMessage(`{}`), JoinTokenID: ref.GetEnrolmentId(),
			JoinGid: h.cfg.GID, Now: now}); err != nil {
			return err
		}
		return standsFor(ctx, q, wsp, ref.GetBrokerId(), o.GetApp() == "")
	})
	return group, err
}

// standsFor makes a new broker of a pool the workspace's store. The one before stays out: it is revoked, and its orders go, because
// this one has none of its credentials, and gives numbers of its own.
func standsFor(ctx context.Context, q *store.Queries, wsp, broker string, ordinary bool) error {
	have, err := q.StoreStandingLock(ctx, wsp)
	if err != nil {
		return err
	}
	if len(have) == 0 {
		return q.StoreStandingAdd(ctx, wsp, broker, ordinary)
	}
	if err := q.CredentialOrdersForget(ctx, wsp); err != nil {
		return err
	}
	if err := q.SignInPlacesForget(ctx, wsp); err != nil {
		return err
	}
	if err := q.BrokerRevoke(ctx, wsp, have[0].BrokerID); err != nil {
		return err
	}
	return q.StoreReplace(ctx, broker, ordinary, wsp)
}

func storeGroup(ctx context.Context, q *store.Queries, wsp string, now time.Time) (id string, err error) {
	for name := range poolBrokerGroups {
		gs, err := q.BrokerGroupGet(ctx, wsp, name)
		if err != nil {
			return "", err
		}
		if len(gs) == 0 {
			g, err := q.BrokerGroupInsert(ctx, store.BrokerGroupInsertParams{WorkspaceID: wsp, ID: ids.New(ids.PrefixBrokerGroup), Name: name,
				Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: now})
			return g.ID, err
		}
		if gs[0].RequiredAssurance == "none" {
			return gs[0].ID, nil
		}
	}
	return "", nil // the names don't end
}

// stands takes over what a held store knows, and answers with everything that it has to catch up with.
func (l *poolLink) stands(ctx context.Context, ref *brokerv1.StoreRef, list poolwire.List) error {
	st, err := l.bound(ctx, ref)
	if err != nil || st == nil {
		return err
	}
	now, err := l.h.reported(ctx, core.WorkspaceID(ref.GetWorkspace()), list)
	if errors.Is(err, poolwire.ErrTooMuch) || errors.Is(err, poolwire.ErrInvalid) {
		l.refuse(ref, listRefusal(err))
		return nil
	}
	if err != nil {
		return err
	}
	l.sendWord(ref, now)
	return nil
}

// caughtUp gives the store its permit, if the word it carried out is still all that is known. Otherwise it gets a new word.
func (l *poolLink) caughtUp(ctx context.Context, ref *brokerv1.StoreRef, digest []byte) error {
	st, err := l.bound(ctx, ref)
	if err != nil || st == nil {
		return err
	}
	if !l.saidWord(ref.GetWorkspace(), digest) {
		l.refuse(ref, brokerv1.StoreRefusal_CODE_INVALID)
		return nil
	}
	var permit []byte
	var now poolwire.List
	err = l.h.cfg.Tx(ctx, core.WorkspaceID(ref.GetWorkspace()), func(q *store.Queries) error {
		row, list, waiting, err := wordFor(ctx, q, core.WorkspaceID(ref.GetWorkspace()))
		if err != nil {
			return err
		}
		if now = list; !bytes.Equal(now.Digest(), digest) {
			return nil
		}
		if row.Epoch != nil && *row.Epoch == l.epoch {
			permit = row.Permit // a tunnel may be connecting with it
		} else {
			permit = make([]byte, poolwire.NonceSize)
			_, _ = rand.Read(permit) // crypto/rand.Read never fails (Go 1.24+)
			if n, err := q.StorePermit(ctx, permit, l.epoch, ref.GetWorkspace()); err != nil {
				return err
			} else if n == 0 {
				return errPermitStale
			}
		}
		if err := q.CredentialOrdersConfirm(ctx, store.CredentialOrdersConfirmParams{Epoch: l.epoch, Now: l.h.cfg.Clock.Now(), WorkspaceID: ref.GetWorkspace(),
			Waiting: waiting, OpenSince: l.h.openSince()}); err != nil {
			return err
		}
		return q.ConnectionsDestroyed(ctx, l.h.cfg.Clock.Now(), ref.GetWorkspace(), "", l.epoch)
	})
	switch {
	case errors.Is(err, errPermitStale):
		l.end(errOlderLink)
		return nil
	case err != nil:
		return err
	case permit == nil:
		l.sendWord(ref, now)
		return nil
	}
	l.send(&brokerv1.PoolGatewayFrame{Frame: &brokerv1.PoolGatewayFrame_Permit{Permit: &brokerv1.StorePermit{Store: ref, Permit: permit}}})
	return nil
}

// removed takes the pool's word that nothing is left of a store. It counts also when the gateway ordered nothing: a gateway from a
// backup has forgotten its order.
func (l *poolLink) removed(ctx context.Context, message *brokerv1.StoreRemoved) error {
	ref := message.GetStore()
	endings, err := l.accessEndings(ctx, message)
	if err != nil {
		return err
	}
	gone, err := l.h.cfg.Pools.Gone(ctx, core.WorkspaceID(ref.GetWorkspace()), l.epoch, l.h.cfg.Clock.Now(), l.meant(ref), endings)
	if err != nil {
		return err
	}
	if !gone {
		return l.formerRemoved(ctx, ref, endings)
	}
	delete(l.words, ref.GetWorkspace())
	delete(l.asked, ref.GetWorkspace())
	l.h.Disconnect(core.WorkspaceID(ref.GetWorkspace()), core.BrokerID(ref.GetBrokerId()))
	return nil
}

// formerRemoved is removed for a store that the workspace had before. A pool from a backup, in which it was there still, refused the
// wish for the next one, so that is asked for again.
func (l *poolLink) formerRemoved(ctx context.Context, ref *brokerv1.StoreRef, endings []poolwire.AccessEnding) error {
	wsp := core.WorkspaceID(ref.GetWorkspace())
	f, err := l.h.cfg.Pools.Former(ctx, wsp, ref.GetEnrolmentId())
	if err != nil || f == nil || f.PoolID != string(l.p.brk) || f.BrokerID != ref.GetBrokerId() {
		return err
	}
	if err := l.h.cfg.Pools.FormerGone(ctx, wsp, f.EnrolmentID, l.epoch, endings); err != nil {
		return err
	}
	if st, err := l.h.cfg.Pools.Store(ctx, wsp); err != nil {
		return err
	} else if st != nil && st.State == brokerpools.StoreWanted && st.PoolID == string(l.p.brk) {
		l.later(ref.GetWorkspace(), 0, func(ctx context.Context) error { return l.askAgain(ctx, ref.GetWorkspace()) })
	}
	return nil
}

// refused hears why the pool didn't do something. What it may do later is asked again; the rest is for the pool's host, and is
// asked again when the pool connects.
func (l *poolLink) refused(ctx context.Context, ref *brokerv1.StoreRef, code brokerv1.StoreRefusal_Code) error {
	wsp := ref.GetWorkspace()
	st, err := l.h.cfg.Pools.Store(ctx, core.WorkspaceID(wsp))
	if err != nil {
		return err
	}
	if st == nil || st.PoolID != string(l.p.brk) || ref.GetEnrolmentId() != "" && !names(*st, l.p.brk, ref) {
		return nil
	}
	l.note("the pool refuses", wsp, "code", code.String())
	if code == brokerv1.StoreRefusal_CODE_NOT_HERE {
		return l.h.cfg.Pools.Missing(ctx, core.WorkspaceID(wsp), l.epoch, l.h.cfg.Clock.Now(), l.meant(ref))
	}
	if st.State == brokerpools.StoreRemoving && st.MissingAt != nil { // any other answer takes that one back
		if _, err := l.cameBack(ctx, ref); err != nil {
			return err
		}
	}
	if code == brokerv1.StoreRefusal_CODE_UNAVAILABLE || code == brokerv1.StoreRefusal_CODE_POOL_FULL {
		l.later(wsp, 0, func(ctx context.Context) error { return l.askAgain(ctx, wsp) })
	}
	return nil
}

// askAgain sends what the store is waiting for: the wish for it, the order to remove it, or its word.
func (l *poolLink) askAgain(ctx context.Context, wsp string) error {
	st, err := l.h.cfg.Pools.Store(ctx, core.WorkspaceID(wsp))
	if err != nil || st == nil {
		return err
	}
	if st.State != brokerpools.StoreActive {
		delete(l.asked, wsp)
		return l.ask(ctx, *st)
	}
	if l.words[wsp] == nil {
		return nil
	}
	var word poolwire.List
	if err := l.h.cfg.Tx(ctx, core.WorkspaceID(wsp), func(q *store.Queries) (err error) {
		_, word, err = known(ctx, q, core.WorkspaceID(wsp))
		return err
	}); err != nil {
		return err
	}
	l.sendWord(refOf(*st), word)
	return nil
}

func (l *poolLink) accessEndings(ctx context.Context, m *brokerv1.StoreRemoved) ([]poolwire.AccessEnding, error) {
	if len(m.Accesses) == 0 || len(m.Accesses) > 10000 {
		return nil, nil
	}
	var known []store.RemovalAccessInventoryRow
	if err := l.h.cfg.Tx(ctx, core.WorkspaceID(m.GetStore().GetWorkspace()), func(q *store.Queries) (err error) {
		known, err = q.RemovalAccessInventory(ctx, m.GetStore().GetWorkspace())
		return err
	}); err != nil {
		return nil, err
	}
	byID := map[string]string{}
	for _, c := range known {
		byID[c.ID] = c.Connector
	}
	out := []poolwire.AccessEnding{}
	seen := map[string]bool{}
	for _, a := range m.Accesses {
		if byID[a.GetConnection()] == "" || byID[a.GetConnection()] != a.GetService() {
			continue
		}
		state := "not_known"
		switch a.GetResult() {
		case brokerv1.AccessEnding_RESULT_ENDED:
			if a.GetService() == "github" {
				state = "ended"
			}
		case brokerv1.AccessEnding_RESULT_NOT_ENDED:
			state = "not_ended"
		}
		if seen[a.GetConnection()] {
			for i := range out {
				if out[i].Connection == a.GetConnection() {
					out[i].State = "not_known"
				}
			}
			continue
		}
		seen[a.GetConnection()] = true
		out = append(out, poolwire.AccessEnding{Connection: a.GetConnection(), Service: a.GetService(), State: state})
	}
	return out, nil
}
