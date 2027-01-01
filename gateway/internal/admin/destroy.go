package admin

import (
	"context"
	"errors"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/grant"
)

// destroyer is the service principal under which the gateway sends an order to destroy a credential. No token is ever issued for it.
const destroyer = core.PrincipalID("svc_kelsodestroyeraaaaaaaaaaaa")

// orderLate is how long a store may leave an order without any confirmation before the log says so.
const orderLate = time.Hour

// SendOrders sends the store of a workspace every order to destroy a credential that it hasn't confirmed at its pool's present
// connection (37 Destroying a credential), and reports whether one is left. A store that hasn't caught up gets none: it hears all of
// them before it is used. One that is away is no error. An order waits while what kelso keeps with its connection is still to be
// deleted at the service, which needs the credential.
func (a *Admin) SendOrders(ctx context.Context, wsp core.WorkspaceID) (left bool, err error) {
	return a.sendOrders(ctx, wsp, "")
}

// sendOrders is SendOrders for one connection, or for all with "".
func (a *Admin) sendOrders(ctx context.Context, wsp core.WorkspaceID, only string) (left bool, err error) {
	of, err := a.cfg.Hub.Orders(ctx, wsp)
	if err != nil {
		return false, err
	}
	send, late := of.Epoch != 0, 0
	for _, o := range of.Orders {
		if o.ConfirmedAt != nil || only != "" && o.Connection != only {
			continue
		}
		held := false
		if herr := a.cfg.Tx(ctx, wsp, func(q *store.Queries) (err error) {
			held, err = q.KeptHoldsStop(ctx, string(wsp), o.Connection)
			return err
		}); herr != nil || held {
			left, err = true, errors.Join(err, herr)
			continue
		}
		if send && ctx.Err() == nil {
			done, oerr := a.sendOrder(ctx, wsp, of, o)
			if done {
				continue
			}
			if kelso.CodeOf(oerr) == problem.BrokerUnavailable {
				send = false
			} else {
				err = errors.Join(err, oerr) // the next order may still get through
			}
		}
		left = true
		if o.Unheard && a.cfg.Clock.Now().Sub(o.Since) >= orderLate {
			late++
		}
	}
	if late > 0 {
		a.cfg.Log.Warn("a broker pool has not confirmed that it destroyed credentials", "workspace", string(wsp), "broker", string(of.Broker), "orders", late)
	}
	return left, errors.Join(err, ctx.Err())
}

// sendOrder sends one order and logs what came of it. done: the store carried it out, and that is noted.
func (a *Admin) sendOrder(ctx context.Context, wsp core.WorkspaceID, of tunnelhub.StoreOrders, o tunnelhub.Order) (done bool, err error) {
	who := actor{chain: []string{string(destroyer)}, id: destroyer, p: core.Principal{Workspace: wsp, ID: destroyer, Kind: ids.KindService}}
	r, ex, err := a.credentialIn(core.WithDestroying(ctx), wsp, who, of.Broker, o.Connection,
		grant.Action{K: grant.ActionCredential, Op: "destroy", Slot: o.Slot, Gen: o.UpTo},
		&brokerv1.CredentialAction{Op: "destroy", Slot: o.Slot, Generation: o.UpTo})
	if ex.gid == nil || kelso.CodeOf(err) == problem.BrokerUnavailable {
		return false, err // nothing was sent
	}
	f := map[string]any{"connection": o.Connection, "slot": o.Slot, "broker": string(of.Broker), "up_to": o.UpTo}
	ex.fields(f)
	if lerr := audit.Ran(ctx, wsp, core.AuditAdmin, func(ctx context.Context) error {
		return a.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
			return a.auditIn(ctx, q, wsp, "connection.credential_destroy", destroyer, f)
		})
	}); err != nil || lerr != nil {
		return false, errors.Join(err, lerr)
	}
	return a.cfg.Hub.OrderConfirmed(ctx, wsp, of, o, r.GetNewer())
}
