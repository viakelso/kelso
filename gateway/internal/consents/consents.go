// Package consents decides, before the gateway hands out content that it has already, whether whoever it was fetched for may
// still use the connection's credential (docs/design/40 Where it is decided). It goes by what the connection's broker last
// reported and by the broker's own function (pkg/appuse), so that the two can't disagree.
package consents

import (
	"context"
	"encoding/json"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// Known is what the brokers of some connections reported.
type Known map[core.ConnectionID]map[string]appuse.Slot

// BrokerStateUnknown says that a broker hasn't reported the app-use state, or couldn't read it.
const BrokerStateUnknown appuse.Reason = "broker_state_unknown"

// Load reads it in q's transaction.
func Load(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, cons ...core.ConnectionID) (Known, error) {
	out, ids := Known{}, make([]string, 0, len(cons))
	for _, c := range cons {
		if c != "" {
			ids = append(ids, string(c))
		}
	}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := q.ConsentsOf(ctx, string(wsp), ids)
	if err != nil {
		return nil, kelso.Wrap(problem.Internal, err, "consents")
	}
	for _, r := range rows {
		var s appuse.Slot
		if err := json.Unmarshal(r.Consents, &s); err != nil {
			return nil, kelso.Wrap(problem.Internal, err, "consents")
		}
		con := core.ConnectionID(r.ConnectionID)
		if out[con] == nil {
			out[con] = map[string]appuse.Slot{}
		}
		out[con][r.Slot] = s
	}
	return out, nil
}

// Kept refuses content that came by o if whoever it was fetched for withdrew from a slot that brought some of it, or people agreed
// to that slot for others only (Withheld tells that from a failure). Nothing else withholds it: it was fetched while that was
// permitted.
func (k Known) Kept(o core.Origin) error {
	switch {
	case !o.Stated():
		return errNoOrigin
	case o.NoService:
		return nil
	}
	for _, name := range orDefault(o.Slots) {
		if s, ok := k[o.Connection][name]; ok {
			if why := s.Kept(o.Consumer); why != appuse.Permitted {
				return Refusal(why)
			}
		}
	}
	return nil
}

var errNoOrigin = kelso.New(problem.Internal, "content is kept without what it came by")

// ToCome refuses a call that the broker would refuse. slot is the one that the call will use, "" while that isn't known.
func (k Known) ToCome(u core.SlotUse) (slot string, err error) {
	slot, s := k.slotFor(u)
	if u.History && (slot == "" || s.NoList) {
		return slot, Refusal(BrokerStateUnknown)
	}
	if slot == "" {
		return "", nil
	}
	if why := s.Decide(u.Consumer, appuse.UseFor(u.History, u.Scopes)); why != appuse.Permitted {
		err = Refusal(why)
	}
	return slot, err
}

// App is whose app made the credential that u will use, "" while that isn't known.
func (k Known) App(u core.SlotUse) appuse.Whose {
	_, s := k.slotFor(u)
	if s.NoList {
		return ""
	}
	switch s.App {
	case appuse.OwnApp, appuse.SharedApp, appuse.SoleApp, appuse.OtherApp:
		return s.App
	default:
		return ""
	}
}

// Holds reports whether one of the slots holds a credential on con. known is false while con's broker has reported nothing of it, or
// couldn't read one of them.
func (k Known) Holds(con core.ConnectionID, slots []string) (holds, known bool) {
	known = len(k[con]) > 0
	for _, name := range orDefault(slots) {
		s, ok := k[con][name]
		if ok && s.Occupied {
			return true, true
		}
		if ok && s.NoList {
			known = false
		}
	}
	return false, known
}

// Scopes is what the credential of the first slot that holds one was granted, nil while that isn't known.
func (k Known) Scopes(con core.ConnectionID, slots []string) []string {
	_, s := k.slotFor(core.SlotUse{Connection: con, Slots: slots})
	if !s.Occupied {
		return nil
	}
	return s.Scopes
}

// slotFor is the first slot for u that holds a credential, else the first that is known.
func (k Known) slotFor(u core.SlotUse) (slot string, of appuse.Slot) {
	for _, name := range orDefault(u.Slots) {
		s, ok := k[u.Connection][name]
		if ok && (slot == "" || s.Occupied) {
			slot, of = name, s
		}
		if ok && s.Occupied {
			break
		}
	}
	return slot, of
}

func orDefault(slots []string) []string {
	if len(slots) == 0 {
		return []string{brokerlocal.SlotDefault}
	}
	return slots
}

// Kept is Known.Kept in q's transaction.
func Kept(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, o core.Origin) error {
	k, err := Load(ctx, q, wsp, o.Connection)
	if err != nil {
		return err
	}
	return k.Kept(o)
}

// whoChanges says for each reason who can change it. No sentence names another product or its app.
var whoChanges = map[appuse.Reason]string{
	appuse.NotAuthorizedForConsumer: "nobody agreed to this use of the connection's account, or they withdrew it; " +
		"whoever may reconnect the account can agree again by signing in, or by entering its token again, or connect the account " +
		"separately for this use; if neither helps, whoever runs kelso has to look at it",
	appuse.ScopesNotAgreed: "the service gave this connection more rights than were agreed to for this use, as it does after an earlier " +
		"sign-in, and this needs them or doesn't say what it needs; signing in again in the same way doesn't change that, but one " +
		"that asks for them does, and operations within what was agreed to work",
	appuse.SharedAppOutsideProduct: "the app behind this connection is shared, and this use of it isn't permitted; whoever runs kelso can permit it",
	appuse.AppOfAnotherProduct: "the app behind this connection belongs to another product; whoever runs kelso may permit it, " +
		"or the account is connected through another app",
	BrokerStateUnknown: "kelso doesn't know whether whole histories are permitted yet; check whether its broker is connected and wait for its report; " +
		"there is no permission setting to change",
	appuse.AppNotVerified: "the app behind this connection isn't known; this use needs a known app on a hosted installation, " +
		"and this version has no way for an owner to state that the app is theirs",
	appuse.AppNotAuthorized: "reading a whole history is not enabled for this app; it needs the service's permission and the operator to enable it, " +
		"and this version has no setting to do that",
	appuse.OwnAppNotEnabled: "reading a whole history through an app of your own isn't open here; whoever runs kelso can open it, and the " +
		"same works today on an installation of your own",
	appuse.OwnAppOutsideProduct: "reading a whole history for an outside product needs the service's permission for that product, also through your own app; " +
		"this version has no setting to enable it",
	appuse.SignedInToRead: "whoever connected this account signed in only to read, and this changes something; " +
		"signing in again in a way that also writes allows it",
}

// Refusal is the answer to who may not use a connection's credential. A reason that this gateway doesn't know isn't passed on:
// it is the broker's text.
func Refusal(why appuse.Reason) error {
	d, ok := whoChanges[why]
	if !ok {
		d, why = "the broker doesn't permit this use of the connection's account", ""
	}
	return &kelso.Error{Code: problem.UseNotPermitted, Refusal: grant.RefusalUseNotPermitted, Reason: string(why), Detail: d}
}

// Withheld is why content isn't handed out if err is Check's refusal, else nil.
func Withheld(err error) *core.Withheld {
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.UseNotPermitted {
		return nil
	}
	return &core.Withheld{Reason: ke.Reason, Detail: ke.Detail}
}

// Tx runs fn in a transaction scoped to a workspace (store.Store.WithWorkspace).
type Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Loader is Load in a transaction of its own.
type Loader func(ctx context.Context, wsp core.WorkspaceID, cons ...core.ConnectionID) (Known, error)

// New returns the Loader of a store.
func New(tx Tx) Loader {
	return func(ctx context.Context, wsp core.WorkspaceID, cons ...core.ConnectionID) (k Known, err error) {
		err = tx(ctx, wsp, func(q *store.Queries) error {
			k, err = Load(ctx, q, wsp, cons...)
			return err
		})
		return k, err
	}
}

// Kept is Known.Kept for one origin.
func (l Loader) Kept(ctx context.Context, wsp core.WorkspaceID, o core.Origin) error {
	if o.NoService || !o.Stated() {
		return Known{}.Kept(o)
	}
	k, err := l(ctx, wsp, o.Connection)
	if err != nil {
		return err
	}
	return k.Kept(o)
}

// ToCome is Known.ToCome for one call.
func (l Loader) ToCome(ctx context.Context, wsp core.WorkspaceID, u core.SlotUse) (string, error) {
	k, err := l(ctx, wsp, u.Connection)
	if err != nil {
		return "", err
	}
	return k.ToCome(u)
}
