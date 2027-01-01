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

// Check refuses content of o whose consumer may no longer use the credential (Withheld tells that from a failure).
func (k Known) Check(o core.Origin) error {
	slots := o.Slots
	if len(slots) == 0 {
		slots = []string{brokerlocal.SlotDefault}
	}
	for _, name := range slots {
		if s, ok := k[o.Connection][name]; ok {
			if why := s.Decide(o.Consumer, o.Scopes); why != appuse.Permitted {
				return Refusal(why)
			}
			return nil
		}
	}
	return nil
}

// Check is Known.Check for one origin.
func Check(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, o core.Origin) error {
	k, err := Load(ctx, q, wsp, o.Connection)
	if err != nil {
		return err
	}
	return k.Check(o)
}

// whoChanges says for each reason who can change it. No sentence names another product or its app.
var whoChanges = map[appuse.Reason]string{
	appuse.NotAuthorizedForConsumer: "nobody agreed to this use of the connection's account, or they withdrew it; " +
		"whoever may reconnect the account can agree again by signing in, or by entering its token again, or connect the account " +
		"separately for this use; if neither helps, whoever runs kelso has to look at it",
	appuse.ScopesNotAgreed: "the service gave this connection more rights than were agreed to for this use, as it does after an earlier " +
		"sign-in, and this needs them or doesn't say what it needs; signing in again doesn't change that, but operations " +
		"within what was agreed to work",
	appuse.SharedAppOutsideProduct: "the app behind this connection is shared, and this use of it isn't permitted; whoever runs kelso can permit it",
	appuse.AppOfAnotherProduct: "the app behind this connection belongs to another product; whoever runs kelso may permit it, " +
		"or the account is connected through another app",
	appuse.AppNotVerified:   "the app that this connection was signed in with isn't known; whoever may reconnect the account signs in again",
	appuse.OwnAppNotStated:  "an owner has to state that the app behind this connection is their own",
	appuse.AppNotAuthorized: "this isn't enabled for the app behind this connection; whoever runs kelso can enable it",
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

// Checker is Check in a transaction of its own.
type Checker func(ctx context.Context, wsp core.WorkspaceID, o core.Origin) error

// New returns the Checker of a store.
func New(tx Tx) Checker {
	return func(ctx context.Context, wsp core.WorkspaceID, o core.Origin) error {
		if o.Connection == "" {
			return nil
		}
		return tx(ctx, wsp, func(q *store.Queries) error { return Check(ctx, q, wsp, o) })
	}
}
