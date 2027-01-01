package catalog

import (
	"context"
	"errors"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/appuse"
)

// Reasons of an Ability beyond those of appuse.
const (
	AbilityNotSupported = "not_supported"
	AbilityMissingScope = "missing_scope"
)

// Ability is whether a connection can do something, and whether whoever asks may have it done (39 Possible and permitted).
type Ability struct {
	Possible, Permitted bool
	Reason              string       // why not
	Detail              string       // the same as a sentence, with who can change it
	Needed              []string     // the scopes of which the sign-in lacks one
	App                 appuse.Whose // whose app made the credential, where that is known
}

// UseConsents makes the catalog ask, for an op that the service ties to the app behind a connection, whether the connection's
// broker would permit it. It is set on a catalog that is not in use yet. Without it a tied operation is unavailable.
func (c *Catalog) UseConsents(l consents.Loader) { c.consents = l }

// Histories says for each active connection of cons whether p may read whole histories there. cons are connections that p may see.
func (c *Catalog) Histories(ctx context.Context, p core.Principal, cons ...core.ConnectionID) (map[core.ConnectionID]Ability, error) {
	all, err := c.conns.List(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	var known consents.Known
	if c.consents != nil {
		if known, err = c.consents(ctx, p.Workspace, cons...); err != nil {
			return nil, err
		}
	}
	out := map[core.ConnectionID]Ability{}
	for _, conn := range all {
		if conn.Status != StatusActive || !slices.Contains(cons, conn.Ref.ID) {
			continue
		}
		if entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major); ok {
			out[conn.Ref.ID] = entry.history(c.withKind(conn), p.Consumer(), known)
		}
	}
	return out, nil
}

// history is the best that a long read of the connector gets on conn.
func (e *regEntry) history(conn Connection, consumer string, known consents.Known) Ability {
	best := Ability{Reason: AbilityNotSupported, Detail: "this connector cannot read whole histories with this account; no setting can enable it"}
	for _, op := range e.ops {
		if !op.mop.LongRead || keeperOnly(op.def) || !op.mop.RunsAs(conn.AccountKind) {
			continue
		}
		if !op.mop.HeldBy(conn.Scopes) {
			if best.Reason == AbilityNotSupported {
				best = Ability{Reason: AbilityMissingScope, Needed: slices.Clone(op.mop.Scopes), Detail: "the sign-in lacks the scope " +
					strings.Join(op.mop.Scopes, " or ") + "; whoever may reconnect the account signs in again with it"}
			}
			continue
		}
		u := e.slotUse(op, conn, consumer)
		_, err := known.ToCome(u)
		if err == nil && refused(e, conn) {
			err = personTokenShared(conn)
		}
		a := Ability{Possible: true, Permitted: err == nil, App: known.App(u)}
		if err == nil {
			return a
		}
		a.Reason, a.Detail = because(err)
		if !best.Possible {
			best = a
		}
	}
	return best
}

func because(err error) (reason, detail string) {
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		return "", ""
	}
	if ke.Code != problem.UseNotPermitted {
		return string(ke.Code), ke.Detail
	}
	return ke.Reason, ke.Detail
}

func (e *regEntry) slotUse(op *regOp, conn Connection, consumer string) core.SlotUse {
	return core.SlotUse{Connection: conn.Ref.ID, Consumer: consumer, Slots: e.manifest.ToolSlots(op.mop, conn.Config), Scopes: op.mop.Scopes,
		History: op.def.TiedHistory}
}

// tied says of each connection in all with a tied op what its broker reported. Nothing is read if there is none.
func (c *Catalog) tied(ctx context.Context, wsp core.WorkspaceID, all []Connection) (consents.Known, error) {
	if c.consents == nil {
		return nil, nil
	}
	var cons []core.ConnectionID
	for _, conn := range all {
		if e, ok := c.reg.lookup(conn.Ref.Connector, conn.Major); ok && conn.Status == StatusActive &&
			slices.ContainsFunc(e.ops, func(op *regOp) bool { return op.def.TiedHistory }) {
			cons = append(cons, conn.Ref.ID)
		}
	}
	if len(cons) == 0 {
		return nil, nil
	}
	return c.consents(ctx, wsp, cons...)
}
