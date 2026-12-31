package catalog

import (
	"context"
	"sort"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/view"
)

// Fit is how a connection fits an op for a principal (24 Choosing the account for a call).
type Fit int

const (
	// FitNone: the principal can't see the connection, or its constraints don't allow the op, or the
	// connection's connector major has no such op.
	FitNone Fit = iota
	// FitIdle: visible and allowed, but the connection can't run the op now (pending, disabled, or its brokers
	// can't run it yet). Named explicitly, the call goes on and fails with the catalog's own problem; it never
	// counts as the only account.
	FitIdle
	// FitRuns: the catalog lists the op on this connection (Ops).
	FitRuns
	// FitWrongActor: visible and allowed, but the connection's account kind (person or bot) isn't among the op's
	// actors, or its sign-in lacks the op's scopes. Like FitNone it never counts as the only account; named
	// explicitly, the call is actor_mismatch.
	FitWrongActor
	// FitRefused: visible and allowed, but every call on the connection is refused as a shared person's token the
	// workspace doesn't allow (PersonShared). Like FitWrongActor it never counts as the only account and the
	// catalog doesn't list it; named explicitly, the call is person_token_shared.
	FitRefused
)

// Accounts returns the connections of a service the principal can see, any status but removed, sorted by label
// and id. Policy plays no part: these are the accounts a catalog read would show.
func (c *Catalog) Accounts(ctx context.Context, p core.Principal, service string) ([]Connection, error) {
	all, err := c.conns.List(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	var out []Connection
	for _, conn := range all {
		if conn.Ref.Connector != service {
			continue
		}
		if ok, err := c.visible(ctx, p, conn); err == nil && ok {
			out = append(out, c.withKind(conn))
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Ref.Label != out[j].Ref.Label {
			return out[i].Ref.Label < out[j].Ref.Label
		}
		return out[i].Ref.ID < out[j].Ref.ID
	})
	return out, nil
}

// Fit reports how conn fits op opID (version 0: the newest the connection's major has) for p, and the version of
// the op it would run.
func (c *Catalog) Fit(ctx context.Context, p core.Principal, conn Connection, opID string, version int) (Fit, int) {
	if ok, err := c.visible(ctx, p, conn); err != nil || !ok {
		return FitNone, 0
	}
	entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
	if !ok {
		return FitNone, 0
	}
	op, ok := entry.op(opID, version)
	if !ok || !tokens.OpAllowed(p.Constraints, op.def.Op.ID, op.def.Op.Version) || !keeperMay(ctx, op.def) {
		return FitNone, 0
	}
	v := op.def.Op.Version
	conn = c.withKind(conn)
	if !runs(op.mop, conn) {
		return FitWrongActor, v
	}
	if refused(entry, conn) {
		return FitRefused, v
	}
	if conn.Status != StatusActive {
		return FitIdle, v
	}
	if c.support != nil && !c.support.Supports(ctx, p.Workspace, conn, op.mop) {
		return FitIdle, v
	}
	return FitRuns, v
}

// InView keeps the ops of a catalog listing that a view allows: the op (by its service and the view's op globs) and
// its connection (by the view's accounts). A view only narrows the list Ops already built for the token.
func InView(defs []core.OpDef, v view.View) []core.OpDef {
	out := make([]core.OpDef, 0, len(defs))
	for _, d := range defs {
		if v.AllowsOp(d.Op.ID, d.Op.Version) && v.AllowsAccount(string(d.Connection.ID)) {
			out = append(out, d)
		}
	}
	return out
}

// Refusal is why a call of opID on conn is refused whatever its policy: actor_mismatch (the op's actors exclude
// the account's kind, or its sign-in lacks the op's scopes) or person_token_shared (PersonShared); nil when neither
// holds.
func (c *Catalog) Refusal(conn Connection, opID string, version int) error {
	if err := c.ActorMismatch(conn, opID, version); err != nil {
		return err
	}
	entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
	if conn = c.withKind(conn); ok && refused(entry, conn) {
		return personTokenShared(conn)
	}
	return nil
}

// ActorMismatch is the refusal of an op on a connection whose account kind its actors exclude or whose sign-in
// lacks its scopes; nil when the op runs there or isn't the connection's.
func (c *Catalog) ActorMismatch(conn Connection, opID string, version int) error {
	entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
	if !ok {
		return nil
	}
	op, ok := entry.op(opID, version)
	conn = c.withKind(conn)
	if !ok || runs(op.mop, conn) {
		return nil
	}
	return actorMismatch(op.mop, conn)
}
