package catalog

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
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

// UseClock sets the clock that a provider's rule begins by, on a catalog that is not in use yet.
func (c *Catalog) UseClock(clock core.Clock) { c.clock = clock }

func (c *Catalog) now() time.Time {
	if c.clock == nil {
		return time.Now()
	}
	return c.clock.Now()
}

// AgentRule is what a rule of a service's provider about AI agents means for a connection (09 A provider's rule).
type AgentRule struct {
	Rule    *manifest.ProviderRule
	InForce bool // its date has come
	// ByTool: agents' calls of the operations that have both ways go to the service's MCP servers now.
	ByTool bool
	// SignedIn is whether the connection holds the sign-in for those servers; Known is false while its broker hasn't said.
	SignedIn, Known bool
	// Lacks are the operations for which that sign-in was granted too little. Calls of them are refused.
	Lacks []core.OpDef
	// Server is the first of those servers.
	Server *manifest.MCP
	// APIOnly are the operations, and Watches the watch kinds, that agents don't have from the rule's date on: kelso has only the
	// API for them. So it is with Raw, requests to the API that kelso doesn't describe.
	APIOnly []core.OpDef
	Watches []string
	Raw     bool
}

// AgentRules says for each active connection of cons what its provider's rule about AI agents means there. A connection whose
// service has no such rule is left out. cons are connections that whoever asks may see.
func (c *Catalog) AgentRules(ctx context.Context, wsp core.WorkspaceID, cons ...core.ConnectionID) (map[core.ConnectionID]AgentRule, error) {
	all, err := c.conns.List(ctx, wsp)
	if err != nil {
		return nil, err
	}
	out, servers := map[core.ConnectionID]AgentRule{}, map[core.ConnectionID][]string{}
	var ruled []core.ConnectionID
	for _, conn := range all {
		entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
		if !ok || conn.Status != StatusActive || !slices.Contains(cons, conn.Ref.ID) {
			continue
		}
		if r, slots, ok := entry.agentRule(c.withKind(conn), c.now()); ok {
			out[conn.Ref.ID], servers[conn.Ref.ID] = r, slots
			ruled = append(ruled, conn.Ref.ID)
		}
	}
	if len(ruled) == 0 {
		return out, nil
	}
	var known consents.Known
	if c.consents != nil {
		if known, err = c.consents(ctx, wsp, ruled...); err != nil {
			return nil, err
		}
	}
	for id, r := range out {
		r.SignedIn, r.Known = known.Holds(id, servers[id])
		r.ByTool = r.InForce || r.SignedIn
		scopes := known.Scopes(id, servers[id])
		r.Lacks = slices.DeleteFunc(r.Lacks, func(d core.OpDef) bool { return manifest.Op{Scopes: d.Scopes}.HeldBy(scopes) })
		out[id] = r
	}
	return out, nil
}

// agentRule is what the manifest alone says of it, with the slots of the sign-in for the servers.
func (e *regEntry) agentRule(conn Connection, now time.Time) (AgentRule, []string, bool) {
	m := &e.manifest
	rule := m.WillForbid(grant.UseAgent, manifest.WayAPI)
	if rule == nil {
		return AgentRule{}, nil, false
	}
	r := AgentRule{Rule: rule, InForce: !now.Before(rule.Since()), Raw: m.Raw != nil || m.GraphQL != nil, Watches: slices.Sorted(maps.Keys(m.Watches))}
	var slots []string
	newest, tools := map[string]core.OpDef{}, map[string]core.OpDef{}
	for _, op := range e.ops {
		if keeperOnly(op.def) || !runs(op.mop, conn) {
			continue
		}
		if srv := m.ToolServer(op.mop); srv != nil {
			if r.Server == nil {
				r.Server, slots = srv, m.SlotsOf(srv, conn.Config)
			}
			tools[op.def.Op.ID] = op.def
			continue
		}
		if was, ok := newest[op.def.Op.ID]; !ok || was.Op.Version < op.def.Op.Version {
			newest[op.def.Op.ID] = op.def
		}
	}
	for _, id := range slices.Sorted(maps.Keys(newest)) {
		r.APIOnly = append(r.APIOnly, newest[id])
	}
	for _, id := range slices.Sorted(maps.Keys(tools)) {
		r.Lacks = append(r.Lacks, tools[id]) // AgentRules keeps those that the sign-in's permissions don't cover
	}
	return r, slots, true
}
