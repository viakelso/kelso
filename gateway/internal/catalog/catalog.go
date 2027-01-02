// Package catalog implements core.Catalog: it resolves the connections and ops a principal may see (02 The call
// path, step 2; 09 Catalog conventions).
//
// The catalog joins three things:
//
//   - the connector registry (Registry): each first-party connector's Go ops (connectors/kit) and the manifest the
//     gateway was built with (api/manifests), checked against each other when the registry is built;
//   - the workspace's connections (Connections), as the gateway stores them;
//   - the principal: its workspace, its chain root (personal connections are visible to their owner's chain only) and
//     its effective constraints (connections and op globs, the intersection along the chain, 05 Act chains).
//
// Visibility is all-or-nothing: an op on a connection the principal can't see, an unknown connection and an
// unknown op all answer not_found, so the catalog never confirms what exists to someone who may not use it. A
// connection reported by a broker but not adopted yet answers connection_pending; an op its broker group can't
// run yet answers broker_upgrade_needed (06 Manifest versions).
package catalog

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/manifest"
)

// Connection statuses (connections.status).
const (
	StatusPending  = "pending"
	StatusActive   = "active"
	StatusDisabled = "disabled"
	StatusRemoved  = "removed"
)

// Connection is a stored connection as the catalog needs it.
type Connection struct {
	Ref    core.ConnectionRef
	Major  int               // connector major the record pins
	Config map[string]string // non-secret, fence-shaping config
	Status string            // StatusPending, StatusActive, StatusDisabled or StatusRemoved
	// AccountID is the service account the broker pinned, as it reported it (the mailbox of a mail connection);
	// empty until reported. Where the service's own answers use another id for the account (manifest.Account.ActsAs), it is
	// that one. Display and content-filter partitions only; the broker enforces the pin.
	AccountID string
	// AccountKind is the pinned account's kind from the identity probe: "person", "bot", or "" when unknown (counted
	// as a person). An op's actors (manifest.Op.Actors) decide which kinds run it.
	AccountKind string
	// Scopes are the scopes the service granted the connection's sign-in, as the broker last reported them: nil when
	// unknown (a pasted token), empty when it granted none. An op's scopes (manifest.Op.Scopes) decide whether the sign-in can run it.
	Scopes []string
	// SharedPersonAllowed is the workspace's setting that a shared connection may hold a person's token
	// (14 Shared and personal connections); without it such a connection is refused (PersonShared).
	SharedPersonAllowed bool
}

// PersonShared reports whether a connection is refused because it is shared and its account is a person while the
// workspace doesn't allow that (problem.PersonTokenShared): a person's token reads the person's direct messages
// and posts as them, so it belongs to the person's own connection. kinds says whether the connector's manifest
// declares account kinds (account.kind); kind is the connection's effective kind (a manifest's constant kind wins);
// pinned whether an account is pinned (a credential was probed or reported).
// It fails closed: where the connector tells persons from bots, a pinned account of unknown kind (a changed account
// whose kind hasn't arrived, a broker too old to report it, a probe before the connector declared kinds) counts as
// a person, as it does for an op's actors (manifest.Op.RunsAs) and for "as you" (AsPerson); only a probed bot
// passes. A connection with no account yet holds no token to refuse (its calls fail at the broker anyway). On a
// connector that declares no kinds only an account stored as a person is refused.
func PersonShared(scope string, kinds, pinned bool, kind string, allowed bool) bool {
	return scope == "shared" && !allowed &&
		(kind == manifest.ActorPerson || kinds && pinned && kind != manifest.ActorBot)
}

// refused reports whether every call on conn is refused as a shared person's token (PersonShared).
func refused(entry *regEntry, conn Connection) bool {
	return PersonShared(conn.Ref.Scope, DeclaresKinds(&entry.manifest), conn.AccountID != "", conn.AccountKind, conn.SharedPersonAllowed)
}

// DeclaresKinds reports whether m tells its accounts' kinds (account.kind), constant or probed.
func DeclaresKinds(m *manifest.Manifest) bool {
	return m != nil && m.Account != nil && m.Account.Kind != nil
}

// Connections reads a workspace's connections. The gateway's implementation reads the connections table; tests use
// a static list.
type Connections interface {
	// List returns every connection of the workspace, removed ones excluded.
	List(ctx context.Context, wsp core.WorkspaceID) ([]Connection, error)
	// Get returns one connection by id or label; not_found when there is none.
	Get(ctx context.Context, wsp core.WorkspaceID, idOrLabel string) (Connection, error)
}

// OpSupport says whether the brokers of a connection's group can run an op (06 Manifest versions). nil means every
// op is supported.
type OpSupport interface {
	Supports(ctx context.Context, wsp core.WorkspaceID, c Connection, op manifest.Op) bool
}

// Catalog implements core.Catalog.
type Catalog struct {
	reg      *Registry
	conns    Connections
	support  OpSupport
	members  core.Membership // optional (UseMembership)
	rawOff   []string        // connectors without raw requests (UseRawOff)
	consents consents.Loader // optional (UseConsents)
	clock    core.Clock      // when a provider's rule begins (UseClock); nil is the system's
}

var _ core.Catalog = (*Catalog)(nil)

// New returns a catalog over a registry and a connection source. support may be nil.
func New(reg *Registry, conns Connections, support OpSupport) *Catalog {
	return &Catalog{reg: reg, conns: conns, support: support}
}

// Registry returns the connector registry.
func (c *Catalog) Registry() *Registry { return c.reg }

// UseMembership sets who may see a shared connection (connection members) on a catalog that is not in use yet. Without
// it everyone in the workspace sees every shared connection.
func (c *Catalog) UseMembership(m core.Membership) { c.members = m }

// UseRawOff switches raw REST and GraphQL requests off for the named connectors, on every connection and for everyone,
// on a catalog that is not in use yet: the operator's switch (serve --raw-off). Typed ops and the services' own MCP
// tools go on.
func (c *Catalog) UseRawOff(connectors []string) { c.rawOff = connectors }

// visible reports whether p may see connection conn at all (status aside). The membership port can only narrow it; its
// error is no answer: a list leaves the connection out, and a call for it fails with the error and not as if it were gone.
func (c *Catalog) visible(ctx context.Context, p core.Principal, conn Connection) (bool, error) {
	if conn.Ref.ID != "" && core.IsWindingUp(ctx) {
		return true, nil // the gateway ends what it has there, whoever may still see the connection
	}
	if conn.Ref.ID == "" || conn.Status == StatusRemoved {
		return false, nil
	}
	if conn.Ref.Scope == "personal" && (conn.Ref.Owner == "" || core.PrincipalID(conn.Ref.Owner) != p.Root()) {
		return false, nil
	}
	if !tokens.ConnectionAllowed(p.Constraints, conn.Ref.ID) {
		return false, nil
	}
	if core.IsRenewal(ctx) {
		return true, nil // the gateway keeps its own item from acting by itself: taking somebody's access must not send their draft
	}
	if c.members != nil && core.BrowserRole(ctx) == "" { // who may open a browser goes by its profile, not by the provider
		return c.members.Visible(ctx, p, conn.Ref.ID)
	}
	return true, nil
}

// Connection implements core.Catalog: a visible connection by id or label (any status but removed).
func (c *Catalog) Connection(ctx context.Context, p core.Principal, con string) (core.ConnectionRef, error) {
	conn, err := c.connection(ctx, p, con)
	if err != nil {
		return core.ConnectionRef{}, err
	}
	return c.refOf(conn), nil
}

// refOf is a connection's reference with the in-process account fields: its kind, and whether its calls speak as a
// person (the connector tells people from bots and the account isn't a bot).
func (c *Catalog) refOf(conn Connection) core.ConnectionRef {
	conn = c.withKind(conn)
	ref := conn.Ref
	ref.AccountKind = conn.AccountKind
	if e, ok := c.reg.lookup(conn.Ref.Connector, conn.Major); ok && e.manifest.Account != nil && e.manifest.Account.Kind != nil {
		ref.AsPerson = conn.AccountKind != manifest.ActorBot
	}
	return ref
}

// withKind gives a connection the kind its connector's manifest fixes for every account (account.kind.constant:
// Telegram's Bot API tokens are bots), whatever the stored probe says: a connection probed before the manifest
// declared the kind has none stored, and it is that kind all the same.
func (c *Catalog) withKind(conn Connection) Connection {
	e, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
	if !ok || e.manifest.Account == nil {
		return conn
	}
	if k := e.manifest.Account.Kind.Fixed(); k != "" {
		conn.AccountKind, conn.Ref.AccountKind = k, k
	}
	return conn
}

// Lookup is Connection with the catalog's whole record (config and status), for the op runtime.
func (c *Catalog) Lookup(ctx context.Context, p core.Principal, con string) (Connection, error) {
	return c.connection(ctx, p, con)
}

func (c *Catalog) connection(ctx context.Context, p core.Principal, con string) (Connection, error) {
	if con == "" || len(con) > 128 {
		return Connection{}, kelso.New(problem.NotFound, "connection")
	}
	conn, err := c.conns.Get(ctx, p.Workspace, con)
	if err != nil {
		if kelso.CodeOf(err) == problem.NotFound {
			return Connection{}, kelso.New(problem.NotFound, "connection")
		}
		return Connection{}, err
	}
	switch ok, err := c.visible(ctx, p, conn); {
	case err != nil:
		return Connection{}, err
	case !ok:
		return Connection{}, kelso.New(problem.NotFound, "connection")
	}
	return c.withKind(conn), nil
}

// Resolve implements core.Catalog. version 0 means the newest version of the op the connection's major has.
func (c *Catalog) Resolve(ctx context.Context, p core.Principal, con, opID string, version int) (core.OpDef, kit.AnyOp, error) {
	conn, err := c.connection(ctx, p, con)
	if err != nil {
		return core.OpDef{}, nil, err
	}
	entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
	if !ok {
		return core.OpDef{}, nil, kelso.New(problem.NotFound, "op")
	}
	op, ok := entry.op(opID, version)
	if !ok || !tokens.OpAllowed(p.Constraints, op.def.Op.ID, op.def.Op.Version) || !keeperMay(ctx, op.def) {
		return core.OpDef{}, nil, kelso.New(problem.NotFound, "op")
	}
	if !runs(op.mop, conn) {
		return core.OpDef{}, nil, actorMismatch(op.mop, conn)
	}
	if refused(entry, conn) && !core.IsWindingUp(ctx) {
		return core.OpDef{}, nil, personTokenShared(conn)
	}
	switch {
	case conn.Status == StatusActive, core.IsWindingUp(ctx): // ending: the gateway stops a connection before its broker
	case conn.Status == StatusPending:
		return core.OpDef{}, nil, kelso.New(problem.ConnectionPending, string(conn.Ref.ID))
	default: // disabled: the broker refuses anyway; refuse before any grant is signed
		return core.OpDef{}, nil, kelso.New(problem.SourceForbidden, "connection disabled")
	}
	if c.support != nil && !c.support.Supports(ctx, p.Workspace, conn, op.mop) {
		return core.OpDef{}, nil, kelso.New(problem.BrokerUpgradeNeeded, op.def.Op.ID+"@"+strconv.Itoa(op.def.Op.Version))
	}
	def := op.def
	def.Connection = c.refOf(conn)
	return def, op.impl, nil
}

// keeperOnly reports a renew op (a manifest keep that renews through itself, slack.draft.renew) or an end op (a keep's
// end, slack.draft.discard): the keeper's alone; or an op of a browser provider: the gateway's alone. No listing shows it and no call resolves it but the keeper's own
// (keeperMay), whoever calls, so its input is always the gateway's record of the item: an agent's input could name any
// of the person's scheduled messages, or a forged record to adopt.
func keeperOnly(def core.OpDef) bool {
	return def.Keep != nil && def.Keep.Renew == def.Op.ID || def.Ends != "" || def.Browser != ""
}

// keeperMay reports whether ctx may resolve def as far as keeperOnly goes: a renew op only for a renewal
// (core.WithRenewal), an end op only for an ending (core.WithEnding). An ending, for which a stopped connection still
// serves, resolves nothing else but the reads the end op declares. The gateway's call at a browser provider
// (core.WithBrowser) resolves the one op it is for.
func keeperMay(ctx context.Context, def core.OpDef) bool {
	if role := core.BrowserRole(ctx); role != "" || def.Browser != "" {
		return role == def.Browser
	}
	if core.IsEnding(ctx) && !core.IsRenewal(ctx) {
		return def.Ends != "" || def.Op.Kind == "read"
	}
	if def.Ends != "" {
		return false
	}
	return !keeperOnly(def) || core.IsRenewal(ctx)
}

// mayDo reports whether c allows on con what op does, and what every call of it does as an op it covers: the policy
// refuses the call for either (policy mayGate).
func (e *regEntry) mayDo(c core.Constraints, con core.ConnectionID, op *regOp) bool {
	if _, limited := c.May[string(con)]; !limited {
		return true
	}
	seen, next := map[string]bool{op.mop.ID: true}, op.mop.Covers
	if c.LeavesOut(con, op.def.Op.Categories()) != "" {
		return false
	}
	for len(next) > 0 {
		id := next[0]
		next = next[1:]
		if seen[id] {
			continue
		}
		seen[id] = true
		for _, o := range e.ops {
			if o.mop.ID != id {
				continue
			}
			if c.LeavesOut(con, o.def.Op.Categories()) != "" {
				return false
			}
			next = append(slices.Clone(next), o.mop.Covers...)
		}
	}
	return true
}

// Ops implements core.Catalog: every op the principal can call on at least one visible active connection, sorted
// by op id and connection label. An op the connection's brokers can't run yet is left out, and so is one that does more
// than the principal may do there, or that the service ties to the app behind the connection and isn't permitted through it. One
// that a rule of the service's provider keeps the principal off stays in, with that rule (core.OpDef.Barred).
func (c *Catalog) Ops(ctx context.Context, p core.Principal) ([]core.OpDef, error) {
	all, err := c.conns.List(ctx, p.Workspace)
	if err != nil {
		return nil, err
	}
	known, err := c.tied(ctx, p.Workspace, all)
	if err != nil {
		return nil, err
	}
	now := c.now()
	var out []core.OpDef
	for _, conn := range all {
		if conn.Status != StatusActive {
			continue
		}
		if ok, err := c.visible(ctx, p, conn); err != nil || !ok {
			continue
		}
		entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
		if !ok {
			continue
		}
		conn = c.withKind(conn)
		if refused(entry, conn) { // its calls are refused whatever the op (person_token_shared): not listed
			continue
		}
		for _, op := range entry.ops {
			if keeperOnly(op.def) || !tokens.OpAllowed(p.Constraints, op.def.Op.ID, op.def.Op.Version) || !runs(op.mop, conn) ||
				!entry.mayDo(p.Constraints, conn.Ref.ID, op) {
				continue
			}
			if c.support != nil && !c.support.Supports(ctx, p.Workspace, conn, op.mop) {
				continue
			}
			if op.def.TiedHistory {
				if _, err := known.ToCome(entry.slotUse(op, conn, p.Consumer())); err != nil {
					continue
				}
			}
			def := op.def
			def.Connection = c.refOf(conn)
			if _, rule := entry.manifest.ByTool(op.mop, string(p.Use()), now, false); rule != nil {
				def.Barred = core.SaysTo(rule, p)
			}
			out = append(out, def)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Op.ID != out[j].Op.ID {
			return out[i].Op.ID < out[j].Op.ID
		}
		if out[i].Op.Version != out[j].Op.Version {
			return out[i].Op.Version < out[j].Op.Version
		}
		return out[i].Connection.Label < out[j].Connection.Label
	})
	return out, nil
}

// ParseOpRef splits "github.issue.get" or "github.issue.get@1" into the id and the version (0 when absent).
func ParseOpRef(s string) (string, int, error) {
	id, v, has := strings.Cut(s, "@")
	if id == "" || len(s) > 200 {
		return "", 0, kelso.New(problem.InvalidInput, "op")
	}
	if !has {
		return id, 0, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 1<<16 {
		return "", 0, kelso.New(problem.InvalidInput, "op")
	}
	return id, n, nil
}

// errRegistry wraps registry construction errors.
var errRegistry = errors.New("catalog: registry")

func registryErr(format string, a ...any) error {
	return fmt.Errorf("%w: %s", errRegistry, fmt.Sprintf(format, a...))
}

// FieldMap returns the field map (manifest op content) of an op on a connection, for the content filter; nil when
// the op declares none.
func (c *Catalog) FieldMap(ctx context.Context, wsp core.WorkspaceID, def core.OpDef) (*manifest.ContentMap, error) {
	conn, err := c.conns.Get(ctx, wsp, string(def.Connection.ID))
	if err != nil {
		return nil, err
	}
	e, ok := c.reg.Op(conn.Ref.Connector, conn.Major, def.Op.ID, def.Op.Version)
	if !ok {
		return nil, kelso.New(problem.NotFound, "op")
	}
	return e.Op.Content, nil
}

// OpCategories lists, for every connection of the workspace whatever its state or who may see it, the categories of
// the newest version of each op of its connector's major (30 Categories), by connection id and op id, as the policy
// looks them up (policy.entryKey). The policy store judges per-action overrides against it (policy.OpIndex).
// Two more keys, core.OpsExplicit and core.OpsAsPerson, say what the categories don't.
func (c *Catalog) OpCategories(ctx context.Context, wsp core.WorkspaceID) (map[string]map[string][]string, error) {
	all, err := c.conns.List(ctx, wsp)
	if err != nil {
		return nil, err
	}
	out := map[string]map[string][]string{}
	for _, conn := range all {
		entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
		if !ok {
			continue
		}
		ops := map[string][]string{core.OpsExplicit: nil}
		for _, op := range entry.ops { // by id and version: the newest version of each op is the last
			if op.def.Browser != "" { // nobody can call it, so no setting is about it
				continue
			}
			ops[op.def.Op.ID] = op.def.Op.Categories()
			if op.def.Op.Explicit {
				ops[core.OpsExplicit] = append(ops[core.OpsExplicit], op.def.Op.ID)
			}
		}
		if c.refOf(conn).AsPerson {
			ops[core.OpsAsPerson] = nil
		}
		out[string(conn.Ref.ID)] = ops
	}
	return out, nil
}

// runs reports whether the connection's account can run op: its kind is among the op's actors, and its sign-in holds the
// op's scopes as far as they are known. The service has the last word on both.
func runs(op manifest.Op, conn Connection) bool {
	return op.RunsAs(conn.AccountKind) && op.HeldBy(conn.Scopes)
}

// actorMismatch refuses an op on a connection whose account can't run it (09 Manifest), for its kind or its scopes:
// "slack.search.messages needs a person's account; slack@bot is a bot".
func actorMismatch(op manifest.Op, conn Connection) error {
	kind := conn.AccountKind
	if kind == "" {
		kind = manifest.ActorPerson
	}
	ref := conn.Ref.Connector + "@" + conn.Ref.Label
	if conn.Ref.Label == "" {
		ref = conn.Ref.Connector + "@" + string(conn.Ref.ID)
	}
	if op.RunsAs(conn.AccountKind) {
		return kelso.New(problem.ActorMismatch, op.ID+" needs the scope "+strings.Join(op.Scopes, " or ")+", which "+ref+
			"'s sign-in doesn't have; sign the connection in again with it")
	}
	need := "a person's account"
	if len(op.Actors) == 1 && op.Actors[0] == manifest.ActorBot {
		need = "a bot's account"
	}
	what := "a person"
	if kind == manifest.ActorBot {
		what = "a bot"
	}
	return kelso.New(problem.ActorMismatch, op.ID+" needs "+need+"; "+ref+" is "+what)
}

// personTokenShared refuses an op on a shared connection holding a person's token (PersonShared): "slack@team holds
// a person's token and is shared; ...".
func personTokenShared(conn Connection) error {
	ref := conn.Ref.Connector + "@" + conn.Ref.Label
	if conn.Ref.Label == "" {
		ref = conn.Ref.Connector + "@" + string(conn.Ref.ID)
	}
	if conn.AccountKind == "" {
		return kelso.New(problem.PersonTokenShared, ref+" is shared and its account isn't known to be a bot (its "+
			"kind wasn't reported), so it counts as a person's token, which this workspace doesn't allow shared: an admin checks "+
			"the connection (kelso connections check), makes it the person's own, or allows shared person accounts in "+
			"the workspace settings")
	}
	return kelso.New(problem.PersonTokenShared, ref+" is shared and holds a person's token, which this workspace "+
		"doesn't allow: an admin makes it the person's own connection, replaces the token with a bot's, or allows "+
		"shared person accounts in the workspace settings")
}

// RawConnection returns the connection a principal sends a raw request on: visible, active, not a person's token shared
// against its connector's rule, and a token whose op constraints allow the tier's grant op ("http.raw", "graphql.raw").
// con is an id or a label, or either after the connector's id and an @ (github@work), as the CLI takes it; the
// connection must then be of that connector. A held request resolves here again when it runs, so UseRawOff stops one
// that was approved before too.
func (c *Catalog) RawConnection(ctx context.Context, p core.Principal, con string, grantOp string) (core.ConnectionRef, error) {
	connector, ref, qualified := strings.Cut(con, "@")
	if !qualified {
		ref = con
	}
	conn, err := c.connection(ctx, p, ref)
	if err != nil {
		return core.ConnectionRef{}, err
	}
	if qualified && conn.Ref.Connector != connector {
		return core.ConnectionRef{}, kelso.New(problem.NotFound, "connection: "+ref+" isn't a "+connector+" connection")
	}
	entry, ok := c.reg.lookup(conn.Ref.Connector, conn.Major)
	if !ok || entry.manifest.Browsers || !tokens.OpAllowed(p.Constraints, grantOp, 0) {
		return core.ConnectionRef{}, kelso.New(problem.NotFound, "op")
	}
	if grantOp != manifest.ToolOp && slices.Contains(c.rawOff, conn.Ref.Connector) {
		return core.ConnectionRef{}, &kelso.Error{Code: problem.PolicyDenied, Layer: kelso.LayerOperator,
			Detail: "this gateway's operator switched raw requests off for " + conn.Ref.Connector + "; its typed ops work"}
	}
	asPerson := grantOp == manifest.ToolOp && entry.manifest.MCPAsPerson()
	if asPerson {
		// The MCP server acts only as a person (mcp.actor) with a sign-in of its own: its tool calls speak as one,
		// whatever the connection's own account is (or before it has one), so "Send as you" and the shared-person
		// rule apply to them.
		conn.AccountKind = manifest.ActorPerson
	}
	if refused(entry, conn) || asPerson && PersonShared(conn.Ref.Scope, true, true, manifest.ActorPerson, conn.SharedPersonAllowed) {
		return core.ConnectionRef{}, personTokenShared(conn)
	}
	switch conn.Status {
	case StatusActive:
	case StatusPending:
		return core.ConnectionRef{}, kelso.New(problem.ConnectionPending, string(conn.Ref.ID))
	default:
		return core.ConnectionRef{}, kelso.New(problem.SourceForbidden, "connection disabled")
	}
	return c.refOf(conn), nil
}
