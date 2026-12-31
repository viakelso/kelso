// Package contentcfg is the content-filter configuration of each connection (10 Data rules):
// it implements core.FilterConfig from the workspace's active policy document, whose masking section
// holds the data rules and locks and whose modes section the connection modes.
//
// For returns, for one connection, the workspace-wide data rules and those naming the connection, the locks naming it,
// the connector preset's locks (always: the document adds locks, it never removes a preset's) and the connection's
// mode, with the call's partitions (the mailbox of a mail connection, when a rule or lock needs it). A connection the
// document configures nothing for gets core.ErrNoFilterRules, and the pipeline keeps its default filter; so do all
// connections while the workspace has no active policy. Any other failure (the policy can't be loaded, the connection
// can't be read) is an error, which fails the call and the intake closed: content never goes out under defaults
// because its rules failed to load.
//
// Calls and event intake both screen through pipeline.ScreenItems, which asks For, so a data rule acts on an event
// exactly as on the result of the watch kind's read op.
package contentcfg

import (
	"context"
	"errors"
	"sync"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// Source gives the workspace's active compiled policy; *policy.Store implements it.
type Source interface {
	ActivePolicy(ctx context.Context, wsp core.WorkspaceID) (*policy.Policy, error)
}

// Config configures New.
type Config struct {
	// Policies is required: the active policy of each workspace.
	Policies Source
	// Connections, optional, gives the account a connection's broker pinned (catalog.Connection.AccountID), which is
	// the mailbox partition of a mail connection. Without it, or before the account is known, a lock or a
	// restricting rule naming a mailbox fails the call closed (it would otherwise silently not apply), and a keep
	// naming one doesn't apply.
	Connections catalog.Connections
	// Issuer is the gateway's own (screen.Connection.Issuer).
	Issuer string
}

// FilterConfig implements core.FilterConfig.
type FilterConfig struct {
	policies Source
	conns    catalog.Connections
	issuer   string

	mu    sync.Mutex
	cache map[cacheKey]compiled
}

var _ core.FilterConfig = (*FilterConfig)(nil)

// maxCached bounds the per-connection cache; it is cleared when full (entries are cheap to rebuild).
const maxCached = 4096

// cacheKey is a connection under one policy version. The workspace is part of the key, as in the policy store.
type cacheKey struct {
	wsp       core.WorkspaceID
	hash      [32]byte
	id        core.ConnectionID
	label     string
	connector string
	sensitive bool // a personal connection's follows its owner's entry, which leaves the hash as it is
}

type compiled struct {
	conn        screen.Connection
	configured  bool
	needMailbox bool
	// mustKnowMailbox: a restricting rule or a lock names a mailbox, so without the account it would silently not
	// apply; the call fails closed instead.
	mustKnowMailbox bool
}

// New returns a FilterConfig. Without Policies, For fails every call (closed).
func New(c Config) *FilterConfig {
	return &FilterConfig{policies: c.Policies, conns: c.Connections, issuer: c.Issuer, cache: map[cacheKey]compiled{}}
}

var errNoSource = errors.New("contentcfg: no policy source")

// For implements core.FilterConfig.
func (f *FilterConfig) For(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionRef) (screen.Connection, error) {
	if f.policies == nil {
		return screen.Connection{}, errNoSource
	}
	p, err := f.policies.ActivePolicy(ctx, wsp)
	switch {
	case kelso.CodeOf(err) == problem.NotFound:
		return screen.Connection{}, core.ErrNoFilterRules
	case err != nil:
		return screen.Connection{}, err
	}
	c := f.compiled(wsp, p, con)
	if !c.configured {
		return screen.Connection{}, core.ErrNoFilterRules
	}
	out := c.conn
	out.Partition, out.Shared = nil, con.Scope == "shared"
	if c.needMailbox && f.conns != nil {
		rec, err := f.conns.Get(ctx, wsp, string(con.ID))
		if err != nil {
			return screen.Connection{}, kelso.Wrap(problem.Internal, err, "filter configuration: connection")
		}
		if rec.AccountID != "" {
			out.Partition = map[string]string{"mailbox": rec.AccountID}
		}
	}
	if c.mustKnowMailbox && out.Partition == nil {
		return screen.Connection{}, kelso.New(problem.Internal, "filter configuration: a data rule names a mailbox and the connection's account is not known yet")
	}
	return out, nil
}

func (f *FilterConfig) compiled(wsp core.WorkspaceID, p *policy.Policy, con core.ConnectionRef) compiled {
	k := cacheKey{wsp: wsp, hash: p.Hash(), id: con.ID, label: con.Label, connector: con.Connector, sensitive: p.LetsSensitiveThrough(con)}
	f.mu.Lock()
	c, ok := f.cache[k]
	f.mu.Unlock()
	if ok {
		return c
	}
	c.conn, c.configured = p.FilterConnection(con)
	c.conn.Issuer = f.issuer
	c.needMailbox, c.mustKnowMailbox = needsMailbox(c.conn)
	f.mu.Lock()
	if len(f.cache) >= maxCached {
		clear(f.cache)
	}
	f.cache[k] = c
	f.mu.Unlock()
	return c
}

// needsMailbox reports whether a rule or lock scope names a mailbox other than "*", which needs the connection's
// account as the call's mailbox partition, and whether one that restricts does (a lock, or a rule other than keep
// and flag), which must not be skipped for want of the account.
func needsMailbox(c screen.Connection) (scoped, restricting bool) {
	named := func(s map[string]string) bool { g, ok := s["mailbox"]; return ok && g != "*" }
	for _, r := range c.Rules {
		if named(r.Match.Scope) {
			scoped = true
			restricting = restricting || (r.Action != screen.ActionKeep && r.Action != screen.ActionFlag)
		}
	}
	for _, l := range c.Locks {
		if named(l.Scope) {
			scoped, restricting = true, true
		}
	}
	return scoped, restricting
}

// FieldMaps indexes the field maps of every connector in the registry, for the policy's save-time checks of data
// rules (policy.WithFieldMaps, policy.Store.UseFieldMaps) and the content fixtures of `kelso policy test`.
func FieldMaps(reg *catalog.Registry) *policy.FieldMapIndex {
	return policy.NewFieldMapIndex(registered(reg)...)
}

// Covers indexes which ops each op of the registry covers, for the policy's decisions (policy.WithCovers).
func Covers(reg *catalog.Registry) *policy.CoverIndex {
	return policy.NewCoverIndex(registered(reg)...)
}

// Locks are the locks each connector of the registry suggests (manifest defaults.locks), by connector, for
// policy.Store.UseConnectorLocks.
func Locks(reg *catalog.Registry) map[string][]core.DefaultLock {
	out := map[string][]core.DefaultLock{}
	for _, m := range registered(reg) {
		if m.Defaults == nil {
			continue
		}
		for _, l := range m.Defaults.Locks {
			out[m.ID] = append(out[m.ID], core.DefaultLock{Scope: l.Scope, NeverPass: l.NeverPass})
		}
	}
	return out
}

func registered(reg *catalog.Registry) []*manifest.Manifest {
	var ms []*manifest.Manifest
	for _, c := range reg.Connectors() {
		if m, ok := reg.Manifest(c.ID, c.Major); ok {
			ms = append(ms, m)
		}
	}
	return ms
}
