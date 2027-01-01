// Package managed keeps the managing apps (docs/design/37-managed-workspaces.md): the apps the operator allows to run
// workspaces of their own, with their two key sets, their ceiling and their stop.
//
// The records are on the identity side of the database, once per app. They are not the registered apps of a workspace
// (package apps): those have return addresses and people's consent, these have neither. Only the operator changes them,
// on the host. Every change writes its entry for the home workspace's log in the same transaction, through the audit
// outbox.
//
// The app manages with a token of its own (manage.go).
package managed

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/identitydb"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Audit events, all of kind admin, in the home workspace's log.
const (
	EventAdded      = "managing_app.added"       // app, name, the ceiling, keys [{kid, set, jkt}]
	EventChanged    = "managing_app.changed"     // app, before and after of the ceiling, narrowed
	EventStopped    = "managing_app.stopped"     // app, stop
	EventStarted    = "managing_app.started"     // app, stop: of the last stop
	EventKeyAdded   = "managing_app.key_added"   // app, kid, set, jkt
	EventKeyRetired = "managing_app.key_retired" // app, kid, set, jkt; by the app itself also with_kid
	// EventTokenIssued is a management token: app, kid, and the jkt of the DPoP key it is bound to.
	EventTokenIssued = "managing_app.token_issued"
	// EventLimitReached is written at most once an hour for an app and a limit: app, limit, per_hour.
	EventLimitReached = "managing_app.limit_reached"
)

// Set is what a key is for. A key works for its own purpose only.
type Set string

// The two sets (37 Keys).
const (
	SetManage Set = "manage"
	SetAct    Set = "act"
)

// MaxKeys is how many keys of a set work at a time: two, for a rotation.
const MaxKeys = 2

// Unlimited is an hourly limit of "none".
const Unlimited = -1

const maxName = 100

// Loosest are the loosest permissions of the product's own calls, one per category.
type Loosest struct {
	Read     core.Outcome `json:"read"`
	Write    core.Outcome `json:"write"`
	Outward  core.Outcome `json:"outward"`
	HighRisk core.Outcome `json:"high_risk"`
}

// Ceiling is what the operator allows an app (37 The ceiling and the stop).
type Ceiling struct {
	Automation     core.AppAutomation `json:"automation"`
	MintTaintFloor core.Taint         `json:"mint_taint_floor"`
	Steering       string             `json:"steering"` // ask or off
	Scopes         []string           `json:"scopes"`
	Connectors     []string           `json:"connectors"`
	// Operations are patterns: an operation's id, or the part of it up to a dot and then "*". None allows none.
	Operations []string `json:"operations"`
	RawHTTP    bool     `json:"raw_http"`
	RawGraphQL bool     `json:"raw_graphql"`
	MCPTools   bool     `json:"mcp_tools"`
	Loosest    Loosest  `json:"loosest"`
	// How many different users the app may get tokens for, and in how many different workspaces it may destroy something,
	// within an hour. Unlimited is said, never assumed: 0 is refused.
	UsersPerHour        int  `json:"users_per_hour"`
	DestructionsPerHour int  `json:"destructions_per_hour"`
	WithoutGrace        bool `json:"without_grace"`
}

// Key is a public key of an app.
type Key struct {
	Kid     string
	Set     Set
	JKT     string // RFC 7638
	JWK     json.RawMessage
	Added   time.Time
	Retired *time.Time // it never works again
}

// App is a managing app.
type App struct {
	ID         core.AppID
	Name       string
	Stopped    bool
	Ceiling    Ceiling
	Stops      int64 // the number of its last stop; a start leaves it
	Narrowings int64 // of the last change that took something away
	Keys       []Key // retired ones too
	Created    time.Time
	Changed    time.Time
}

// Scopes are those a ceiling may allow: what a user's token of the product may carry. The scopes of raw requests aren't
// among them; those doors are allowed by themselves.
var Scopes = []string{
	core.ScopeCatalogRead, core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeEventsRead, core.ScopeEventsWatch,
	core.ScopeApprovalsRead, core.ScopeApprovalsWait, core.ScopeApprovalsDecide, core.ScopeAgentsMint,
}

// Config wires a Registry.
type Config struct {
	Identity *store.Identity
	Home     core.WorkspaceID // whose log the entries go to
	// Connectors are the ids this gateway has. A ceiling naming another is a mistake, not a wish for later.
	Connectors []string
	Clock      core.Clock   // default: the system clock
	Log        *slog.Logger // where the operator is alerted. Required: without it an alert would be missed unnoticed
}

// Registry keeps the managing apps.
type Registry struct{ cfg Config }

// New checks cfg and returns a Registry.
func New(cfg Config) (*Registry, error) {
	if cfg.Identity == nil || cfg.Log == nil || ids.Check(ids.PrefixWorkspace, string(cfg.Home)) != nil {
		return nil, errors.New("managed: Identity, Home and Log are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	return &Registry{cfg: cfg}, nil
}

func (r *Registry) now() time.Time { return r.cfg.Clock.Now().UTC().Truncate(time.Microsecond) }

// line is a way to the identity side: whose turn a caller waits for.
type line = func(context.Context, func(*identitydb.Queries) error) error

// lineOf is the line of an app's own requests, apart from people's sign-ins and from other apps.
func (r *Registry) lineOf(app core.AppID) line {
	return func(ctx context.Context, fn func(*identitydb.Queries) error) error {
		return r.cfg.Identity.WithManagingApp(ctx, string(app), fn)
	}
}

// tx runs fn on the identity side and audits it there: the entries fn returns are written in its transaction.
func (r *Registry) tx(ctx context.Context, fn func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error)) error {
	return r.txIn(ctx, r.cfg.Identity.WithIdentity, fn)
}

// txIn is tx with the transaction that begin gives: whose line it waits in.
func (r *Registry) txIn(ctx context.Context, begin line,
	fn func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error)) error {
	err := begin(ctx, func(q *identitydb.Queries) error {
		now := r.now()
		e, err := fn(q, now)
		if err != nil || e == nil {
			return err
		}
		e.Workspace, e.Kind, e.Time = r.cfg.Home, core.AuditAdmin, now
		if e.Fields["via"] == nil {
			e.Fields["via"] = "host"
		}
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		_, err = q.EnqueueAuditEntry(ctx, string(r.cfg.Home), raw, nil, now)
		return err
	})
	var ke *kelso.Error
	if err == nil || errors.As(err, &ke) {
		return err
	}
	return kelso.Wrap(problem.Internal, fmt.Errorf("managed: %w", err), "")
}

func invalid(format string, a ...any) error {
	return kelso.New(problem.InvalidInput, fmt.Sprintf(format, a...))
}

// Add makes a managing app with its first keys: one or two per set, or none for a set that is given later.
func (r *Registry) Add(ctx context.Context, name string, c Ceiling, keys map[Set]tokens.ClientKeys) (App, error) {
	if !validName(name) {
		return App{}, invalid("name: 1 to %d characters, no control characters", maxName)
	}
	c, err := r.check(c)
	if err != nil {
		return App{}, err
	}
	id := ids.New(ids.PrefixApp)
	err = r.tx(ctx, func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		if err := q.InsertManagingApp(ctx, identitydb.InsertManagingAppParams{ID: id, Name: name,
			Automation: string(c.Automation), MintTaintFloor: string(c.MintTaintFloor), Steering: c.Steering, Scopes: c.Scopes,
			Connectors: c.Connectors, Operations: c.Operations, RawHttp: c.RawHTTP, RawGraphql: c.RawGraphQL, McpTools: c.MCPTools,
			LoosestRead: string(c.Loosest.Read), LoosestWrite: string(c.Loosest.Write), LoosestOutward: string(c.Loosest.Outward),
			LoosestHighRisk: string(c.Loosest.HighRisk), UsersPerHour: int32(c.UsersPerHour), //nolint:gosec // G115: checked
			DestructionsPerHour: int32(c.DestructionsPerHour), WithoutGrace: c.WithoutGrace, Now: now}); err != nil { //nolint:gosec // G115: checked
			return nil, err
		}
		added := []map[string]any{}
		for _, set := range []Set{SetManage, SetAct} {
			fields, err := addKeys(ctx, q, id, set, nil, keys[set], now)
			if err != nil {
				return nil, err
			}
			added = append(added, fields...)
		}
		return &core.AuditEntry{Event: EventAdded, Fields: map[string]any{"app": id, "name": name, "ceiling": c, "keys": added}}, nil
	})
	if err != nil {
		return App{}, err
	}
	return r.Get(ctx, core.AppID(id))
}

// addKeys adds keys to a set that holds have, and returns them as the log names them.
func addKeys(ctx context.Context, q *identitydb.Queries, app string, set Set, have []Key, keys tokens.ClientKeys, now time.Time) ([]map[string]any, error) {
	working := 0
	for _, k := range have {
		if k.Set == set && k.Retired == nil {
			working++
		}
	}
	add := keys.Public()
	if working+len(add) > MaxKeys {
		return nil, kelso.New(problem.Conflict, fmt.Sprintf("the %s set can hold %d working keys: retire one first", set, MaxKeys))
	}
	var out []map[string]any
	for _, k := range add {
		jwk, err := json.Marshal(k.JWK)
		if err != nil {
			return nil, err
		}
		err = q.InsertManagingAppKey(ctx, identitydb.InsertManagingAppKeyParams{AppID: app, Kid: k.Kid, KeySet: string(set),
			Jwk: jwk, Thumbprint: k.JKT, AddedAt: now})
		if store.IsUniqueViolation(err) {
			return nil, kelso.New(problem.Conflict, "key "+k.Kid+": its kid was used in this app before, or the key itself in "+
				"this or another managing app; a retired key doesn't come back")
		}
		if err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"kid": k.Kid, "set": string(set), "jkt": k.JKT})
	}
	return out, nil
}

// Get returns an app, not_found when there is none.
func (r *Registry) Get(ctx context.Context, id core.AppID) (App, error) {
	var a App
	err := r.tx(ctx, func(q *identitydb.Queries, _ time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagingApp(ctx, string(id))
		if err != nil {
			return nil, found(err)
		}
		a, err = appOf(ctx, q, row)
		return nil, err
	})
	return a, err
}

// List returns every app, oldest first.
func (r *Registry) List(ctx context.Context) ([]App, error) {
	var out []App
	err := r.tx(ctx, func(q *identitydb.Queries, _ time.Time) (*core.AuditEntry, error) {
		out = nil
		rows, err := q.ListManagingApps(ctx)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			a, err := appOf(ctx, q, row)
			if err != nil {
				return nil, err
			}
			out = append(out, a)
		}
		return nil, nil
	})
	return out, err
}

// Workspaces are the ids of the workspaces that id runs, or once ran and still has a record of.
func (r *Registry) Workspaces(ctx context.Context, id core.AppID) (out []core.WorkspaceID, err error) {
	const page = 500
	for {
		var ids []string
		if err := r.cfg.Identity.WithIdentity(ctx, func(q *identitydb.Queries) (err error) {
			after := ""
			if len(out) > 0 {
				after = string(out[len(out)-1])
			}
			ids, err = q.ManagedWorkspacesOf(ctx, string(id), after, page)
			return err
		}); err != nil {
			return nil, err
		}
		for _, wsp := range ids {
			out = append(out, core.WorkspaceID(wsp))
		}
		if len(ids) < page {
			return out, nil
		}
	}
}

// change runs fn on an app whose row it holds, and returns the app after it.
func (r *Registry) change(ctx context.Context, id core.AppID, fn func(q *identitydb.Queries, a App, now time.Time) (*core.AuditEntry, error)) (App, error) {
	return r.changeIn(ctx, r.cfg.Identity.WithIdentity, id, fn)
}

func (r *Registry) changeIn(ctx context.Context, begin line, id core.AppID, fn func(q *identitydb.Queries, a App, now time.Time) (*core.AuditEntry, error)) (out App, err error) {
	err = r.txIn(ctx, begin, func(q *identitydb.Queries, now time.Time) (*core.AuditEntry, error) {
		row, err := q.GetManagingAppForUpdate(ctx, string(id))
		if err != nil {
			return nil, found(err)
		}
		a, err := appOf(ctx, q, row)
		if err != nil {
			return nil, err
		}
		e, err := fn(q, a, now)
		if err != nil {
			return nil, err
		}
		if row, err = q.GetManagingApp(ctx, string(id)); err != nil {
			return nil, err
		}
		out, err = appOf(ctx, q, row)
		return e, err
	})
	if err != nil {
		return App{}, err
	}
	return out, nil
}

// SetCeiling changes an app's ceiling: edit gets the present one, under the app's lock.
func (r *Registry) SetCeiling(ctx context.Context, id core.AppID, edit func(*Ceiling)) (App, error) {
	return r.change(ctx, id, func(q *identitydb.Queries, a App, now time.Time) (*core.AuditEntry, error) {
		c := a.Ceiling
		c.Scopes, c.Connectors, c.Operations = slices.Clone(c.Scopes), slices.Clone(c.Connectors), slices.Clone(c.Operations)
		edit(&c)
		c, err := r.check(c)
		if err != nil {
			return nil, err
		}
		if c.equal(a.Ceiling) {
			return nil, nil
		}
		less := c.narrows(a.Ceiling)
		if err := q.UpdateManagingAppCeiling(ctx, identitydb.UpdateManagingAppCeilingParams{ID: string(id),
			Automation: string(c.Automation), MintTaintFloor: string(c.MintTaintFloor), Steering: c.Steering, Scopes: c.Scopes,
			Connectors: c.Connectors, Operations: c.Operations, RawHttp: c.RawHTTP, RawGraphql: c.RawGraphQL, McpTools: c.MCPTools,
			LoosestRead: string(c.Loosest.Read), LoosestWrite: string(c.Loosest.Write), LoosestOutward: string(c.Loosest.Outward),
			LoosestHighRisk: string(c.Loosest.HighRisk), UsersPerHour: int32(c.UsersPerHour), //nolint:gosec // G115: checked
			DestructionsPerHour: int32(c.DestructionsPerHour), WithoutGrace: c.WithoutGrace, //nolint:gosec // G115: checked
			Narrowed: less, Now: now}); err != nil {
			return nil, err
		}
		return &core.AuditEntry{Event: EventChanged, Fields: map[string]any{"app": string(id), "before": a.Ceiling, "after": c,
			"narrowed": less}}, nil
	})
}

// Stop ends all of an app's access from the next check on. Its number grows with it; a repeat changes nothing.
func (r *Registry) Stop(ctx context.Context, id core.AppID) (App, error) {
	return r.change(ctx, id, func(q *identitydb.Queries, a App, now time.Time) (*core.AuditEntry, error) {
		if a.Stopped {
			return nil, nil
		}
		n, err := q.StopManagingApp(ctx, now, string(id))
		if err != nil {
			return nil, err
		}
		return &core.AuditEntry{Event: EventStopped, Fields: map[string]any{"app": string(id), "stop": n}}, nil
	})
}

// Start lets a stopped app act again. The number of its last stop stays: what waited under an earlier one stays refused.
func (r *Registry) Start(ctx context.Context, id core.AppID) (App, error) {
	return r.change(ctx, id, func(q *identitydb.Queries, a App, now time.Time) (*core.AuditEntry, error) {
		n, err := q.StartManagingApp(ctx, now, string(id))
		if err != nil || n == 0 {
			return nil, err
		}
		return &core.AuditEntry{Event: EventStarted, Fields: map[string]any{"app": string(id), "stop": a.Stops}}, nil
	})
}

// AddKey adds one key to a set.
func (r *Registry) AddKey(ctx context.Context, id core.AppID, set Set, keys tokens.ClientKeys) (App, error) {
	if set != SetManage && set != SetAct {
		return App{}, invalid("set: manage or act")
	}
	if len(keys.Public()) != 1 {
		return App{}, invalid("one key at a time")
	}
	return r.change(ctx, id, func(q *identitydb.Queries, a App, now time.Time) (*core.AuditEntry, error) {
		added, err := addKeys(ctx, q, string(id), set, a.Keys, keys, now)
		if err != nil {
			return nil, err
		}
		added[0]["app"] = string(id)
		return &core.AuditEntry{Event: EventKeyAdded, Fields: added[0]}, nil
	})
}

// RetireKey ends a key for good. A repeat changes nothing.
func (r *Registry) RetireKey(ctx context.Context, id core.AppID, kid string) (App, error) {
	return r.retire(ctx, r.cfg.Identity.WithIdentity, id, kid, nil)
}

func (r *Registry) retire(ctx context.Context, begin line, id core.AppID, kid string, by map[string]any) (App, error) {
	return r.changeIn(ctx, begin, id, func(q *identitydb.Queries, a App, now time.Time) (*core.AuditEntry, error) {
		i := slices.IndexFunc(a.Keys, func(k Key) bool { return k.Kid == kid })
		if i < 0 {
			return nil, kelso.New(problem.NotFound, "kid")
		}
		n, err := q.RetireManagingAppKey(ctx, now, string(id), kid)
		if err != nil || n == 0 {
			return nil, err
		}
		k := a.Keys[i]
		fields := map[string]any{"app": string(id), "kid": kid, "set": string(k.Set), "jkt": k.JKT}
		maps.Copy(fields, by)
		return &core.AuditEntry{Event: EventKeyRetired, Fields: fields}, nil
	})
}

func found(err error) error {
	if store.IsNotFound(err) {
		return kelso.New(problem.NotFound, "managing app")
	}
	return err
}

func appOf(ctx context.Context, q *identitydb.Queries, r identitydb.ManagingApp) (App, error) {
	keys, err := keysOf(ctx, q, r.ID)
	if err != nil {
		return App{}, err
	}
	return App{ID: core.AppID(r.ID), Name: r.Name, Keys: keys, Stopped: r.Status != "active", Stops: r.Stops, Narrowings: r.Narrowings,
		Created: r.CreatedAt, Changed: r.ChangedAt, Ceiling: Ceiling{Automation: core.AppAutomation(r.Automation),
			MintTaintFloor: core.Taint(r.MintTaintFloor), Steering: r.Steering, Scopes: r.Scopes, Connectors: r.Connectors,
			Operations: r.Operations, RawHTTP: r.RawHttp, RawGraphQL: r.RawGraphql, MCPTools: r.McpTools,
			Loosest: Loosest{Read: core.Outcome(r.LoosestRead), Write: core.Outcome(r.LoosestWrite),
				Outward: core.Outcome(r.LoosestOutward), HighRisk: core.Outcome(r.LoosestHighRisk)},
			UsersPerHour: int(r.UsersPerHour), DestructionsPerHour: int(r.DestructionsPerHour), WithoutGrace: r.WithoutGrace}}, nil
}

func keysOf(ctx context.Context, q *identitydb.Queries, app string) ([]Key, error) {
	rows, err := q.ListManagingAppKeys(ctx, app)
	out := make([]Key, 0, len(rows))
	for _, k := range rows {
		out = append(out, Key{Kid: k.Kid, Set: Set(k.KeySet), JKT: k.Thumbprint, JWK: k.Jwk, Added: k.AddedAt, Retired: k.RetiredAt})
	}
	return out, err
}

func validName(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxName && strings.TrimSpace(s) == s &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) })
}
