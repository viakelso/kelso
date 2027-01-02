// Package admin serves broker and connection administration (httpapi.Admin): broker groups, join tokens, broker
// approval and revocation, connection creation and adoption, narrowing, disabling and removal, credentials sealed
// to a broker, and the OAuth flow whose callback the gateway routes back to the broker (06 Who can change it,
// Putting a credential in, OAuth apps and callback routing).
//
// The gateway never widens what a broker enforces: creation is clipped to the broker's creation cap, a ceiling or
// settings change over the tunnel must narrow, and every widening is a local command the response names
// (local_*_command). Secrets pass through sealed to the broker (HPKE) and are never logged or stored here.
package admin

import (
	"cmp"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/keeper"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

// Hub is what administration needs from the tunnel hub (tunnelhub.Hub).
type Hub interface {
	NewJoinToken(ctx context.Context, wsp core.WorkspaceID, group string, by core.PrincipalID, ttl time.Duration, may func(*store.Queries) error) (tunnelhub.IssuedJoinToken, error)
	Propose(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (core.ChangeOutcome, error)
	Offer(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) error
	// AskRecord asks a connected broker for a connection's record, which is stored when it comes. It doesn't wait.
	AskRecord(wsp core.WorkspaceID, brk core.BrokerID, con string) error
	// EntryNumber asks a connected broker for a number to seal a credential with, or why it gives none.
	EntryNumber(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con, slot string) (number []byte, code string, err error)
	Execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error)
	Connected(wsp core.WorkspaceID) []core.BrokerID
	// Refused returns why the gateway refuses a broker that isn't connected, or "".
	Refused(wsp core.WorkspaceID, brk core.BrokerID) string
	Disconnect(wsp core.WorkspaceID, brk core.BrokerID)
	// ApproverCreds returns the credential ids a connected broker reported pinned (26 Pinned approvers).
	ApproverCreds(wsp core.WorkspaceID, brk core.BrokerID) ([][]byte, bool)
	// Management returns what a connected broker reported of its management mode and locks (27).
	Management(wsp core.WorkspaceID, brk core.BrokerID) (tunnelhub.Management, bool)
	// ConsumerProtocol returns a connected broker's Hello.consumer_protocol, 0 for one that isn't connected.
	ConsumerProtocol(wsp core.WorkspaceID, brk core.BrokerID) uint32
	// SignInBegins comes before a broker is sent a credential for a slot, or begins a sign-in there, and SignInNumbered before
	// anybody hears of its answer (37 Destroying a credential).
	SignInBegins(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con, slot string) (core.SignInStart, error)
	SignInNumbered(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con, slot string, began *core.SignInStart, number uint64) error
	// SignInRefused says of one that began that the broker has nothing of it.
	SignInRefused(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, con, slot string, began core.SignInStart) error
	// Orders are the orders to destroy credentials in the workspace's store, and OrderConfirmed notes that it carried one out.
	Orders(ctx context.Context, wsp core.WorkspaceID) (tunnelhub.StoreOrders, error)
	OrderDestroyed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, brk core.BrokerID, connection string, slots []string) (ordered bool, err error)
	OrderConfirmed(ctx context.Context, wsp core.WorkspaceID, of tunnelhub.StoreOrders, o tunnelhub.Order, newer uint64) (bool, error)
}

// AppRules are the grant rules of users' consents to apps (27 Connection grant rules for apps).
type AppRules interface {
	// RuleApps names the apps a connection joins when p adds it.
	RuleApps(ctx context.Context, q *store.Queries, p core.Principal, con core.ConnectionRef) ([]core.AppRef, error)
	// ConnectionAdded joins it to them in the transaction that adds it; Announce tells them after the commit.
	ConnectionAdded(ctx context.Context, q *store.Queries, p core.Principal, con core.ConnectionRef) ([]core.AppRef, error)
	Announce(ctx context.Context, p core.Principal, apps []core.AppRef, con core.ConnectionRef)
}

// Config wires an Admin.
type Config struct {
	// OAuthWorkspace locates a pool store from the public broker id in a provider's callback. It grants no authority.
	// An unknown broker stays in the home workspace; the normal state checks still apply there.
	OAuthWorkspace func(context.Context, core.BrokerID) (core.WorkspaceID, error)

	Workspace core.WorkspaceID
	Tx        tunnelhub.Tx
	Hub       Hub
	Registry  *catalog.Registry // the connector manifests the gateway knows
	Policy    core.PolicyStore  // a new connection gets its policy entry; grants name the active version
	Audit     core.AuditLog     // optional
	// Apps, optional, puts a connection a user adds into the app grants whose rules match it (*apps.Registry).
	Apps AppRules
	// Events, optional, announces connection.state.changed (SweepConnectionStates).
	Events core.EventSink
	Grants opruntime.GrantSigner // signs the credential grants
	// Owners, optional, gives owner confirmations their approvers and WebAuthn options (26 Owner-confirmed
	// connections). Without it, connections on hosts that aren't well-known are created only on the broker host.
	Owners core.OwnerPasskeys
	// HandOffs, optional, keeps owner confirmations the CLI hands to a browser (28 Owner confirmations from the CLI).
	HandOffs core.ConfirmationHandOffs
	// Origin is the gateway's canonical origin: the grant issuer, the join command's --gateway and the base of the
	// OAuth callback.
	Origin string
	// TunnelOrigin is the origin brokers dial when the tunnel has its own listener (serve --tunnel-origin): the join
	// command's --gateway. Empty: Origin.
	TunnelOrigin string
	// GID is the gateway identity hash (ADR-0025) join tokens name.
	GID   []byte
	Clock core.Clock
	Log   *slog.Logger
	// CatalogChanged, optional, is called after a change that alters what principals' catalogs show (a connection
	// created, adopted, narrowed, disabled or removed, its account, a broker approved or revoked): the MCP surface
	// re-reads open subscriptions (mcpserver.Server.CatalogChanged). It must not block.
	CatalogChanged func()
	// CheckTimeout bounds how long Check now waits for the broker's probe (CheckConnection): the gateway's
	// --check-timeout. Zero: DefaultCheckTimeout.
	CheckTimeout time.Duration
	// Rule, optional, is the two-person rule (*twoperson.Service): while it holds, raising an approval limit is held
	// for a second owner or admin (core.LimitWidens; kelso.settings.limits@1, Ops). Without it such a raise is
	// refused.
	Rule SettingsRule
	// Drafts, optional, ends what kelso keeps alive at a service before a removed connection's credential goes
	// (*keeper.Keeper). Without it such items stay recorded, and nothing is said of them.
	Drafts Drafts
	// Histories, optional, says of connections whether the caller may read whole histories there (*catalog.Catalog.Histories).
	// Without it connections carry no history ability.
	Histories func(ctx context.Context, p core.Principal, cons ...core.ConnectionID) (map[core.ConnectionID]catalog.Ability, error)
	// AgentRules, optional, says of connections what a rule of the service's provider about AI agents means there (*catalog.Catalog.AgentRules).
	AgentRules func(ctx context.Context, wsp core.WorkspaceID, cons ...core.ConnectionID) (map[core.ConnectionID]catalog.AgentRule, error)
	// Hosts, optional, enrols and changes browser hosts (*tunnelhub.Hub). Without it their routes are unavailable.
	Hosts BrowserHosts
	// Cut, optional, ends a browser host's connections numbered below below on every gateway process, and names those
	// that didn't confirm it (*browsers.Service.CutEverywhere).
	Cut func(ctx context.Context, host string, below int64) (unreached []string)
	// Managed, optional, says whether an app manages the workspace. Its OAuth apps are then the business of the broker pool's host,
	// and the texts say so.
	Managed func(ctx context.Context, wsp core.WorkspaceID) (bool, error)
}

// managed reports whether an app manages the workspace. It only chooses a text, so an error counts as no.
func (a *Admin) managed(ctx context.Context, wsp string) bool {
	if a.cfg.Managed == nil {
		return false
	}
	is, err := a.cfg.Managed(ctx, core.WorkspaceID(wsp))
	return is && err == nil
}

// Drafts ends the items kelso keeps alive on connections the gateway has stopped, and says what is left.
type Drafts interface {
	End(ctx context.Context, wsp core.WorkspaceID, cons []core.ConnectionID, lim keeper.Limits) (core.KeptEnded, error)
}

// SettingsRule is the two-person rule as the workspace settings use it.
type SettingsRule interface {
	// Holds reports, in q's transaction, whether the rule holds a widening now.
	Holds(ctx context.Context, q *store.Queries, wsp core.WorkspaceID) (bool, error)
	// HoldFor holds p's change as an approval of op for another owner or admin.
	HoldFor(ctx context.Context, p core.Principal, op string, bind map[string]string, summary string, reasons []string) (core.Approval, error)
}

// Admin implements httpapi.Admin. It is safe for concurrent use.
type Admin struct {
	cfg   Config
	oauth *oauthStates

	checkMu  sync.Mutex
	checking map[string]bool                  // connections with a Check now probe in flight (CheckConnection)
	probed   map[string]time.Time             // when a member last probed a connection without recording it (CheckConnection)
	slots    map[string]slotCheck             // the last outcome of a slot apart (checkSlotApart), by slotKey
	numbers  map[core.PrincipalID][]time.Time // when a person asked for numbers, oldest first (takeNumber)
}

var _ httpapi.Admin = (*Admin)(nil)

// New returns an Admin.
func New(cfg Config) (*Admin, error) {
	if cfg.Workspace == "" || cfg.Tx == nil || cfg.Hub == nil || cfg.Registry == nil || cfg.Policy == nil ||
		cfg.Grants == nil || cfg.Origin == "" || len(cfg.GID) != 32 {
		return nil, kelso.New(problem.Internal, "admin: Workspace, Tx, Hub, Registry, Policy, Grants, Origin and GID are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.CatalogChanged == nil {
		cfg.CatalogChanged = func() {}
	}
	return &Admin{cfg: cfg, oauth: newOAuthStates(), checking: map[string]bool{}, probed: map[string]time.Time{},
		slots: map[string]slotCheck{}, numbers: map[core.PrincipalID][]time.Time{}}, nil
}

// ReadConnections selects a workspace for read-only handlers; its caller still has to belong to that workspace.
func (a *Admin) ReadConnections(wsp core.WorkspaceID) (httpapi.ConnectionReader, error) {
	if wsp == a.cfg.Workspace {
		return a, nil
	}
	cfg := a.cfg
	cfg.Workspace = wsp
	return New(cfg)
}

func (a *Admin) now() time.Time { return a.cfg.Clock.Now().UTC() }

func (a *Admin) tx(ctx context.Context, fn func(q *store.Queries) error) error {
	return a.cfg.Tx(ctx, a.cfg.Workspace, fn)
}

// recordRan runs fn, which records what a broker has already done, in a transaction, also when the caller has gone
// (audit.Ran): the broker's change stays whatever happens to the request, so its entry must too.
func (a *Admin) recordRan(ctx context.Context, fn func(ctx context.Context, q *store.Queries) error) error {
	return audit.Ran(ctx, a.cfg.Workspace, core.AuditAdmin, func(ctx context.Context) error {
		return a.tx(ctx, func(q *store.Queries) error { return fn(ctx, q) })
	})
}

// finish runs fn, which stores what a broker has already changed and audits event in the same transaction, also when the
// caller has gone. If fn fails, the entry is written alone with the outcome unfinished: the broker made the change, and
// the gateway doesn't show it. When that fails too, or fn gets no turn to run, the entry is counted as lost (audit.Ran)
// and the state isn't stored. The caller gets unknown_outcome for every failure (unrecorded).
func (a *Admin) finish(ctx context.Context, event string, by core.PrincipalID, fields map[string]any, fn func(ctx context.Context) error) error {
	var failed error
	lost := audit.Ran(ctx, a.cfg.Workspace, core.AuditAdmin, func(ctx context.Context) error {
		if failed = fn(ctx); failed == nil {
			return nil
		}
		a.cfg.Log.Error("store what the broker changed", "event", event, "code", string(kelso.CodeOf(failed)))
		f := maps.Clone(fields)
		f["outcome"] = "unfinished"
		return a.tx(ctx, func(q *store.Queries) error { return a.audit(ctx, q, event, by, f) })
	})
	if err := cmp.Or(failed, lost); err != nil {
		return unrecorded(err)
	}
	return nil
}

// unrecorded is the answer when a broker acted and the gateway could not store or log it. The code of the step that
// failed isn't the change's result: a not_found or a transient would invite a second try of a change that was made. The
// pipeline does the same for a write the service answered (afterAnswer).
func unrecorded(err error) error {
	return kelso.Wrap(problem.UnknownOutcome, err, "the broker may have made the change, and the gateway could not record it: "+
		"check the connection or the broker before you try again")
}

// recordUnknown audits event with the outcome unknown when err leaves open whether the broker made the change sent to
// it (its answer never came). Any other err means that it didn't, or was never asked.
func (a *Admin) recordUnknown(ctx context.Context, event string, by core.PrincipalID, fields map[string]any, err error) {
	if kelso.CodeOf(err) != problem.UnknownOutcome {
		return
	}
	f := maps.Clone(fields)
	f["outcome"] = "unknown"
	if aerr := a.recordRan(ctx, func(ctx context.Context, q *store.Queries) error {
		return a.audit(ctx, q, event, by, f)
	}); aerr != nil {
		a.cfg.Log.Error("audit a change of unknown outcome", "event", event, "code", string(kelso.CodeOf(aerr)))
	}
}

// caller returns the authenticated principal of this workspace.
func (a *Admin) caller(ctx context.Context) (core.Principal, error) {
	p, ok := core.PrincipalFrom(ctx)
	if !ok || p.Workspace != a.cfg.Workspace {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	return p, nil
}

// audit appends an admin entry in the caller's transaction.
func (a *Admin) audit(ctx context.Context, q *store.Queries, event string, by core.PrincipalID, fields map[string]any) error {
	return a.auditIn(ctx, q, a.cfg.Workspace, event, by, fields)
}

// auditIn is audit in any workspace.
func (a *Admin) auditIn(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, event string, by core.PrincipalID, fields map[string]any) error {
	if a.cfg.Audit == nil {
		return nil
	}
	f := maps.Clone(fields)
	if f == nil {
		f = map[string]any{}
	}
	f["actor"] = string(by)
	if err := a.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: event,
		Time: a.now(), Fields: f}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

func internal(err error) error {
	if err == nil {
		return nil
	}
	var e *kelso.Error
	if errors.As(err, &e) {
		return err
	}
	return kelso.Wrap(problem.Internal, err, "")
}

// equalString compares two strings in constant time.
func equalString(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

func ptr[T any](v T) *T { return &v }

func optional(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func connected(h Hub, wsp core.WorkspaceID) map[core.BrokerID]bool {
	out := map[core.BrokerID]bool{}
	for _, b := range h.Connected(wsp) {
		out[b] = true
	}
	return out
}

// labels decodes a JSON object of strings (broker group labels, host claims); anything else is empty.
func labels(raw json.RawMessage) map[string]string {
	m := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &m)
	}
	return m
}
