package apps

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
)

// Tx runs fn in a transaction scoped to a workspace (store.Store.WithWorkspace).
type Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// Config configures a Registry.
type Config struct {
	Tx    Tx
	Audit core.AuditLog
	Clock core.Clock
	// Issuer is kelso's issuer identifier: the only audience a client assertion may name.
	Issuer string
	// Watches pauses an app's watches on revocation, before their subscriptions take them along. Nil until it is wired: there are no watches then.
	Watches core.WatchService
	// Subscriptions deletes an app's subscriptions with their keys on revocation. Nil until it is wired: there are no
	// subscriptions then.
	Subscriptions core.SubscriptionStore
	// Events tells an app that a connection joined its grant (connection.granted). Nil: no event is sent.
	Events core.EventSink
	// Connector reports whether the gateway knows a connector: a user may add a grant rule only for one it knows.
	// Nil: it knows none.
	Connector func(id string) bool
	// JWKSClient fetches JWKS URLs. Nil: an SSRF-guarded client (pkg/netguard) that reaches public addresses only,
	// plus the hosts in JWKSAllowPrivate, follows no redirects and gives up after 10 s.
	JWKSClient *http.Client
	// JWKSAllowPrivate names the hosts whose JWKS URLs may resolve to private addresses (an app next to the
	// gateway on the operator's network).
	JWKSAllowPrivate []string
	Log              *slog.Logger
}

// Registry implements core.AppRegistry over the gateway store.
type Registry struct {
	cfg  Config
	keys *keyCache
}

var _ core.AppRegistry = (*Registry)(nil)

// New returns a Registry.
func New(cfg Config) (*Registry, error) {
	if cfg.Tx == nil || cfg.Issuer == "" {
		return nil, errors.New("apps: Tx and Issuer are required")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	hc := cfg.JWKSClient
	if hc == nil {
		hc = guardedClient(cfg.JWKSAllowPrivate)
	}
	return &Registry{cfg: cfg, keys: newKeyCache(hc, cfg.Clock)}, nil
}

// Scopes an app may be granted (ADR-0031 §4). http:raw and graphql:raw are never among them; admin scopes are kelso's
// own. approvals:wait reaches only the app's own requests (an app sees no other approval:
// approvals.visibleAsRequester). approvals:decide and approvals:read_all (every approval the person may decide, not
// only the app's own requests) are an app's only while its signed_approval_decisions is on (35 Client approvals):
// spec.check refuses them otherwise.
var appScopes = []string{
	core.ScopeCatalogRead, core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeApprovalsRead, core.ScopeApprovalsWait,
	core.ScopeEventsRead, core.ScopeEventsWatch, core.ScopeAgentsMint, core.ScopeApprovalsDecide, core.ScopeApprovalsReadAll,
}

// Grants an app may use (ADR-0031 §1).
var appGrants = []string{
	tokens.GrantAuthorizationCode, tokens.GrantRefreshToken, tokens.GrantTokenExchange,
}

// Status values of an app.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

type hostKey struct{}

// WithHost marks ctx as a host command's (kelso-gateway admin apps): host access is the root of trust, so a
// widening change needs no step-up there, and the audit entries say "via": "host". Only code in the gateway
// process can set it; no request can.
func WithHost(ctx context.Context) context.Context { return context.WithValue(ctx, hostKey{}, true) }

func viaHost(ctx context.Context) bool { v, _ := ctx.Value(hostKey{}).(bool); return v }

// row is an app's two records.
type row struct {
	App    store.App
	Client store.OauthClient
}

// automationOf reads a stored attestation; a record without one is automated (fails closed).
func automationOf(c store.OauthClient) core.AppAutomation {
	if c.Automation != nil && *c.Automation == string(core.AutomationInteractive) {
		return core.AutomationInteractive
	}
	return core.AutomationAutomated
}

// maxAgeOf reads a stored approval_max_age; 0 is the default.
func maxAgeOf(c store.OauthClient) time.Duration {
	if c.ApprovalMaxAge == nil {
		return 0
	}
	return time.Duration(*c.ApprovalMaxAge) * time.Second
}

// view converts the records to the port's App.
func (r row) view() core.App {
	a := core.App{
		AppClient: core.AppClient{
			App: core.AppID(r.App.ID), ClientID: r.App.ClientID, Name: r.App.Name,
			RedirectURIs: slices.Clone(r.App.RedirectUris), Grants: slices.Clone(r.Client.Grants),
			Scopes: slices.Clone(r.Client.Scopes), MaxLevel: core.Level(r.Client.MaxLevel),
			Automation: automationOf(r.Client), MintTaintFloor: core.Taint(r.Client.MintTaintFloor),
			SignedApprovalDecisions: r.Client.SignedApprovalDecisions, ApprovalMaxAge: maxAgeOf(r.Client),
			WithoutAgent: r.Client.WithoutAgentAt != nil,
		},
		Status: r.App.Status, CreatedAt: r.App.CreatedAt, ChangedBy: core.PrincipalID(r.Client.ChangedBy),
		WithoutAgentAt: r.Client.WithoutAgentAt,
	}
	if r.Client.WithoutAgentBy != nil {
		a.WithoutAgentBy = core.PrincipalID(*r.Client.WithoutAgentBy)
	}
	if r.Client.JwksUrl != nil {
		a.JWKSURL = *r.Client.JwksUrl
	}
	a.ETag = r.etag()
	return a
}

// etag is a strong entity tag over everything a change can touch.
func (r row) etag() string {
	b, _ := json.Marshal([]any{r.App.Name, r.App.RedirectUris, r.App.Status, r.Client.Jwks, r.Client.JwksUrl,
		r.Client.Grants, r.Client.Scopes, r.Client.MaxLevel, r.Client.Automation, r.Client.MintTaintFloor,
		r.Client.SignedApprovalDecisions, r.Client.ApprovalMaxAge, r.Client.WithoutAgentAt != nil, r.Client.UpdatedAt.UnixNano()})
	sum := sha256.Sum256(b)
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:12]) + `"`
}

func notFound() error { return kelso.New(problem.NotFound, "") }

// get reads an app's records; not_found when there is none.
// lock is how get locks the app's rows.
type lock int

const (
	lockNone   lock = iota
	lockShare       // a redemption or refresh: a disable waits for it
	lockUpdate      // a change or a disable
)

func get(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, id core.AppID, l lock) (row, error) {
	if ids.Check(ids.PrefixApp, string(id)) != nil {
		return row{}, notFound()
	}
	var (
		r   store.AppGetRow
		err error
	)
	switch l {
	case lockUpdate:
		var u store.AppGetForUpdateRow
		u, err = q.AppGetForUpdate(ctx, string(wsp), string(id))
		r = store.AppGetRow(u)
	case lockShare:
		var u store.AppGetForShareRow
		u, err = q.AppGetForShare(ctx, string(wsp), string(id))
		r = store.AppGetRow(u)
	default:
		r, err = q.AppGet(ctx, string(wsp), string(id))
	}
	switch {
	case store.IsNotFound(err):
		return row{}, notFound()
	case err != nil:
		return row{}, kelso.Wrap(problem.Internal, err, "")
	}
	return row{App: r.App, Client: r.OauthClient}, nil
}

// Client implements core.AppRegistry: an active app by client id.
func (r *Registry) Client(ctx context.Context, wsp core.WorkspaceID, clientID string) (core.AppClient, error) {
	if ids.Check(ids.PrefixApp, clientID) != nil {
		return core.AppClient{}, notFound()
	}
	var out core.AppClient
	err := r.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		g, err := q.AppGetByClientID(ctx, string(wsp), clientID)
		switch {
		case store.IsNotFound(err):
			return notFound()
		case err != nil:
			return kelso.Wrap(problem.Internal, err, "")
		}
		if g.App.Status != StatusActive {
			return notFound()
		}
		out = row{App: g.App, Client: g.OauthClient}.view().AppClient
		return nil
	})
	return out, err
}

// levelRank orders levels; anything but standard is above an app's ceiling.
func levelAllowed(asked, ceiling core.Level) bool {
	return asked == core.LevelStandard && (ceiling == core.LevelStandard || ceiling == "")
}

// Grant implements core.AppRegistry: the asked scopes must be inside the app's ceiling and the user's consent, the
// level within the app's, the app active and the consent present with at least one connection.
//
// The app and the consent are read FOR SHARE, so a revocation or a disable committing meanwhile either waits for the
// redemption and then ends the family it created, or commits first and the redemption finds no consent.
func (r *Registry) Grant(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, req core.AppGrantRequest) (core.AppGrant, error) {
	a, err := get(ctx, q, wsp, req.App, lockShare)
	if kelso.CodeOf(err) == problem.NotFound {
		return core.AppGrant{}, kelso.New(problem.InvalidInput, "unknown app")
	}
	if err != nil {
		return core.AppGrant{}, err
	}
	if a.App.Status != StatusActive {
		return core.AppGrant{}, kelso.New(problem.InvalidInput, "the app is disabled")
	}
	if !levelAllowed(req.Level, core.Level(a.Client.MaxLevel)) {
		return core.AppGrant{}, kelso.New(problem.InvalidInput, "level above the app's ceiling")
	}
	c, err := q.AppGetConsentForShare(ctx, string(wsp), string(req.User), string(req.App))
	switch {
	case store.IsNotFound(err):
		return core.AppGrant{}, kelso.New(problem.InvalidInput, "no consent")
	case err != nil:
		return core.AppGrant{}, kelso.Wrap(problem.Internal, err, "")
	}
	for _, s := range req.Scopes {
		if !slices.Contains(appScopes, s) || !slices.Contains(a.Client.Scopes, s) || !slices.Contains(c.Scopes, s) {
			return core.AppGrant{}, kelso.New(problem.InvalidInput, "scope outside the app's grant")
		}
	}
	if len(req.Scopes) == 0 {
		return core.AppGrant{}, kelso.New(problem.InvalidInput, "no scopes")
	}
	if len(c.Connections) == 0 {
		return core.AppGrant{}, kelso.New(problem.InvalidInput, "the consent leaves no connection")
	}
	cons := make([]core.ConnectionID, len(c.Connections))
	for i, id := range c.Connections {
		cons[i] = core.ConnectionID(id)
	}
	return core.AppGrant{Scopes: slices.Clone(req.Scopes), Connections: cons}, nil
}

// audit appends an entry in q's transaction when an AuditLog is configured.
func (r *Registry) audit(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, kind core.AuditKind, event string, f map[string]any) error {
	if r.cfg.Audit == nil {
		return nil
	}
	if err := r.cfg.Audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: kind, Event: event, Time: r.now(), Fields: f}); err != nil {
		return kelso.Wrap(problem.Internal, err, "")
	}
	return nil
}

func (r *Registry) now() time.Time { return r.cfg.Clock.Now() }
