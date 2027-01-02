// Package tokens is the gateway's token service (05 Identity, authentication and tokens; ADR-0010, ADR-0017): an
// OAuth 2.x authorization server and the verifier the pipeline calls for every token-authenticated request.
//
// What it issues:
//
//   - access tokens: RFC 9068 JWTs (typ at+jwt) signed with the workspace's token-signing key (keys.Manager, EdDSA or
//     ES256), 10 minutes by default, bound to a DPoP key (cnf.jkt, RFC 9449) for every kelso client; Bearer only
//     for clients configured for it, then capped at standard and 15 minutes;
//   - refresh tokens: opaque "kelso_rt_<id>_<secret>", SHA-256 at rest, rotated on every use, reuse revokes the
//     family (and its subtree); 30 days sliding, never past the family's ceiling;
//   - token families: the server-side record behind every token (level, scopes, constraints, work session, DPoP
//     key, ceiling), in a tree that mirrors the act chain. Revoking a family revokes its subtree at once, because
//     every verification reads the family chain (no cached revocation state to go stale).
//
// Grants: the device flow (RFC 8628, kelso login), token exchange (RFC 8693) that mints agent families with nested
// act chains, refresh, and authorization code + PKCE S256 with a fresh passkey for the top level. Delegation is
// intersection only: a child never holds more than any ancestor, checked at mint time and recomputed on every use.
//
// Work sessions (ADR-0017) are created only by users and devices; families minted from agent tokens inherit their
// session; joining is allowed only inside the session's lineage; taint never decreases.
//
// The package implements core.TokenService, core.AuthorizationServer and core.TokenAdmin. Errors at the /oauth2
// boundary are *core.OAuthError; elsewhere *kelso.Error. Neither ever contains a token, code or secret.
package tokens

import (
	"context"
	"crypto"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/lograte"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// Compile-time checks.
var (
	_ core.TokenService        = (*Service)(nil)
	_ core.AuthorizationServer = (*Service)(nil)
	_ core.TokenAdmin          = (*Service)(nil)
)

// Grant types.
const (
	GrantDeviceCode        = "urn:ietf:params:oauth:grant-type:device_code"
	GrantTokenExchange     = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // G101: a grant type URN, not a credential
	GrantRefreshToken      = "refresh_token"
	GrantAuthorizationCode = "authorization_code"
	GrantClientCredentials = "client_credentials"
)

// Token type URIs (RFC 8693 §3).
const (
	TokenTypeAccess = "urn:ietf:params:oauth:token-type:access_token" //nolint:gosec // G101: a token type URN, not a credential
	TokenTypeJWT    = "urn:ietf:params:oauth:token-type:jwt"          //nolint:gosec // G101: a token type URN, not a credential
)

// Fixed lifetimes and bounds of 05.
const (
	MaxAccessTTL = 15 * time.Minute // top and bearer tokens: at most 15 min
	// DefaultTopMaxTTL is the default cap on an admin session's length, and MaxTopSession the cap an operator may
	// set at most (05 Access levels).
	DefaultTopMaxTTL = 8 * time.Hour
	MaxTopSession    = 24 * time.Hour
	MaxChainLen      = 8                // 05 Act chains, rule 2
	actorTokenMaxTT  = 60 * time.Second // 05 Agent identity, step 3
	authCodeTTL      = 60 * time.Second
	stepUpWindow     = 120 * time.Second // 05 Step-up: exp = 120 s
	sessionTouchMin  = time.Minute
	defaultPageSize  = 50
	maxPageSize      = 200
)

// Client is a registered OAuth client. Client holds kelso's own clients, from configuration; registered apps come from
// the AppRegistry.
type Client struct {
	ID   string
	Name string
	// RedirectURIs are matched exactly, except that a loopback http URI (127.0.0.1 or [::1]) matches on any port
	// (RFC 8252 §7.3).
	RedirectURIs []string
	// Grants the client may use.
	Grants []string
	// AllowBearer lets the client obtain tokens without DPoP. They are capped at standard and 15 minutes (05 DPoP).
	// kelso's own clients always use DPoP and leave it off.
	AllowBearer bool
	// DeviceBound marks kelso's own CLI: its code flow must carry dpop_jkt (a loopback redirect without one is
	// refused), and the consent is shown only when that key is one of the user's signed-in devices, so a crafted
	// link with someone else's key gets no code (05 Consent).
	DeviceBound bool
	// App is set for a registered app's client (from Deps.Apps); kelso's own clients leave it empty.
	App core.AppID
	// AppScopes is an app's ceiling: the most it may ask for (nil for kelso's own clients).
	AppScopes []string
}

func (c Client) allows(grant string) bool {
	for _, g := range c.Grants {
		if g == grant {
			return true
		}
	}
	return false
}

// CopyCodePath is the web UI page that shows a device-bound client's authorization code for the user to paste into
// the terminal, when the browser runs on another machine than the CLI (`kelso login --admin --remote`). New adds the
// gateway's origin plus this path to every device-bound client's redirect URIs; like a loopback redirect it needs
// dpop_jkt, so the code is useless to anyone but the device that asked for it (05 Access levels).
const CopyCodePath = "/cli/code"

// DefaultClients are kelso's own clients: the CLI (device flow, refresh, token exchange, and authorization code with
// a loopback or copy-the-code redirect for top) and the MCP shim, which uses the CLI's tokens. Both always use DPoP.
func DefaultClients() []Client {
	return []Client{{
		ID:           authn.CLIClientID,
		Name:         "kelso CLI",
		RedirectURIs: []string{"http://127.0.0.1/callback", "http://[::1]/callback"},
		Grants:       []string{GrantDeviceCode, GrantRefreshToken, GrantTokenExchange, GrantAuthorizationCode},
		DeviceBound:  true,
	}}
}

// TopLevelClients returns the ids of the clients that may hold the top level: the device-bound ones (checkAuthorize
// refuses top for any other). The gateway passes it as authn.Config.TopClients, so the step-up binder and the
// authorization server always agree on one list.
func TopLevelClients(cs []Client) []string {
	var out []string
	for _, c := range cs {
		if c.DeviceBound {
			out = append(out, c.ID)
		}
	}
	return out
}

// Config configures the service. Zero durations take the defaults of 05.
type Config struct {
	// Issuer is the gateway's origin, e.g. https://kelso.example.org: the iss of every token and the base of every
	// endpoint and audience (Issuer+"/v1", Issuer+"/mcp").
	Issuer  string
	Clients []Client

	AccessTTL time.Duration // default 10 min, at most 15 min
	TopTTL    time.Duration // default 15 min, at most 15 min
	// TopMaxTTL is the longest admin session (a top family) a user may choose at the consent (kelso_ttl): the
	// family's access tokens still live TopTTL and are refreshed, DPoP-bound, until the session ends. Default
	// DefaultTopMaxTTL; New refuses one below TopTTL or above MaxTopSession.
	TopMaxTTL      time.Duration
	TopFreshness   time.Duration // how old the passkey assertion behind a top code may be; default 2 min
	DeviceCodeTTL  time.Duration // default 10 min
	DeviceInterval time.Duration // default 5 s
	// Device starts are unauthenticated, so the limits apply per DPoP key, or per client address for a request without
	// one. The HTTP layer also rate-limits the endpoint per client address.
	DeviceMaxOpen int // open device requests per key; default 3
	DeviceStarts  int // device requests per key per minute; default 5
	// DeviceRequests is how many device requests may be open in the workspace, which bounds what they store and the
	// codes there are to guess; default DefaultDeviceRequests. At the limit a new request takes the place of the oldest
	// undecided one of the busiest client network (core.Crowd), so a flood displaces itself and not someone signing in.
	DeviceRequests int
	SessionIdle    time.Duration // default 24 h
	SessionMax     time.Duration // default 7 days
	// DPoPNonces turns on server nonces (05: on by default). New sets it unless DisableDPoPNonces is set.
	DPoPNonces        bool
	DisableDPoPNonces bool
	// VerificationPath is the web UI page where users enter device codes; default "/device".
	VerificationPath string
	// RefreshGrace is how long a DPoP-bound family's refresh token just rotated may be presented again by the
	// same client and key for the same answer (DefaultRefreshGrace when 0; negative turns it off).
	RefreshGrace time.Duration
}

// HandoverPolicy derives policy warnings in the acceptance transaction.
type HandoverPolicy interface {
	HandoverWarningsIn(context.Context, *store.Queries, core.WorkspaceID, string, string, []core.ConnectionRef) ([]string, error)
}

// Deps are the service's collaborators.
type Deps struct {
	// Policies supplies the active policy; required for accepting a handover.
	Policies HandoverPolicy
	Store    *store.Store
	Keys     *keys.Manager
	Clock    core.Clock
	// Audit receives token events in the same transaction as the change (optional).
	Audit core.AuditLog
	// StepUp verifies the passkey assertion that approves a device (ID's Authenticator). Without it, approving a
	// device is refused.
	StepUp StepUpVerifier
	// Apps, when set, supplies registered app clients beyond Config.Clients and authenticates client assertions.
	// Without it only the static clients exist and client assertions are invalid_client.
	Apps core.AppRegistry
	// Children, when set, mints child sessions for kelso_session=child. Without it "child" is refused like any other
	// malformed kelso_session.
	Children core.ChildSessions
	// Upstream, when set, is asked about the root user of every family refreshed (the backstop of ADR-0026 §6). Without
	// it a refresh asks nobody.
	Upstream core.UpstreamIdentity
	// Managed answers whether an app runs a workspace and may use it now (37). Without it a workspace that says an app
	// runs it is refused.
	Managed core.ManagedStandings
	// ManagingApps knows the apps that may hold a management token (managing.go). Without it none is issued or accepted.
	ManagingApps ManagingApps
	// Locators finds the workspace of a refresh token. Without it every refresh token belongs to the caller's workspace.
	Locators Locators
	// CatalogChanged, optional, is called after a change of which connections an agent of the workspace may use. It must not block.
	CatalogChanged func()
	Log            *slog.Logger // optional
}

// DefaultDeviceRequests is the default of Config.DeviceRequests.
const DefaultDeviceRequests = 200

// Locators finds the workspace of a credential that names none (store.Identity).
type Locators interface {
	AddLocator(ctx context.Context, kind store.LocatorKind, publicID string, wsp ids.WorkspaceID, expires *time.Time) error
	ExpireLocator(ctx context.Context, kind store.LocatorKind, publicID string, wsp ids.WorkspaceID, at time.Time) error
	KeepLocator(ctx context.Context, kind store.LocatorKind, publicID string, wsp ids.WorkspaceID) error
	DropLocator(ctx context.Context, kind store.LocatorKind, publicID string, wsp ids.WorkspaceID) error
	Locate(ctx context.Context, kind store.LocatorKind, publicID string) (ids.WorkspaceID, error)
}

// StepUpVerifier is the part of core.Authenticator the device decision needs.
type StepUpVerifier interface {
	VerifyStepUp(ctx context.Context, p core.Principal, requestHash [32]byte, a core.StepUpAssertion) error
}

// Service implements core.TokenService, core.AuthorizationServer and core.TokenAdmin. It is safe for concurrent
// use.
type Service struct {
	handoverPolicy  HandoverPolicy
	cfg             Config
	st              *store.Store
	keys            *keys.Manager
	clock           core.Clock
	audit           core.AuditLog
	stepUp          StepUpVerifier
	apps            core.AppRegistry
	children        core.ChildSessions
	upstream        core.UpstreamIdentity
	managed         core.ManagedStandings
	managing        ManagingApps
	locators        Locators
	catalogChanged  func()
	clients         map[string]Client
	issuer          string
	log             *slog.Logger
	ending, lapsing jobs.Rows // the parts of SweepSignedOut
	boot            time.Time // when this process started: what it can't know the use of is refused (beforeBoot)

	deviceFull  lograte.Gate // the log line of a full set of device requests
	clockBehind lograte.Gate // the log line of a clock that differs from the database's (spendActor)

	replay *replayCache
	grace  *refreshGrace
	nonces *nonceSource
	vkeys  *verifierCache
	missed missedUses
}

// New validates cfg and returns a Service.
func New(cfg Config, d Deps) (*Service, error) {
	if d.Store == nil || d.Keys == nil {
		return nil, errors.New("tokens: store and keys are required")
	}
	iss, err := checkIssuer(cfg.Issuer)
	if err != nil {
		return nil, err
	}
	def := func(v *time.Duration, d time.Duration) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&cfg.AccessTTL, 10*time.Minute)
	def(&cfg.TopTTL, MaxAccessTTL)
	def(&cfg.TopFreshness, 2*time.Minute)
	def(&cfg.DeviceCodeTTL, 10*time.Minute)
	def(&cfg.DeviceInterval, 5*time.Second)
	def(&cfg.SessionIdle, 24*time.Hour)
	def(&cfg.SessionMax, 7*24*time.Hour)
	cfg.AccessTTL = min(cfg.AccessTTL, MaxAccessTTL)
	cfg.TopTTL = min(cfg.TopTTL, MaxAccessTTL)
	def(&cfg.TopMaxTTL, DefaultTopMaxTTL)
	if cfg.TopMaxTTL < cfg.TopTTL || cfg.TopMaxTTL > MaxTopSession {
		return nil, fmt.Errorf("tokens: the admin session cap must be between %s and %s", cfg.TopTTL, MaxTopSession)
	}
	cfg.DeviceInterval = min(max(cfg.DeviceInterval, time.Second), time.Minute)
	for _, l := range []struct {
		v   *int
		def int
	}{{&cfg.DeviceMaxOpen, 3}, {&cfg.DeviceStarts, 5}, {&cfg.DeviceRequests, DefaultDeviceRequests}} {
		if *l.v <= 0 {
			*l.v = l.def
		}
	}
	if cfg.RefreshGrace == 0 {
		cfg.RefreshGrace = DefaultRefreshGrace
	}
	if cfg.VerificationPath == "" {
		cfg.VerificationPath = "/device"
	}
	cfg.DPoPNonces = !cfg.DisableDPoPNonces
	if cfg.Clients == nil {
		cfg.Clients = DefaultClients()
	}
	clients := map[string]Client{}
	for _, c := range cfg.Clients {
		if c.ID == "" || len(c.ID) > 200 {
			return nil, errors.New("tokens: client id must be 1–200 characters")
		}
		if _, dup := clients[c.ID]; dup {
			return nil, fmt.Errorf("tokens: client %q registered twice", c.ID)
		}
		for _, r := range c.RedirectURIs {
			if _, err := url.Parse(r); err != nil {
				return nil, fmt.Errorf("tokens: client %q has an invalid redirect URI", c.ID)
			}
		}
		if c.DeviceBound {
			c.RedirectURIs = append(slices.Clone(c.RedirectURIs), iss+CopyCodePath)
		}
		clients[c.ID] = c
	}
	clock := d.Clock
	if clock == nil {
		clock = core.SystemClock{}
	}
	log := d.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	if d.CatalogChanged == nil {
		d.CatalogChanged = func() {}
	}
	s := &Service{
		handoverPolicy: d.Policies,
		log:            log, boot: clock.Now(),
		cfg: cfg, st: d.Store, keys: d.Keys, clock: clock, audit: d.Audit, stepUp: d.StepUp, clients: clients,
		apps: d.Apps, children: d.Children, upstream: d.Upstream, managed: d.Managed, managing: d.ManagingApps, locators: d.Locators, catalogChanged: d.CatalogChanged,
		issuer: iss, replay: newReplayCache(1 << 20), grace: newRefreshGrace(), vkeys: &verifierCache{entries: map[ids.WorkspaceID]*verifierEntry{}},
	}
	s.nonces = &nonceSource{cache: map[nonceKey]nonceTag{}, mac: func(ctx context.Context, wsp ids.WorkspaceID, label string, data []byte) ([]byte, error) {
		m, _, err := d.Keys.MAC(ctx, wsp, label, data)
		return m, err
	}}
	_, _ = rand.Read(s.nonces.boot[:])
	return s, nil
}

func checkIssuer(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("tokens: issuer must be an origin such as https://kelso.example.org")
	}
	host := u.Hostname()
	localHTTP := u.Scheme == "http" && (host == "localhost" || host == "127.0.0.1" || host == "::1")
	if u.Scheme != "https" && !localHTTP {
		return "", errors.New("tokens: issuer must use https (http only for localhost)")
	}
	return strings.TrimSuffix(s, "/"), nil
}

func (s *Service) now() time.Time { return s.clock.Now() }

// Audience of a resource path ("/v1" or "/mcp").
func (s *Service) audience(resource string) (string, bool) {
	switch resource {
	case "/v1", "/mcp":
		return s.issuer + resource, true
	}
	return "", false
}

// resourceAudience checks an RFC 8707 resource parameter (an absolute URI) and returns it.
func (s *Service) resourceAudience(resource string) (string, bool) {
	switch resource {
	case s.issuer + "/v1", s.issuer + "/mcp":
		return resource, true
	}
	return "", false
}

func (s *Service) tokenEndpoint() string { return s.issuer + "/oauth2/token" }

// ---------------------------------------------------------------------------------------------------------------
// Signing keys
// ---------------------------------------------------------------------------------------------------------------

// verifierCache keeps each workspace's token-verifying keys for a short time, so verifying a token costs no key
// lookup. The workspace of a token comes from its unverified claims, so an entry is stored only after a signature
// verified with one of the fetched keys (store): made-up workspaces and kids are looked up but never cached. The map is
// bounded (maxVerifierWorkspaces). An unknown kid of a cached workspace refetches at most once a second, so a newly
// staged key is picked up at once and bogus kids can't turn every request into a lookup.
type verifierCache struct {
	mu      sync.Mutex
	entries map[ids.WorkspaceID]*verifierEntry
}

type verifierEntry struct {
	keys      map[string]crypto.PublicKey
	fetched   time.Time
	lastFetch time.Time // the last lookup for this workspace, including those not stored
}

const (
	verifierTTL           = 30 * time.Second
	maxVerifierWorkspaces = 1024
)

// verifier returns the key for kid and, when it came from a fresh lookup, the entry to store once a signature
// verified with it.
func (s *Service) verifier(ctx context.Context, wsp ids.WorkspaceID, kid string) (crypto.PublicKey, *verifierEntry, error) {
	now := s.now()
	s.vkeys.mu.Lock()
	e, ok := s.vkeys.entries[wsp]
	if ok && now.Sub(e.fetched) < verifierTTL && now.Sub(e.fetched) >= 0 {
		if k, ok := e.keys[kid]; ok {
			s.vkeys.mu.Unlock()
			return k, nil, nil
		}
		if d := now.Sub(e.lastFetch); d >= 0 && d < time.Second {
			s.vkeys.mu.Unlock()
			return nil, nil, errJWSSig
		}
		e.lastFetch = now
	}
	s.vkeys.mu.Unlock()
	list, err := s.keys.Verifiers(ctx, wsp, keywrap.PurposeTokenSign)
	if err != nil {
		return nil, nil, err
	}
	m := map[string]crypto.PublicKey{}
	for _, k := range list {
		if k.PublicKey != nil {
			m[k.ID] = k.PublicKey
		}
	}
	if k, ok := m[kid]; ok {
		return k, &verifierEntry{keys: m, fetched: now, lastFetch: now}, nil
	}
	return nil, nil, errJWSSig
}

// store caches a workspace's keys after a signature verified with one of them. When full, expired entries go first,
// then an arbitrary one.
func (c *verifierCache) store(wsp ids.WorkspaceID, e *verifierEntry) {
	if e == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[wsp]; !ok && len(c.entries) >= maxVerifierWorkspaces {
		for t, old := range c.entries {
			if e.fetched.Sub(old.fetched) >= verifierTTL {
				delete(c.entries, t)
			}
		}
		for t := range c.entries {
			if len(c.entries) < maxVerifierWorkspaces {
				break
			}
			delete(c.entries, t)
		}
	}
	c.entries[wsp] = e
}

// sign signs claims as a JWS with the workspace's active token-signing key; the kid is the key record id.
func (s *Service) sign(ctx context.Context, wsp ids.WorkspaceID, typ string, claims any) (string, error) {
	k, err := s.keys.Current(ctx, wsp, keywrap.PurposeTokenSign)
	if err != nil {
		return "", err
	}
	alg, err := algFor(k.PublicKey)
	if err != nil {
		return "", err
	}
	header := map[string]string{"alg": alg, "typ": typ, "kid": k.ID}
	return encodeJWS(header, claims, k.PublicKey, func(input []byte) ([]byte, error) {
		sig, _, err := s.keys.SignWith(ctx, wsp, keywrap.PurposeTokenSign, k.Version, input)
		return sig, err
	})
}

// ---------------------------------------------------------------------------------------------------------------
// Errors and audit
// ---------------------------------------------------------------------------------------------------------------

// oauthErr builds an RFC 6749 §5.2 error: 400, or 401 for invalid_client and invalid_dpop_proof. use_dpop_nonce
// is 400 with the DPoP-Nonce header, as RFC 9449 §8 asks of an authorization server.
func oauthErr(code, desc string) *core.OAuthError {
	status := 400
	if code == "invalid_client" || code == "invalid_dpop_proof" {
		status = 401
	}
	return &core.OAuthError{Code: code, Description: desc, Status: status}
}

func oauthInternal(err error) *core.OAuthError {
	return &core.OAuthError{Code: "server_error", Status: 500, Err: err}
}

// asOAuth maps an error from shared code to an OAuth error.
func asOAuth(err error) error {
	if err == nil {
		return nil
	}
	var oe *core.OAuthError
	if errors.As(err, &oe) {
		return oe
	}
	var ke *kelso.Error
	if errors.As(err, &ke) {
		switch ke.Code {
		case problem.UserDisabled:
			// Not invalid_grant: that tells a client to drop a refresh token that works again once the user is enabled.
			return refusedOAuth("unauthorized_client", "The user is disabled.", 400, ke)
		case problem.InvalidClient:
			return refusedOAuth("invalid_client", "The client authentication wasn't accepted.", 401, ke)
		case problem.AppStopped, problem.WorkspaceCreating, problem.WorkspaceSuspended, problem.WorkspaceDeleting:
			return refusedOAuth("unauthorized_client", "The app may not use this workspace now.", 400, ke)
		case problem.WorkspaceDeleted:
			return refusedOAuth("invalid_grant", "The workspace was deleted.", 400, ke)
		case problem.AssertionInvalid:
			return refusedOAuth("invalid_grant", "The assertion wasn't accepted.", 400, ke)
		case problem.KeysDiffer:
			return refusedOAuth("invalid_request", "The signatures use different keys.", 400, ke)
		case problem.WorkspaceUnknown:
			return refusedOAuth("invalid_grant", "The app has no such workspace.", 400, ke)
		case problem.AppLimitReached:
			return refusedOAuth("temporarily_unavailable", "Try again later.", 429, ke)
		case problem.UserUnknown:
			return refusedOAuth("invalid_grant", "The workspace has no such user.", 400, ke)
		case problem.AuthorizationInactive, problem.AuthorizationExpired:
			return refusedOAuth("invalid_grant", "The access has ended. A person has to give it again.", 400, ke)
		case problem.CeilingDenied:
			return refusedOAuth("invalid_scope", "The app may not use this scope.", 400, ke)
		case problem.CheckUnavailable:
			return refusedOAuth("temporarily_unavailable", "Try again later.", 503, ke)
		case problem.Unauthenticated, problem.NotFound:
			return &core.OAuthError{Code: "invalid_grant", Description: ke.Detail, Status: 400, Err: err}
		case problem.InvalidDPoP:
			return &core.OAuthError{Code: "invalid_dpop_proof", Description: ke.Detail, Status: 401, Err: err}
		case problem.SessionInheritRequired:
			return &core.OAuthError{Code: "invalid_request", Description: "session_inherit_required", Status: 400, Err: err}
		case problem.SessionEnded:
			// The named session of the caller's lineage has ended; a person starts a new one (24 Work sessions). 409,
			// with the problem code as the OAuth error code, as taint_source_unknown does.
			return &core.OAuthError{Code: string(problem.SessionEnded), Description: "kelso_session", Status: 409, Err: err}
		case problem.InvalidInput:
			return &core.OAuthError{Code: "invalid_request", Description: ke.Detail, Status: 400, Err: err}
		case problem.InsufficientScope:
			return &core.OAuthError{Code: "invalid_scope", Description: ke.Detail, Status: 400, Err: err}
		case problem.TaintSourceUnknown:
			// kelso_taint_from names an event, item or downloaded file this chain wasn't given within 7 days.
			return &core.OAuthError{Code: string(problem.TaintSourceUnknown), Description: ke.Detail, Status: 400, Err: err}
		}
	}
	return oauthInternal(err)
}

// refusedOAuth names a refusal's cause beside the standard error (37 Refusals).
func refusedOAuth(code, desc string, status int, ke *kelso.Error) *core.OAuthError {
	return &core.OAuthError{Code: code, Description: desc, Status: status, Problem: ke.Code, Detail: ke.Detail,
		CanPass: ke.CanPass(), History: ke.History, RetryAfter: ke.RetryAfter, Err: ke}
}

// refusedParameter refuses a parameter that is malformed or in the wrong place, which ke names (37 Refusals). Only another request
// can succeed.
func refusedParameter(ke *kelso.Error) *core.OAuthError {
	e, no := refusedOAuth("invalid_request", "The token parameter is not accepted here.", 400, ke), false
	e.CanPass = &no
	return e
}

// appendAudit writes an audit entry in the caller's transaction when an AuditLog is configured. Fields hold ids,
// levels and scopes only.
func (s *Service) appendAudit(ctx context.Context, q *store.Queries, wsp ids.WorkspaceID, event string, fields map[string]any) error {
	if s.audit == nil {
		return nil
	}
	return s.audit.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAuth, Event: event, Time: s.now(), Fields: fields})
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref[T any](p *T) (v T) {
	if p != nil {
		v = *p
	}
	return v
}

func minTime(a time.Time, b *time.Time) time.Time {
	if b != nil && b.Before(a) {
		return *b
	}
	return a
}
