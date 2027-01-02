package httpapi

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/accessuse"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/changeset"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/downloads"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/idempotency"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/routes"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/team"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/twoperson"
	"viakelso.com/kelso/gateway/internal/upstream"
	"viakelso.com/kelso/gateway/internal/webauthn"
)

// ConnectionNames is implemented by *policy.Store.
type ConnectionNames interface {
	// ShowNames writes the connections and broker groups in lines by their names.
	ShowNames(ctx context.Context, wsp core.WorkspaceID, lines []string) []string
	// SourceWithNames writes those of a policy's source so that saving it again gives the same version.
	SourceWithNames(ctx context.Context, wsp core.WorkspaceID, source string) (string, error)
	// SourceWithIDs writes a policy's source with the ids of the connections it names.
	SourceWithIDs(ctx context.Context, wsp core.WorkspaceID, source string) (string, error)
}

// Config wires the API. Every port is required except where noted; handlers of a missing optional port answer
// internal ("not available in this build").
type Config struct {
	Workspace     core.WorkspaceID // the gateway's one workspace
	PublicOrigin  string           // https://gateway.example, no trailing slash: DPoP htu, wait URLs
	Authenticator core.Authenticator
	Tokens        core.TokenService
	// Access answers a token's principal as its access stands now, or refuses it: a 401 that comes after the token was
	// admitted names the token only if this refuses it too. Without it no such answer does.
	Access func(ctx context.Context, p core.Principal) (core.Principal, error)
	// Used is told of each request that counts as use of its caller's access (accessuse.Routes). Optional.
	Used        func(ctx context.Context, p core.Principal)
	Passkeys    core.PasskeyService
	AS          core.AuthorizationServer
	TokenAdmin  core.TokenAdmin
	Policy      core.PolicyEngine
	PolicyStore core.PolicyStore
	Approvals   core.ApprovalService
	// ClientApprovals is the approval service's part for client apps' signed decisions (35 Client approvals); nil
	// refuses them with client_approval_disabled.
	ClientApprovals core.ClientApprovalService
	Audit           core.AuditReader
	Catalog         core.Catalog
	Describer       Describer // explain; optional
	Pipeline        *pipeline.Pipeline
	Results         *pipeline.Results // optional: wait returns no result without it
	Discovery       DiscoverySource   // optional: getDiscovery answers internal without it
	Admin           Admin             // optional: connection and broker administration
	// ConnectionReads selects the authenticated workspace's read-only connection view. Without it only home reads work.
	ConnectionReads func(core.WorkspaceID) (ConnectionReader, error)
	// PinnedBy lists the connected brokers that report a passkey credential id pinned (26 Pinned approvers), for
	// Passkey.pinned_by; optional.
	PinnedBy func(cred []byte) []string
	// HandOffs keeps owner confirmations the CLI hands to the browser (28); optional: the page's routes answer
	// not_found without it.
	HandOffs core.ConfirmationHandOffs
	// RP is the passkey relying party approval statements are signed for (the WebAuthn request options).
	RP webauthn.RelyingParty
	// TrustedProxies are the peers whose X-Forwarded-For the gateway believes for the client address (the
	// ip_allow constraint, rate limits). Empty: the connection's remote address is the client address.
	TrustedProxies []netip.Prefix
	// Bodies bounds the request bodies (op inputs, policy documents, sealed credentials); nil uses reqbody's defaults.
	Bodies *reqbody.Guard
	// DeviceLimit limits device authorization requests, and the codes for an agent's new key, per client address; nil uses DefaultDeviceLimit.
	DeviceLimit *RateLimit
	// CeremonyLimit limits enrolment and sign-in requests per client address; nil uses DefaultCeremonyLimit.
	CeremonyLimit *RateLimit
	// CallbackLimit limits connection OAuth callbacks per client address, and the upstream sign-in's callback apart
	// from them; nil uses DefaultCallbackLimit. Callbacks whose state the gateway didn't hand out are also limited
	// over all addresses together by DefaultCallbackGlobalLimit, each callback on its own.
	CallbackLimit *RateLimit
	// Executor runs approved calls after a decision; nil runs them in the request's goroutine context detached
	// from it (go). Tests set it to run synchronously.
	Executor func(fn func())
	// Managing admits the management token of a managing app, and ManagingApps keeps the apps (managing.go). Optional:
	// without them the management routes refuse every caller.
	Managing          ManagingTokens
	ManagingApps      ManagingApps
	ManagedWorkspaces ManagedWorkspaces
	// Connect keeps the connect sessions, and ConnectSessionOf finds the one an OAuth state was made for (empty for any other
	// state). Optional: without them connecting answers internal and the page shows nothing.
	Connect          ConnectSessions
	ConnectSessionOf func(ctx context.Context, state string) (core.WorkspaceID, string, error)
	// BackupDays is how long the operator keeps backups of the stores, of their keys or of the database; nil: they say nothing.
	BackupDays *int
	// Refusals appends an audit entry for a request refused before the pipeline (EventRequestRefused), in its own
	// transaction in the entry's workspace; optional (no entry without it).
	Refusals func(ctx context.Context, e core.AuditEntry) error
	Clock    core.Clock
	Log      *slog.Logger

	// Optional ports: without it its routes answer internal ("not available in this build").
	Watches       core.WatchService      // watches and watch kinds
	Subscriptions core.SubscriptionStore // subscriptions, pull, ack, stream, dead letters
	// Permissions are the permission settings (30, ADR-0044): GET/PUT /v1/admin/permissions and the preview.
	Permissions core.PermissionSettings
	// LocaliseStepUpDetails translates a step-up's details (the English lines the gateway adds to its summary) for
	// a page in locale; without it they are sent in English.
	LocaliseStepUpDetails func(locale string, lines []string) []string
	// PrincipalNames are the registered names of people, devices, agents and apps by id, for the approvals a person
	// reads; optional. Missing names leave the ids visible.
	PrincipalNames func(ctx context.Context, wsp core.WorkspaceID, ids []string) (map[string]string, error)
	// Names writes connections by their names where a person reads them; without it the ids stay.
	Names           ConnectionNames
	Apps            core.AppRegistry         // registered apps and the user's consents
	Bundles         core.Bundles             // access bundles: saved selections of connections
	Devices         core.DeviceAdmin         // signed-in devices and agents, agent logins from the web admin
	WorkspaceAgents core.WorkspaceAgentAdmin // agents that belong to the workspace
	// Connections lists the workspace's connections, for the preview of the rules that hold for these agents.
	Connections  func(ctx context.Context, wsp core.WorkspaceID) ([]catalog.Connection, error)
	Profiles     BrowserProfiles
	Browsers     BrowserSessions // browser sessions (browsersessions.go)
	Content      ContentReleases // content release (content.go)
	CLIDownloads *downloads.Set  // optional: the CLI builds served under /downloads/cli/
	// Compose says that the host's commands are only in containers. PrivateCA reports whether the certificate served
	// here is one that no public authority vouches for; optional. CLI is where the host has the kelso CLI, for the pages'
	// commands, or empty. Web sessions learn all three (Me.install).
	Compose   bool
	PrivateCA func() bool
	CLI       string

	// Ready reports readiness checks by name (database, keys, audit); a non-nil error fails that check. Only the names
	// and ok/failing reach the response. Optional.
	Ready func(ctx context.Context) map[string]error
	// AdvisoryChecks are Ready's checks whose failure is shown but leaves the gateway ready (200): a problem a few
	// users feel, such as a stuck audit outbox entry, mustn't take the gateway out of every load balancer.
	AdvisoryChecks map[string]bool
	// Idempotency keeps the Idempotency-Key of op calls and of watch and subscription creations (13 REST resources).
	// Optional: without it the header is ignored, and the lookup answers internal.
	Idempotency *idempotency.Keys
	// ReturnTo checks the approval page's return_to (*apps.Registry). Optional.
	ReturnTo ApprovalReturns
	Files    FileFetcher // GET /v1/files/{handle}; optional
	Stages   FileStager  // POST /v1/stages; optional
	// Accounts chooses the account of POST /v1/ops/{op} and names the account of every call result. Optional: without
	// it that route answers internal and results name their account without its identity.
	Accounts *routing.Accounts
	// Recovery keeps the recovery key's public half (ADR-0045): GET and PUT /v1/admin/recovery-key. Optional:
	// without it both answer internal.
	Recovery RecoveryKeys
	// Notifications keeps the users' approval notification settings (ADR-0054): /v1/me/notifications. Optional:
	// without it those routes answer internal.
	Notifications Notifications
	// ChangeSets keeps change sets and setup mode (30 Agent-driven setup). Optional: without it their routes answer
	// internal and no request is ever elevated.
	ChangeSets *changeset.Service
	// ChangeSetPolicy judges what a change set's policy items loosen; optional (no loosening reasons without it).
	ChangeSetPolicy ChangeSetPolicy
	// ChangeSetAgentName names a proposing agent for the review page; optional.
	ChangeSetAgentName func(ctx context.Context, wsp core.WorkspaceID, agent core.PrincipalID) string
	// WorkspaceSlugs resolves a workspace's slug for the Kelso-Workspace check; without it the header must carry the
	// workspace id.
	WorkspaceSlugs WorkspaceSlugs
	// Upstream is the workspace's upstream OIDC relying party and UpstreamSignIn what authn does with it: the upstream
	// routes and identity providers. Optional: without them those routes answer internal.
	Upstream       *upstream.Service
	UpstreamSignIn UpstreamSignIn
	// UpstreamConfirm completes an upstream confirmation and UpstreamInvite an invite's upstream link; each optional
	// (internal without it).
	UpstreamConfirm UpstreamHook
	UpstreamInvite  UpstreamHook
	// Confirmations creates, polls and completes confirmation challenges in the workspace's method (/v1/confirm,
	// confirm.go); optional (internal without it).
	Confirmations Confirmations
	Team          *team.Service   // users, roles, invites, connection members, leaving (team.go); optional
	Invites       InviteWays      // joining by invite with a passkey (team.go); optional (internal without it)
	AuditMembers  core.Membership // the member-scoped audit views (audit.Scoped) over Audit
	// Consents are those by which the log's content is withheld (audit.Withholding over Audit).
	Consents consents.Loader
	// PersonalPolicies is the owner's entry of a personal connection (connection_policy.go); optional.
	PersonalPolicies PersonalPolicies
	TwoPerson        *twoperson.Service    // the team settings (settings_team.go); optional (unavailable)
	AccessLimits     *tokens.AccessLimiter // the workspace's limits on accesses (settings_access.go); optional (unavailable)
	// ConfirmSettings are the confirmation settings (settings_confirm.go); optional (unavailable).
	ConfirmSettings ConfirmSettings
}

// Server implements gen.StrictServerInterface.
type Server struct {
	cfg           Config
	devices       *limiter
	ceremonies    *limiter
	callbacks     *limiter // per client address
	callbacksAll  *limiter // every address, under one key
	connectMisses *limiter // requests to the connect page that find no session, per client address
	// The upstream sign-in's callback has limiters of its own with the same settings, so a flood at one callback
	// can't spend the other's budget.
	upCallbacks    *limiter
	upCallbacksAll *limiter
	refusalLimit   *limiter            // unauthenticated, per client address
	callerRefusals *buckets[callerKey] // authenticated, per caller
	statements     statementCache
	mux            *routes.Handler // the API's routes, for replaying a change set's items (changesets.go)
}

var _ gen.StrictServerInterface = (*Server)(nil)

// New returns a Server.
func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Workspace == "" || cfg.PublicOrigin == "":
		return nil, errors.New("httpapi: Workspace and PublicOrigin are required")
	case cfg.Authenticator == nil || cfg.Tokens == nil || cfg.Passkeys == nil || cfg.AS == nil || cfg.TokenAdmin == nil:
		return nil, errors.New("httpapi: the identity and token ports are required")
	case cfg.Policy == nil || cfg.PolicyStore == nil || cfg.Approvals == nil || cfg.Audit == nil || cfg.Catalog == nil ||
		cfg.Pipeline == nil:
		return nil, errors.New("httpapi: the policy, approval, audit, catalog and pipeline ports are required")
	case cfg.AuditMembers == nil:
		return nil, errors.New("httpapi: AuditMembers is required: without it the audit log would be shown unredacted")
	case cfg.Consents == nil:
		return nil, errors.New("httpapi: Consents is required: without it the audit log would show content that nobody may have any more")
	}
	if _, err := scopeOf(); err != nil {
		return nil, err
	}
	if _, err := classOf(); err != nil {
		return nil, err
	}
	cfg.PublicOrigin = strings.TrimSuffix(cfg.PublicOrigin, "/")
	cfg.Audit = audit.Scoped(audit.Withholding(cfg.Audit, cfg.Consents), cfg.AuditMembers, cfg.Approvals.MayDecide)
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.Executor == nil {
		cfg.Executor = func(fn func()) { go fn() }
	}
	if cfg.Bodies == nil {
		var err error
		if cfg.Bodies, err = reqbody.New(reqbody.Limits{}, cfg.Log); err != nil {
			return nil, err
		}
	}
	lim := DefaultDeviceLimit
	if cfg.DeviceLimit != nil {
		lim = *cfg.DeviceLimit
	}
	clim := DefaultCeremonyLimit
	if cfg.CeremonyLimit != nil {
		clim = *cfg.CeremonyLimit
	}
	cblim := DefaultCallbackLimit
	if cfg.CallbackLimit != nil {
		cblim = *cfg.CallbackLimit
	}
	s := &Server{cfg: cfg, devices: newLimiter(lim), ceremonies: newLimiter(clim), callbacks: newLimiter(cblim),
		callbacksAll: newLimiter(DefaultCallbackGlobalLimit), upCallbacks: newLimiter(cblim), connectMisses: newLimiter(DefaultConnectMissLimit),
		upCallbacksAll: newLimiter(DefaultCallbackGlobalLimit), refusalLimit: newLimiter(DefaultRefusalAuditLimit),
		callerRefusals: newBuckets[callerKey](DefaultRefusalAuditLimit)}
	set := routes.New()
	classes, err := routeClasses()
	if err != nil {
		return nil, err
	}
	s.register(set, classes)
	if s.mux, err = set.Handler(); err != nil {
		return nil, fmt.Errorf("httpapi: %w", err)
	}
	return s, nil
}

// register adds the API's routes: the generated ones, each with the class its operation has in the OpenAPI document. A
// route written by hand is added to set here, with a class of its own.
func (s *Server) register(set *routes.Set, classes map[string]openapi.WorkspaceClass) {
	strict := gen.NewStrictHandlerWithOptions(s, []gen.StrictMiddlewareFunc{s.authMiddleware},
		gen.StrictHTTPServerOptions{
			RequestErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) { s.requestError(w, r, err) },
			ResponseErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) {
				// A client that went away gets no problem: nothing can reach it, and a streamed response has already
				// sent its status.
				if r.Context().Err() != nil {
					return
				}
				s.writeError(w, r, err)
			},
		})
	gen.HandlerWithOptions(strict, gen.StdHTTPServerOptions{BaseRouter: documented{set, classes},
		ErrorHandlerFunc: func(w http.ResponseWriter, r *http.Request, err error) { s.requestError(w, r, err) }})
}

// Handler returns the API as an http.Handler: the generated routes with authentication, the CSRF check for browser
// requests, body limits and RFC 9457 problems.
func (s *Server) Handler() http.Handler {
	mux := s.mux
	checked := authn.RequireClientHeader(mux, func(w http.ResponseWriter, r *http.Request, err error) {
		s.auditRefusal(r, nil, err)
		s.writeError(w, r, err)
	})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if navigational(r) {
			mux.ServeHTTP(w, r)
			return
		}
		if oauthBackChannel(r) {
			if v := r.Header.Values(authn.ClientHeader); len(v) > 0 {
				s.cfg.Log.Debug("oauth request names a client", "path", r.URL.Path, "client", logClient(v))
			}
			mux.ServeHTTP(w, r)
			return
		}
		if ceremony(r) {
			if ok, wait := s.ceremonies.allow(info(r.Context()).clientAddr, s.now()); !ok {
				err := &kelso.Error{Code: problem.RateLimited, Detail: "sign-in", RetryAfter: wait}
				s.auditRefusal(r, nil, err)
				s.writeError(w, r, err)
				return
			}
		}
		checked.ServeHTTP(w, r)
	})
	all := s.cfg.Bodies.Handler(s.capture(s.viewMiddleware(h)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, end := core.HoldAnswers(audit.OneLimit(r.Context()), core.APICopies)
		defer end()
		all.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ceremony reports the unauthenticated requests that start a web session: the passkey ceremonies and the upstream
// sign-in's begin (each stores a request, seals a key and may fetch the provider's discovery).
func ceremony(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	switch r.URL.Path {
	case "/v1/auth/enrol", "/v1/auth/enrol/options", "/v1/auth/sign-in", "/v1/auth/sign-in/options",
		"/v1/auth/upstream/begin":
		return true
	}
	return false
}

// navigational reports a GET or HEAD of a public route a browser reaches by navigation, which can't carry the
// Kelso-Client header: discovery, the authorization server metadata and keys, the authorization endpoint (it only
// redirects; the consent page it leads to is a web admin page whose calls carry the header) and the connection OAuth
// callback and the upstream sign-in callback. The two callbacks change state on a GET, which a navigation must:
// each is bound by its single-use state (and the upstream one by the browser's binder cookie), so a cross-site
// request can't complete another browser's round trip and the CSRF check doesn't apply.
func navigational(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	switch p := r.URL.Path; p {
	case "/.well-known/kelso", "/.well-known/oauth-authorization-server", "/oauth2/authorize", "/oauth2/jwks",
		"/oauth/callback", "/auth/upstream/callback":
		return true
	default:
		return strings.HasPrefix(p, "/.well-known/oauth-protected-resource/")
	}
}

// oauthBackChannel reports a POST to the token or revocation endpoint without a cookie: a client's back-channel
// request (RFC 6749 §3.2, RFC 7009), authenticated by what it carries (a code with its PKCE verifier, a refresh
// token, a client assertion, a DPoP proof), never by ambient browser credentials, so the CSRF check's
// Kelso-Client header isn't required: a registered app's server doesn't send it (ADR-0031). When present it is
// accepted and logged. A request that carries a cookie still needs the header.
//
// A provider's deprovisioning event (POST /auth/upstream/events/{idp}, ADR-0027 §8) is a back-channel request too:
// the provider's server sends it, authenticated by its signature under the provider's events secret or keys.
func oauthBackChannel(r *http.Request) bool {
	if r.Method != http.MethodPost || len(r.Header.Values("Cookie")) > 0 {
		return false
	}
	return r.URL.Path == "/oauth2/token" || r.URL.Path == "/oauth2/revoke" ||
		strings.HasPrefix(r.URL.Path, upstream.EventsPath)
}

// logClient is the Kelso-Client value as logged: the first one, at most 32 bytes, with anything outside printable
// ASCII replaced.
func logClient(v []string) string {
	b := []byte(v[0])
	if len(b) > 32 {
		b = b[:32]
	}
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}

// ctxKey keys the request info in a context.
type ctxKey struct{}

// reqInfo is what handlers need from the HTTP request beyond the generated request objects.
type reqInfo struct {
	r          *http.Request
	body       []byte // the raw body as sent (step-up binding); nil for none
	clientAddr netip.Addr
	w          http.ResponseWriter
	header     http.Header // response headers handlers add (DPoP-Nonce, Set-Cookie)
	needNonce  bool        // a DPoP proof lacked the current server nonce (NonceSignal)
	// caller is the principal capture authenticated to read a long body: its proof is spent, so it isn't checked again.
	caller *core.Principal
	// What became of the request's access token: refused, or admitted as this principal. Neither without a token, or on
	// an operation that looks at none.
	tokenRefused bool
	byToken      *core.Principal
	// managing is the managing app whose token and proof were verified, admitted or not. It is no principal.
	managing *core.ManagingCaller
	// handed: the request's call went to the pipeline, or its Idempotency-Key to the store. Until then nothing was sent.
	handed bool
}

func info(ctx context.Context) *reqInfo {
	ri, _ := ctx.Value(ctxKey{}).(*reqInfo)
	if ri == nil {
		return &reqInfo{r: &http.Request{Header: http.Header{}}, header: http.Header{}}
	}
	return ri
}

// capture reads the body (bounded by Config.Bodies) so step-up can bind the exact bytes, resolves the client address
// and puts both in the context. A body longer than anyone may send is read on only for an authenticated caller.
func (s *Server) capture(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ri := &reqInfo{clientAddr: core.ClientAddr(r, s.cfg.TrustedProxies), w: w, header: w.Header()}
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, ri))
		ri.r = r
		if r.Body != nil && r.Body != http.NoBody && !streamedBody(r) {
			b, err := s.cfg.Bodies.ReadAll(r, func() error { return s.authenticateEarly(r, ri) })
			if err != nil {
				s.writeError(w, r, err)
				return
			}
			if len(b) > 0 {
				ri.body = b
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
		}
		next.ServeHTTP(w, r)
	})
}

// authenticateEarly authenticates the caller of a long body before the rest of it is read. Without a credential the
// body is simply too large, on a public route as on any other.
func (s *Server) authenticateEarly(r *http.Request, ri *reqInfo) error {
	if len(r.Header.Values("Authorization")) == 0 && len(r.Header.Values("Cookie")) == 0 {
		return reqbody.ErrTooLarge
	}
	p, err := s.authenticate(r.Context(), r)
	if err != nil {
		s.auditRefusal(r, nil, err)
		return err
	}
	ri.caller = &p
	return nil
}

// opAuth says how an operation authenticates.
type opAuth int

const (
	authRequired opAuth = iota
	authNone            // public: discovery, OAuth endpoints, sign-in and enrolment
	authOptional        // a session is used when present (OAuth authorize)
)

// authOf lists the operations that don't require a principal; everything else does.
var authOf = map[string]opAuth{
	"GetDiscovery": authNone, "GetAuthorizationServerMetadata": authNone, "GetProtectedResourceMetadata": authNone,
	"OauthCallback": authNone, "OauthDeviceAuthorization": authNone, "OauthJWKS": authNone, "OauthRevoke": authNone,
	"OauthToken": authNone, "EnrolOptions": authNone, "EnrolComplete": authNone, "SignInOptions": authNone,
	"SignIn": authNone, "OauthAuthorize": authOptional,
	"GetHealth": authNone, "GetReadiness": authNone, // Probes; they answer a status only
	"BindAgentKey":     authNone, // the agent has no key yet: a code of its person and a proof by the new one
	"ListCLIDownloads": authNone, // the public release binaries' names and checksums
	// An upstream sign-in starts without a session (linking and confirming use one); the callback is bound by its state
	// and binder cookie; an invite is looked up and accepted before sign-in (a passkey's assertion, a registration, or
	// an upstream link begun with the invite).
	"BeginUpstream": authOptional, "UpstreamCallback": authNone, "LookupInvite": authNone, "AcceptInvite": authNone,
	"InviteRegisterOptions": authNone, "InviteRegister": authNone,
	// ADR-0027 §8: a provider's deprovisioning event is authenticated by its own signature, not a session.
	"UpstreamEvent": authNone,
}

// scopeOf is the scopes an operation needs, beyond authentication (one of them), keyed by the generated handler's
// name: the x-kelso-scopes of the embedded OpenAPI document, which the CLI reads too (kelso login --admin asks for
// what its commands need). Every operation that needs a principal has it: an empty list leaves the check to its
// handler (the port checks who may see what), and a missing one stops New, so a forgotten list fails closed. The
// connection admin operations take either connection scope: admin:personal_connections (a member's) only for the
// caller's own personal connections, which the port checks (admin.Admin, sharedAdmin). Deciding a change set
// (confirm, deny, narrow, undo) and setup mode check in their handlers that the caller is the person with their
// own credentials (changesets.go, setupmode.go). A malformed document stops New, so the gateway doesn't start
// rather than leave an operation unchecked; a request that still meets the error is refused.
var scopeOf = sync.OnceValues(func() (map[string][]string, error) { return scopesOf(openapi.Spec) })

// scopesOf reads the x-kelso-scopes of spec, by handler name, the non-empty lists only. Every operation that needs
// a principal (not in authOf) must have one, and no other may.
func scopesOf(spec []byte) (map[string][]string, error) {
	ops, err := openapi.Operations(spec)
	if err != nil {
		return nil, fmt.Errorf("httpapi: %w", err)
	}
	out := map[string][]string{}
	for _, o := range ops {
		_, open := authOf[handlerName(o.ID)]
		switch {
		case !open && !o.HasScopes:
			return nil, fmt.Errorf("httpapi: openapi: %s %s (%s) needs a principal but has no x-kelso-scopes",
				o.Method, o.Route, o.ID)
		case open && o.HasScopes:
			return nil, fmt.Errorf("httpapi: openapi: %s %s (%s) needs no principal but has x-kelso-scopes",
				o.Method, o.Route, o.ID)
		}
		if len(o.Scopes) > 0 {
			out[handlerName(o.ID)] = o.Scopes
		}
	}
	return out, nil
}

// handlerName is the generated handler's name of an operationId (oapi-codegen capitalises it).
func handlerName(operationID string) string {
	if operationID == "" {
		return ""
	}
	return strings.ToUpper(operationID[:1]) + operationID[1:]
}

// proposeReadable are the operations a token with admin:propose alone may also call: reads of what a change set is
// built on (the active policy and its versions, the policy check, coverage and draft rule, the permission settings
// and their preview, the workspace settings and the broker groups). None of them changes anything.
var proposeReadable = map[string]bool{
	"ListPolicyVersions": true, "GetActivePolicy": true, "GetPolicyVersion": true, "CheckPolicy": true,
	"PolicyCoverage": true, "DraftPolicyRule": true, "GetPermissions": true, "PreviewPermissions": true,
	"GetWorkspaceSettings": true, "ListBrokerGroups": true,
}

// authMiddleware authenticates every operation that needs it (step 1) and checks its workspace class and its scope.
func (s *Server) authMiddleware(f gen.StrictHandlerFunc, op string) gen.StrictHandlerFunc {
	f = changesByID(f)
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
		switch authOf[op] {
		case authNone:
			return f(ctx, w, r, req)
		case authOptional:
			// A caller of another workspace counts as none, like any session that isn't valid here.
			if p, err := s.authenticate(ctx, r); err == nil && s.admitWorkspace(op, p) == nil {
				if err := s.checkWorkspace(ctx, r, p); err != nil {
					s.auditRefusal(r, &p, err)
					return nil, err
				}
				ctx = s.asCaller(ctx, p)
			}
			return f(ctx, w, r, req)
		}
		opScopes, err := scopeOf()
		if err != nil {
			return nil, err
		}
		// A request the gateway replays for a change set runs as the person who confirmed it (changesets.go).
		if el, ok := elevatedFrom(ctx); ok {
			if err := s.admitWorkspace(op, el.p); err != nil {
				return nil, err
			}
			if scopes, ok := opScopes[op]; ok && !hasAny(el.p, scopes) {
				return nil, kelso.New(problem.InsufficientScope, scopes[0])
			}
			return f(s.asCaller(ctx, el.p), w, r, req)
		}
		if token, ok := s.managingToken(ctx, r); ok && forManagingApps(opScopes[op]) {
			if ctx, err = s.asManagingApp(ctx, r, token); err != nil {
				return nil, err
			}
			return f(ctx, w, r, req)
		}
		p, err := s.authenticate(ctx, r)
		if err != nil {
			s.auditRefusal(r, nil, err)
			return nil, err
		}
		if err := s.admitWorkspace(op, p); err != nil {
			ri := info(ctx)
			ri.tokenRefused = ri.byToken != nil // the answer is the one an unknown token gets
			s.auditRefusal(r, &p, err)
			return nil, err
		}
		if err := s.checkWorkspace(ctx, r, p); err != nil {
			s.auditRefusal(r, &p, err)
			return nil, err
		}
		f := s.counted(f, op, p)
		if scopes, ok := opScopes[op]; ok && !hasAny(p, scopes) {
			if proposeReadable[op] && p.HasScope(core.ScopeAdminPropose) {
				return f(s.asCaller(ctx, p), w, r, req)
			}
			// The agent of an open setup mode, on an allowlisted route, runs as the person who opened it, with the
			// scopes the opener holds now (never more than when it opened).
			if m, err := s.setupElevation(ctx, r, p); err != nil {
				return nil, err
			} else if m != nil {
				if !hasAny(m.AsOpener(s.cfg.Workspace), scopes) {
					err := kelso.New(problem.InsufficientScope, scopes[0])
					s.auditRefusal(r, &p, err)
					return nil, err
				}
				if changeset.Readable(r.Pattern) {
					return s.readInSetupMode(ctx, m, p, w, r, req, f)
				}
				return s.runInSetupMode(ctx, m, p, w, r, req, f)
			}
			err := core.MissingScope(p, scopes[0])
			s.auditRefusal(r, &p, err)
			return nil, err
		}
		return f(s.asCaller(ctx, p), w, r, req)
	}
}

// asCaller is ctx for a request that runs as p. Somebody who may not read the policy learns the names of the connections
// they may see and of no other, whichever answer names one.
func (s *Server) asCaller(ctx context.Context, p core.Principal) context.Context {
	var known func(context.Context, core.ConnectionID) bool
	if !p.HasScope(core.ScopeAdminPolicy) && !p.HasScope(core.ScopeAdminPropose) {
		known = func(ctx context.Context, id core.ConnectionID) bool {
			c, err := s.cfg.Catalog.Connection(ctx, p, string(id))
			return err == nil && c.ID == id
		}
	}
	return core.WithKnownConnections(core.WithPrincipal(ctx, p), known)
}

// counted tells Config.Used of a request of p that counts as use, once f has answered it. In setup mode that is the agent
// that asked, not the person it runs as.
func (s *Server) counted(f gen.StrictHandlerFunc, op string, p core.Principal) gen.StrictHandlerFunc {
	kind := accessuse.Routes[op]
	if s.cfg.Used == nil || kind == accessuse.Never {
		return f
	}
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
		ctx, told := accessuse.With(ctx)
		res, err := f(ctx, w, r, req)
		if err == nil && (kind == accessuse.Answered || told()) {
			s.cfg.Used(ctx, p)
		}
		return res, err
	}
}

func hasAny(p core.Principal, scopes []string) bool {
	for _, sc := range scopes {
		if p.HasScope(sc) {
			return true
		}
	}
	return false
}

// authenticate is step 1. A token request is verified here, with the client address from the connection (or a
// trusted proxy) and the resource of the path; a cookie request goes to the Authenticator (web sessions). The caller may be
// of another workspace: admitWorkspace says which operations it reaches.
func (s *Server) authenticate(ctx context.Context, r *http.Request) (core.Principal, error) {
	p, err := s.verifyCaller(ctx, r)
	if len(r.Header.Values("Authorization")) > 0 {
		ri := info(ctx)
		if ri.tokenRefused = problem.TokenRefused(kelso.CodeOf(err)); err == nil {
			ri.byToken = &p
		}
	}
	if err == nil {
		reqbody.Authenticated(ctx)
	}
	return p, err
}

func (s *Server) verifyCaller(ctx context.Context, r *http.Request) (core.Principal, error) {
	if p := info(ctx).caller; p != nil {
		return *p, nil
	}
	if len(r.Header.Values("Authorization")) == 0 {
		return s.cfg.Authenticator.Authenticate(ctx, r)
	}
	if req, ok := s.managingToken(ctx, r); ok { // on a route that isn't for it
		if _, err := s.verifyManaging(ctx, req); err != nil {
			return core.Principal{}, err
		}
		return core.Principal{}, kelso.New(problem.InsufficientScope, "")
	}
	req, err := s.accessRequest(ctx, r)
	if err != nil {
		return core.Principal{}, err
	}
	return s.cfg.Tokens.VerifyAccess(ctx, req)
}

// accessRequest is what the request says of its access token. Nothing of it is verified.
func (s *Server) accessRequest(ctx context.Context, r *http.Request) (core.AccessRequest, error) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || len(r.Header.Values("DPoP")) > 1 {
		return core.AccessRequest{}, kelso.New(problem.Unauthenticated, "")
	}
	scheme, token, ok := strings.Cut(auth[0], " ")
	token = strings.TrimSpace(token)
	switch {
	case !ok || token == "":
		return core.AccessRequest{}, kelso.New(problem.Unauthenticated, "")
	case strings.EqualFold(scheme, "DPoP"):
		scheme = "DPoP"
	case strings.EqualFold(scheme, "Bearer"):
		scheme = "Bearer"
	default:
		return core.AccessRequest{}, kelso.New(problem.Unauthenticated, "")
	}
	resource := "/v1"
	if p := r.URL.Path; p == "/mcp" || strings.HasPrefix(p, "/mcp/") {
		resource = "/mcp"
	}
	return core.AccessRequest{Token: token, Scheme: scheme, DPoP: r.Header.Get("DPoP"),
		Method: r.Method, URL: s.cfg.PublicOrigin + r.URL.EscapedPath(), Resource: resource,
		ClientAddr: info(ctx).clientAddr}, nil
}

// principal returns the authenticated principal of a request.
func principal(ctx context.Context) (core.Principal, error) {
	p, ok := core.PrincipalFrom(ctx)
	if !ok {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	return p, nil
}

// clientInfo is what the passkey service needs about the request.
func clientInfo(ctx context.Context) core.ClientInfo {
	ri := info(ctx)
	ci := core.ClientInfo{UserAgent: ri.r.UserAgent(), Origin: ri.r.Header.Get("Origin"), DPoP: ri.r.Header.Get("DPoP")}
	if ri.clientAddr.IsValid() {
		ci.RemoteAddr = ri.clientAddr.String()
	}
	return ci
}

func (s *Server) now() time.Time { return s.cfg.Clock.Now() }
