package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/ratelimit"
	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// Revision is the MCP revision this endpoint implements; /.well-known/kelso announces the same value.
const Revision = "2026-07-28"

// legacyRevision is the previous revision, answered statelessly for clients that still run the initialize handshake.
const legacyRevision = "2025-11-25"

// olderRevision is the revision before it, answered the same way: a client that asks for it gets it back (MCP version
// negotiation). It has everything the legacy surface uses: structured content, resource links and the protocol version
// header.
const olderRevision = "2025-06-18"

// Path is where the endpoint is mounted.
const Path = "/mcp"

// Limits.
const (
	// DefaultToolLimit is the most tools a tool list holds (24 The shape: never more than 40); a catalog whose tools
	// don't fit it, or the budget, is served in discovery mode.
	DefaultToolLimit = 40
	// MaxWait bounds kelso_approval_wait, as the REST long poll.
	MaxWait = 60 * time.Second
	// DefaultListenPoll is how often a subscriptions/listen stream re-reads the catalog (besides every CatalogChanged).
	DefaultListenPoll = 30 * time.Second
	// MaxListenPoll bounds Config.ListenPoll.
	MaxListenPoll = 30 * time.Second
	// MaxListen ends a subscriptions/listen stream whose access token didn't expire before.
	MaxListen = 10 * time.Minute
	// listenGrace is how long an ended stream may take to send its closing answer.
	listenGrace = 5 * time.Second
	// DefaultMaxWaits is how many kelso_approval_wait calls one principal may have open at once.
	DefaultMaxWaits = 8
	// DefaultMaxListens is how many subscriptions/listen streams one principal may hold open at once.
	DefaultMaxListens = 4
)

// Caller runs one op call through the pipeline. *pipeline.Pipeline implements it.
type Caller interface {
	Call(ctx context.Context, req pipeline.CallRequest) (pipeline.CallResponse, error)
	CallRaw(ctx context.Context, req pipeline.RawCallRequest) (pipeline.CallResponse, error) // raw.go
}

// NonceSource issues the current DPoP server nonce. core.AuthorizationServer implements it.
type NonceSource interface {
	DPoPNonce(ctx context.Context, wsp core.WorkspaceID) (string, error)
}

// ContentReleaser asks for the release of a withheld value (08 Withheld-content release and detokenisation); the
// release is an approval.
type ContentReleaser func(ctx context.Context, p core.Principal, id core.WithheldID) (core.Approval, error)

// RateLimit is a token bucket per client address: Burst at once, one more every Every.
type RateLimit = ratelimit.Limit

// DefaultRefusalLimit bounds the audit entries of refusals at the boundary per client address, so unauthenticated
// traffic can't flood the audit log.
var DefaultRefusalLimit = RateLimit{Burst: 20, Every: 3 * time.Second}

// refusalCeiling bounds the audit entries of refusals at the boundary over all client addresses together, so
// rotating addresses doesn't buy an unlimited stream of audit writes.
var refusalCeiling = RateLimit{Burst: 100, Every: 100 * time.Millisecond}

// DefaultRequestLimit bounds the authenticated requests of one principal (the chain's leaf): every request builds
// the principal's tool set from the catalog.
var DefaultRequestLimit = RateLimit{Burst: 120, Every: 100 * time.Millisecond}

// Config wires the endpoint. Workspace, PublicOrigin, Tokens, Catalog, Pipeline, Approvals and Accounts are
// required.
type Config struct {
	Workspace    core.WorkspaceID // the gateway's one workspace
	PublicOrigin string           // https://gateway.example: the DPoP htu, the token audience and the metadata URL
	Tokens       core.TokenService
	Nonces       NonceSource // optional: without it, a use_dpop_nonce answer carries no DPoP-Nonce header
	Catalog      core.Catalog
	Pipeline     Caller
	Approvals    core.ApprovalService
	// Access follows the caller of a subscriptions/listen stream, which ends with its access; nil refuses the stream.
	Access core.AccessWatcher
	// Used is told when a file or the result of an approved call was handed out (05 Whose use it is). A call itself counts in
	// the pipeline. Optional.
	Used func(ctx context.Context, p core.Principal)
	// OwnAccess says when the caller's own access ends, nil when it has none (core.DeviceAdmin). Optional.
	OwnAccess func(ctx context.Context, p core.Principal) (*core.AccessEnd, error)
	// Accounts chooses a call's account by the rules of 24; *routing.Accounts.
	Accounts AccountChooser
	// Identities reads the account at the service of each connection, shown next to account references; optional.
	Identities routing.Identities
	Results    pipeline.ResultStore // optional: kelso_approval_wait returns no op result without it
	Sessions   core.TokenAdmin      // optional: kelso_session_info reports no session without it
	// ContentRelease is optional: without it kelso_content_release answers that release isn't available.
	ContentRelease ContentReleaser
	// Files is optional: with it download results carry a kelso-file: resource_link (or an inline image) and
	// resources/read answers it (files.go); without it the server declares no resources.
	Files FileReader
	// TrustedProxies are the peers whose X-Forwarded-For is believed for the client address.
	TrustedProxies []netip.Prefix
	// Refusals appends the audit entry of a request refused at the boundary; optional.
	Refusals     func(ctx context.Context, e core.AuditEntry) error
	RefusalLimit RateLimit // zero: DefaultRefusalLimit
	RequestLimit RateLimit // zero: DefaultRequestLimit
	MaxWaits     int       // zero: DefaultMaxWaits
	MaxListens   int       // zero: DefaultMaxListens
	// VendorMCP reports whether a service (connector id) has a vendor MCP server (2r, vendor.go); nil offers no
	// vendor tools.
	VendorMCP  func(service string) bool
	ToolLimit  int           // the most tools a list holds; zero: DefaultToolLimit
	Budget     int           // the tool list's budget in estimated tokens without one in the view; zero: DefaultBudget
	ListenPoll time.Duration // zero: DefaultListenPoll; at most MaxListenPoll
	Version    string        // the gateway version, in serverInfo
	// Bodies bounds the request bodies (one JSON-RPC message with a tool's arguments); nil uses reqbody's defaults.
	Bodies *reqbody.Guard
	// MaxResponse is the gateway's response size (tunnelhub.Config.MaxResponse; zero: tunnelwire.DefaultMaxResponse),
	// named on every response in the tunnelwire.Header so a client bounds what it reads by it.
	MaxResponse uint64
	Clock       core.Clock
	Log         *slog.Logger
}

// Server is the /mcp endpoint. It is safe for concurrent use.
type Server struct {
	cfg      Config
	origin   string
	metadata string // the RFC 9728 metadata URL of the /mcp resource
	sdk      http.Handler
	scopes   string // the scopes this surface serves, as a challenge's scope attribute

	refusals    *ratelimit.Limiter[refusalKey]
	refusalAll  *ratelimit.Limiter[struct{}]
	requests    *ratelimit.Limiter[core.PrincipalID]
	waits       *ratelimit.Gauge[core.PrincipalID]
	maxListen   time.Duration // MaxListen, but in a test
	listens     *ratelimit.Gauge[core.PrincipalID]
	listening   atomic.Int64 // listen streams acknowledged and watching (tests wait for it)
	listenRead  func()       // tests: runs after a listen stream's session read the catalog, before its ack
	installStep func()       // tests: runs before each change a refresh makes to a session's tools

	ends endLooks

	mu      sync.Mutex
	changed chan struct{} // closed and replaced by CatalogChanged
}

// New returns a Server.
func New(cfg Config) (*Server, error) {
	switch {
	case cfg.Workspace == "":
		return nil, errors.New("mcpserver: Workspace is required")
	case cfg.Tokens == nil || cfg.Catalog == nil || cfg.Pipeline == nil || cfg.Approvals == nil || cfg.Accounts == nil:
		return nil, errors.New("mcpserver: Tokens, Catalog, Pipeline, Approvals and Accounts are required")
	}
	if cfg.Bodies == nil {
		var err error
		if cfg.Bodies, err = reqbody.New(reqbody.Limits{}, cfg.Log); err != nil {
			return nil, err
		}
	}
	if cfg.MaxResponse == 0 {
		cfg.MaxResponse = tunnelwire.DefaultMaxResponse
	}
	origin := strings.TrimSuffix(cfg.PublicOrigin, "/")
	if !validOrigin(origin) {
		return nil, errors.New("mcpserver: PublicOrigin must be an http(s) origin without a path")
	}
	if cfg.Clock == nil {
		cfg.Clock = core.SystemClock{}
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	if cfg.ToolLimit <= 0 {
		cfg.ToolLimit = DefaultToolLimit
	}
	if cfg.Budget <= 0 {
		cfg.Budget = DefaultBudget
	}
	if cfg.ListenPoll <= 0 {
		cfg.ListenPoll = DefaultListenPoll
	}
	cfg.ListenPoll = min(cfg.ListenPoll, MaxListenPoll)
	if cfg.RefusalLimit.Burst <= 0 {
		cfg.RefusalLimit = DefaultRefusalLimit
	}
	if cfg.RequestLimit.Burst <= 0 {
		cfg.RequestLimit = DefaultRequestLimit
	}
	if cfg.MaxWaits <= 0 {
		cfg.MaxWaits = DefaultMaxWaits
	}
	if cfg.MaxListens <= 0 {
		cfg.MaxListens = DefaultMaxListens
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	scopes := []string{core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeApprovalsWait}
	if cfg.ContentRelease != nil {
		scopes = append(scopes, core.ScopeContentRelease)
	}
	s := &Server{cfg: cfg, origin: origin, metadata: origin + "/.well-known/oauth-protected-resource" + Path,
		scopes: strings.Join(scopes, " "), refusals: ratelimit.New[refusalKey](cfg.RefusalLimit),
		refusalAll: ratelimit.New[struct{}](refusalCeiling), requests: ratelimit.New[core.PrincipalID](cfg.RequestLimit),
		maxListen: MaxListen, waits: ratelimit.NewGauge[core.PrincipalID](cfg.MaxWaits), listens: ratelimit.NewGauge[core.PrincipalID](cfg.MaxListens),
		changed: make(chan struct{})}
	s.sdk = mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		if sess, ok := r.Context().Value(sessionKey{}).(*session); ok {
			return sess.srv
		}
		return nil // answered 400 by the SDK; unreachable through Handler
	}, &mcp.StreamableHTTPOptions{
		Stateless:    true,
		JSONResponse: true, // subscriptions/listen still streams (SSE)
		// The boundary authenticates every request with a token in a header and checks Origin itself; the SDK's
		// Host check would refuse a gateway behind a proxy on loopback.
		DisableLocalhostProtection: true,
		MaxRequestBodyBytes:        cfg.Bodies.Max(),
		// A tool call ends with its HTTP request, as a REST call does (2026-07-28: the POST is the whole request).
		PropagateRequestCancellation: true,
		Logger:                       cfg.Log,
	})
	return s, nil
}

func validOrigin(o string) bool {
	scheme, rest, ok := strings.Cut(o, "://")
	if !ok || (scheme != "https" && scheme != "http") || rest == "" {
		return false
	}
	return !strings.ContainsAny(rest, "/?#@ ")
}

// CatalogChanged tells open subscriptions/listen streams to re-read their principal's catalog now (a connection,
// ceiling or broker change). It never blocks.
func (s *Server) CatalogChanged() {
	s.mu.Lock()
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

func (s *Server) changes() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.changed
}

// Handler returns the endpoint; mount it at Path.
func (s *Server) Handler() http.Handler { return s.cfg.Bodies.Handler(http.HandlerFunc(s.serve)) }

// mcpScopes are the scopes this surface serves; a token without any of them is refused at the boundary.
var mcpScopes = core.MCPScopes

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	held, end := core.HoldAnswers(audit.OneLimit(r.Context()), core.MCPCopies)
	defer end()
	r = r.WithContext(held)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set(tunnelwire.Header, strconv.FormatUint(s.cfg.MaxResponse, 10))
	addr := core.ClientAddr(r, s.cfg.TrustedProxies)
	if r.URL.Path != Path {
		s.writeProblem(w, r, kelso.New(problem.NotFound, ""))
		return
	}
	if o := r.Header.Get("Origin"); o != "" && o != s.origin {
		err := kelso.New(problem.InvalidInput, "origin")
		s.auditRefusal(r, addr, nil, err)
		s.writeProblem(w, r, err)
		return
	}
	p, err := s.authenticate(r, addr)
	if err != nil {
		s.auditRefusal(r, addr, nil, err)
		s.writeProblem(w, r, err)
		return
	}
	reqbody.Authenticated(r.Context())
	if ok, wait := s.requests.Allow(p.ID, s.cfg.Clock.Now()); !ok {
		err := &kelso.Error{Code: problem.RateLimited, Detail: "requests", RetryAfter: wait}
		s.auditRefusal(r, addr, &p, err)
		s.writeProblem(w, r, err)
		return
	}
	if !hasAny(p, mcpScopes) {
		s.refuseScope(w, r, addr, p, core.ScopeOpsRead)
		return
	}
	if r.Method != http.MethodPost {
		// Stateless: no standalone stream and no session to delete (RFC 9110 §15.5.6: 405 names what is allowed).
		w.Header().Set("Allow", http.MethodPost)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusMethodNotAllowed)
		_, _ = io.WriteString(w, "method not allowed\n")
		return
	}
	body, err := s.cfg.Bodies.ReadAll(r, nil)
	if err != nil {
		s.writeProblem(w, r, err)
		return
	}
	msg, err := peek(body)
	if err != nil {
		s.writeProblem(w, r, err)
		return
	}
	if s.undeclared(msg.method) {
		if id, ok := undeclaredRequest(r, body); ok {
			writeMethodNotFound(w, msg.method, id, r.Header.Get("Mcp-Protocol-Version") == Revision)
			return
		}
	}
	// A listen stream takes the change signal before its session reads the catalog, so a change while it is read
	// (or before the stream is acknowledged) wakes the stream's first refresh instead of being lost.
	listen := msg.method == methodSubscriptionsListen
	var changed <-chan struct{}
	if listen {
		changed = s.changes()
	}
	sess, err := s.newSession(r.Context(), p, msg.method, r.Header.Get("Mcp-Protocol-Version") == Revision)
	if err != nil {
		s.writeProblem(w, r, err)
		return
	}
	if listen && s.listenRead != nil {
		s.listenRead()
	}
	if msg.method == "tools/call" {
		if need := sess.scopeFor(msg.tool); need != "" {
			s.refuseScope(w, r, addr, p, need)
			return
		}
	}
	ctx := context.WithValue(r.Context(), sessionKey{}, sess)
	if listen {
		release, ok := s.listens.Acquire(p.ID)
		if !ok {
			err := kelso.New(problem.RateLimited, "too many open listen streams")
			s.auditRefusal(r, addr, &p, err)
			s.writeProblem(w, r, err)
			return
		}
		defer release()
		var stop func()
		if ctx, stop, err = sess.listen(ctx, changed); err != nil {
			s.writeProblem(w, r, err)
			return
		}
		defer stop()
	}
	sess.req = ctx
	r = r.WithContext(ctx)
	r.Body = io.NopCloser(bytes.NewReader(body))
	s.sdk.ServeHTTP(w, r)
}

// undeclared are the methods of the capabilities this surface doesn't declare (only tools): prompts, resources and
// completion. The protocol layer would answer them with empty lists, but a server must answer a method of an
// undeclared capability with method-not-found (MCP 2026-07-28, SEP-2575; the official conformance suite's
// server-stateless scenario checks it); kelso answers them so at both revisions. logging/setLevel is left to the
// protocol layer: the pinned revision removed it (method-not-found there), and at the previous one it is a harmless
// no-op that sets no log level.
var undeclared = map[string]bool{
	"prompts/list": true, "prompts/get": true,
	"resources/list": true, "resources/read": true, "resources/templates/list": true,
	"resources/subscribe": true, "resources/unsubscribe": true,
	"completion/complete": true,
}

// undeclared reports whether method belongs to a capability this server doesn't declare. With Files the resources
// capability is declared without subscribe: resources/list, resources/templates/list and resources/read reach the
// protocol layer (resources.go); resources/subscribe and unsubscribe stay undeclared.
func (s *Server) undeclared(method string) bool {
	if s.cfg.Files != nil {
		switch method {
		case "resources/list", "resources/read", "resources/templates/list":
			return false
		}
	}
	return undeclared[method]
}

// undeclaredRequest returns the id of a request for an undeclared method when the request is otherwise one the
// protocol layer would dispatch: "jsonrpc":"2.0", a string or number id, and a protocol version header kelso serves
// (or none, a client of a revision before the header). Anything else, including a notification, is left to the
// protocol layer, which refuses a malformed message or an unsupported version with 400 before any method runs, so
// the refusal is the same for every method.
func undeclaredRequest(r *http.Request, body []byte) (json.RawMessage, bool) {
	switch r.Header.Get("Mcp-Protocol-Version") {
	case Revision, legacyRevision, olderRevision, "":
	default:
		return nil, false
	}
	m, err := object(bytes.TrimSpace(body))
	if err != nil {
		return nil, false
	}
	var version string
	if json.Unmarshal(m["jsonrpc"], &version) != nil || version != "2.0" {
		return nil, false
	}
	var v any
	if json.Unmarshal(m["id"], &v) != nil {
		return nil, false
	}
	switch v.(type) {
	case string, float64:
		return m["id"], true
	}
	return nil, false
}

// writeMethodNotFound answers a request with the JSON-RPC method-not-found error, with HTTP 404 at the pinned
// revision (SEP-2575) and 200 at the previous one, as the protocol layer answers an unknown method.
func writeMethodNotFound(w http.ResponseWriter, method string, id json.RawMessage, pinned bool) {
	b, err := json.Marshal(struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Error   struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{JSONRPC: "2.0", ID: id, Error: struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	}{-32601, "method not found: " + strconv.Quote(method)}})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	status := http.StatusOK
	if pinned {
		status = http.StatusNotFound
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

// peeked is what the boundary reads of a message before the protocol layer does.
type peeked struct {
	method string
	tool   string // params.name of a tools/call
}

// errMessage refuses a body the boundary can't read as exactly one JSON-RPC message.
var errMessage = kelso.New(problem.InvalidInput, "the body must be one JSON-RPC message (a JSON object)")

// peek reads the method and, for tools/call, the tool name, the way the protocol layer will: keys match exactly. It
// fails closed: a body that isn't exactly one JSON object (trailing data, a batch, not JSON) or that repeats the
// method, params or name key is refused, so the scope check at the boundary always looks at the tool that would run.
func peek(body []byte) (peeked, error) {
	b := bytes.TrimSpace(body)
	if len(b) > 0 && b[0] == '[' {
		return peeked{}, kelso.New(problem.InvalidInput, "JSON-RPC batches are not supported")
	}
	m, err := object(b)
	if err != nil {
		return peeked{}, errMessage
	}
	var out peeked
	if raw, ok := m["method"]; ok && json.Unmarshal(raw, &out.method) != nil {
		return peeked{}, errMessage
	}
	if out.method == "tools/call" {
		params, err := object(m["params"])
		if err != nil {
			return peeked{}, errMessage
		}
		if raw, ok := params["name"]; ok && json.Unmarshal(raw, &out.tool) != nil {
			return peeked{}, errMessage
		}
	}
	return out, nil
}

// object decodes exactly one JSON object whose keys are unique, with nothing after it.
func object(b []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, errMessage
	}
	m := map[string]json.RawMessage{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, errMessage
		}
		k, _ := t.(string)
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, errMessage
		}
		if _, dup := m[k]; dup {
			return nil, errMessage
		}
		m[k] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, errMessage
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return nil, errMessage
	}
	return m, nil
}

// authenticate verifies the access token for the /mcp resource. Only the Authorization header authenticates here.
func (s *Server) authenticate(r *http.Request, addr netip.Addr) (core.Principal, error) {
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || len(r.Header.Values("DPoP")) > 1 {
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	scheme, token, ok := strings.Cut(auth[0], " ")
	token = strings.TrimSpace(token)
	switch {
	case !ok || token == "":
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	case strings.EqualFold(scheme, "DPoP"):
		scheme = "DPoP"
	case strings.EqualFold(scheme, "Bearer"):
		scheme = "Bearer"
	default:
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	}
	p, err := s.cfg.Tokens.VerifyAccess(r.Context(), core.AccessRequest{Token: token, Scheme: scheme,
		DPoP: r.Header.Get("DPoP"), Method: r.Method, URL: s.origin + Path, Resource: Path, ClientAddr: addr})
	if err != nil {
		var ke *kelso.Error
		if !errors.As(err, &ke) {
			return core.Principal{}, kelso.Wrap(problem.Internal, err, "")
		}
		return core.Principal{}, err
	}
	switch {
	case p.Workspace != s.cfg.Workspace || p.ID == "":
		return core.Principal{}, kelso.New(problem.Unauthenticated, "")
	case !p.DPoP && p.Level != core.LevelStandard:
		// 05 DPoP: bearer tokens exist only for clients that can't do DPoP and are capped at standard.
		return core.Principal{}, kelso.New(problem.Unauthenticated, "a token above standard must be DPoP-bound")
	}
	return p, nil
}

func hasAny(p core.Principal, scopes []string) bool {
	for _, sc := range scopes {
		if p.HasScope(sc) {
			return true
		}
	}
	return false
}

// refuseScope answers 403 insufficient_scope (RFC 6750 §3.1, the MCP step-up flow). The problem names the scope
// that is missing; the challenge's scope attribute names it together with the surface's scopes the token already
// holds, so a client that re-authorizes for exactly that set loses nothing it could do before.
// There is no challenge where the ceiling of a managing app leaves the scope out: asking for it wouldn't help.
func (s *Server) refuseScope(w http.ResponseWriter, r *http.Request, addr netip.Addr, p core.Principal, need string) {
	err := core.MissingScope(p, need)
	s.auditRefusal(r, addr, &p, err)
	var ask []string
	for _, sc := range mcpScopes {
		if sc == need || p.HasScope(sc) {
			ask = append(ask, sc)
		}
	}
	s.writeChallenge(w, r, err, strings.Join(ask, " "))
}

// writeProblem writes err as an RFC 9457 problem with the challenges RFC 6750, RFC 9449 and RFC 9728 ask for.
func (s *Server) writeProblem(w http.ResponseWriter, r *http.Request, err error) {
	s.writeChallenge(w, r, err, "")
}

// writeChallenge is writeProblem with the scope attribute of an insufficient_scope challenge.
func (s *Server) writeChallenge(w http.ResponseWriter, r *http.Request, err error, scope string) {
	pr := problemOf(err)
	if pr.Code == string(problem.Internal) {
		s.cfg.Log.ErrorContext(r.Context(), "mcp internal error", "method", r.Method, "err", err)
	}
	h := w.Header()
	h.Set("Content-Type", "application/problem+json")
	h.Set("Cache-Control", "no-store")
	if pr.RetryAfter != nil {
		h.Set("Retry-After", strconv.Itoa(*pr.RetryAfter))
	}
	meta := `resource_metadata="` + s.metadata + `"`
	switch problem.Code(pr.Code) {
	case problem.Unauthenticated, problem.AuthorizationInactive, problem.AuthorizationExpired:
		// The scope attribute is what to ask for (MCP authorization, scope selection): this surface's scopes, not
		// every scope the authorization server knows.
		attrs := `scope="` + s.scopes + `", ` + meta
		bearer := `Bearer ` + attrs
		if len(r.Header.Values("Authorization")) > 0 {
			bearer = `Bearer error="invalid_token", ` + attrs
		}
		h.Add("WWW-Authenticate", bearer)
		h.Add("WWW-Authenticate", `DPoP algs="ES256 EdDSA", `+attrs)
	case problem.InvalidDPoP:
		if pr.Detail != nil && *pr.Detail == "use_dpop_nonce" {
			if s.cfg.Nonces != nil {
				if nonce, nerr := s.cfg.Nonces.DPoPNonce(r.Context(), core.NonceWorkspace(err, s.cfg.Workspace)); nerr == nil && nonce != "" {
					h.Set("DPoP-Nonce", nonce)
				}
			}
			h.Add("WWW-Authenticate", `DPoP error="use_dpop_nonce", algs="ES256 EdDSA", `+meta)
		} else {
			h.Add("WWW-Authenticate", `DPoP error="invalid_dpop_proof", algs="ES256 EdDSA", `+meta)
		}
	case problem.InsufficientScope:
		if scope == "" && pr.Detail != nil {
			scope = *pr.Detail
		}
		attrs := `error="insufficient_scope", scope="` + scope + `", ` + meta
		h.Add("WWW-Authenticate", `Bearer `+attrs)
		h.Add("WWW-Authenticate", `DPoP `+attrs+`, algs="ES256 EdDSA"`)
	}
	w.WriteHeader(pr.Status)
	_ = json.NewEncoder(w).Encode(pr)
}

// EventRequestRefused is the audit event of a request refused at the boundary (the REST API's event name).
const EventRequestRefused = "request.refused"

// refusalKey is whose budget a refusal's audit entry takes from: the client address of a request without a caller, and
// the caller (the user and the app, whichever agent asked) of an authenticated one, whose refusals then don't hide those
// of others behind the same address.
type refusalKey struct {
	addr netip.Addr
	root core.PrincipalID
	app  string
}

// auditRefusal appends the audit entry of a refusal at the boundary, at most RefusalLimit per refusalKey.
func (s *Server) auditRefusal(r *http.Request, addr netip.Addr, p *core.Principal, err error) {
	if s.cfg.Refusals == nil {
		return
	}
	now := s.cfg.Clock.Now()
	k := refusalKey{addr: core.AddrGroup(addr)}
	if p != nil {
		k = refusalKey{root: p.Root(), app: p.App}
	}
	if ok, _ := s.refusals.Allow(k, now); !ok {
		return
	}
	if ok, _ := s.refusalAll.Allow(struct{}{}, now); !ok {
		return
	}
	code := kelso.CodeOf(err)
	kind := core.AuditRefusal
	switch code {
	case problem.Unauthenticated, problem.InvalidDPoP, problem.AuthorizationInactive, problem.AuthorizationExpired:
		kind = core.AuditAuth
	}
	f := map[string]any{"refusal": map[string]any{"code": string(code), "step": "authenticate"}, "method": r.Method,
		"path": Path, "surface": "mcp"}
	if addr.IsValid() {
		f["client_addr"] = addr.String()
	}
	if p != nil {
		f["principal"] = string(p.ID)
		f["chain"] = map[string]any{"root": string(p.Root()), "leaf": string(p.Chain.Leaf())}
		audit.AddAccess(f, p.Access)
		if p.Session != "" {
			f["session"] = string(p.Session)
		}
	}
	e := core.AuditEntry{Workspace: s.cfg.Workspace, Kind: kind, Event: EventRequestRefused, Time: s.cfg.Clock.Now(), Fields: f}
	if aerr := audit.Refused(r.Context(), s.cfg.Workspace, kind, func(ctx context.Context) error {
		return s.cfg.Refusals(ctx, e)
	}); aerr != nil {
		s.cfg.Log.ErrorContext(r.Context(), "audit refusal", "err", aerr)
	}
}

// sessionKey carries the per-request session to the protocol layer's server lookup.
type sessionKey struct{}
