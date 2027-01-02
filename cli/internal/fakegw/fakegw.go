// Package fakegw is an in-process fake kelso gateway for the CLI's tests, built on the strict server interfaces
// generated from the OpenAPI document (gen). It serves TLS on loopback and checks every DPoP proof with the
// independent reference checker (dpopcheck): at the token endpoint, on /v1 and on /mcp. Tokens it issues are canary
// values, so tests can assert that no token reaches the CLI's output.
//
// Operations the tests don't use are not implemented: the embedded nil interface makes them fail loudly.
package fakegw

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/internal/dpopcheck"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/oauthscope"
	kelso "viakelso.com/kelso/sdk/go"
)

// Gateway is the fake. Fields may be set before the first request.
type Gateway struct {
	// MeUnavailable simulates a failed session read after a grant was collected.
	MeUnavailable atomic.Bool

	gen.StrictServerInterface // nil: unimplemented operations fail

	T       testing.TB
	Server  *httptest.Server
	Checker *dpopcheck.Checker
	Now     func() time.Time

	// Browser is its browser session (browser_sessions.go).
	PersonSignIns map[string]gen.BrowserPersonSession
	// PersonSignInKeeps says that the running sign-in kept what was there.
	PersonSignInKeeps bool
	Profiles          []gen.BrowserProfile
	ProfileWorkers    []gen.BrowserProfileWorker
	Browser           Browser
	// BrowserHostConnection reports accepted worker connections in machine-backed CLI tests.
	BrowserHostConnection  func(id string) int64
	BrowserHostSignIns     func(id string) int64
	OmitBrowserHostSignIns bool

	// Staged are the files CreateStage received (stages.go).
	Staged []StagedFile

	// Raw are the raw requests CallHTTP and CallGraphQL received (raw.go).
	Raw []RawCall

	// MCPToolLists are the vendor MCP tool lists by connection id, and MCPCalls the tool calls received (2r,
	// mcptools.go).
	MCPToolLists map[string]gen.MCPToolList
	// MCPToolListed, when set, runs after each listing is answered (a server that changes its tools meanwhile).
	MCPToolListed func()
	MCPCalls      []MCPToolCall

	// SignedIn is what ListSignedInDevices answers.
	SignedIn     []gen.SignedInDevice
	EndingShared []gen.EndingAccess // agents of the workspace whose access ends soon
	// Ended is what GetMe names as ended.
	Ended *[]gen.EndedAccess
	// AskedAbout is what GetMe names as the agents whose person to ask is or was the caller.
	AskedAbout *[]gen.AskedAbout
	// AgentAccess makes GetMe answer as an agent with this access, and Looks counts how often.
	AgentAccess *gen.AccessEnd
	// AgentChain is the chain of that agent: it starts at the agent itself when it is the workspace's.
	AgentChain *[]string
	Looks      int

	// Notify is the caller's notification settings (notify.go); NotifyStaged are the staged destinations not yet
	// used, NotifyPuts the PUT bodies received, and NotifyTests counts test notifications.
	Notify       gen.NotificationSettings
	NotifyStaged map[string]gen.NotificationDestination
	NotifyPuts   []map[string]any
	NotifyTests  int

	// SharedPersonAccounts is the workspace setting GetWorkspaceSettings answers (chat actors, person_token_shared).
	SharedPersonAccounts bool
	// Limits are the workspace's limit settings it has set, by setting name (absent: the default); LimitUsed is each
	// limit's use GetWorkspaceSettings answers.
	Limits, LimitUsed map[string]int
	// HoldsLimitRaises answers a raise of an approval limit with 202 and a held approval (the two-person rule).
	HoldsLimitRaises bool

	// RequireNonce makes the token endpoint and the resources demand a DPoP nonce.
	RequireNonce bool
	// DevicePendingPolls is how many device-code polls answer authorization_pending before approval.
	DevicePendingPolls int
	// DenyDevice makes the device flow end in access_denied.
	DenyDevice bool
	// AccessTTL is the lifetime of issued access tokens (default 10 min).
	AccessTTL time.Duration
	// MCP serves /mcp after the DPoP check, when set.
	MCP http.Handler
	// Audit serves /v1/audit/ after the DPoP check, when set (the CLI's audit tests use audittest.Server).
	Audit http.Handler
	// Events serves the watch, subscription and app routes after the DPoP check, when set (the CLI's tests use
	// sdk/go/events/eventstest).
	Events http.Handler
	// AuditOrigin and AuditKeys are discovery's audit_origin and public_keys.audit_log.
	// The origin defaults to this gateway's host and Workspace.
	AuditOrigin string
	AuditKeys   []audit.ServedKey
	// Issuer is discovery's issuer, the gateway's configured origin (unset: none).
	Issuer string
	// SignAuditKeys makes discovery serve the identity key's audit keys statement over AuditKeys; with
	// TamperAuditKeys the statement lists other keys.
	SignAuditKeys, TamperAuditKeys bool

	// Confirm configures the owner confirmations from the CLI (28).
	Confirm Confirm
	// Sets is the change sets and setup mode (changesets.go).
	Sets ChangeSets
	// Refresh configures connection refreshes (refresh.go).
	Refresh Refresh

	// Test data.
	Catalog     gen.Catalog
	Connections []gen.Connection
	// SlotCheck answers a check of its slot, which changes no health.
	SlotCheck *gen.ConnectionSlotCheck
	Approvals map[string]*gen.Approval
	// ApprovalQueries are the query parameters of each approval listing, in order.
	ApprovalQueries []gen.ListApprovalsParams
	// OpResult answers callOp; nil answers 404.
	OpResult func(req gen.CallOpRequestObject) gen.CallOpResponseObject
	// MCPResult answers callMCPTool; nil answers 200 with an empty result.
	MCPResult func(req gen.CallMCPToolRequestObject) gen.CallMCPToolResponseObject
	// WaitResult answers waitApproval when the approval is terminal.
	WaitResult map[string]gen.ApprovalWait
	// HandoffDecision is applied to a pending approval at the Nth getApproval after the hand-off started (the user
	// touched the passkey in the browser).
	HandoffDecision map[string]gen.ApprovalDecisionsVerdict
	HandoffAfter    int
	// OnGetApproval, when set, may change an approval before getApproval returns it.
	OnGetApproval func(a *gen.Approval)
	// StepUpAfter is how many polls of the step-up hand-off answer pending before the assertion is ready.
	StepUpAfter int
	// StepUpsExpire is how many confirmations expire before the first that can be completed.
	StepUpsExpire int
	// StepUpOutcome, when set, is the final status instead of completed ("expired" or "consumed"); "denied" answers
	// step_up_denied, as the gateway does once the user denied the hand-off in the browser.
	StepUpOutcome string
	// NoStepUpRoute makes GET /v1/auth/step-up/{id} answer 404, as a gateway without the CLI hand-off would.
	NoStepUpRoute bool
	// StepUpChallengeOverride, when set, is the challenge id the status claims (a gateway answering for another one).
	StepUpChallengeOverride string
	SealTarget              gen.SealTarget
	OnSealTarget            func(*gen.SealTarget) // after each answer: what the next one says
	EntriesEnded            int                   // so many credentials come after their number has ended
	TestResult              gen.PolicyTestResult
	Explanation             gen.Explanation

	mu              sync.Mutex
	nonce           string
	setupStepUp     string // the step-up header of a request setup mode elevates (elevatedStepUp)
	devices         map[string]*device
	access          map[string]tokenInfo
	refresh         map[string]*refreshInfo
	families        map[string]bool // revoked
	n               int
	requests        []Request
	stepups         map[string]*stepUp
	polls           map[string]int
	StepUpSummaries []string
	StepUpRequests  []gen.StepUpRequest // the request objects of accepted step-up options
	Exchanges       []Exchange          // granted token exchanges
	Sessions        []gen.WorkSession   // work sessions created (POST /v1/sessions)
	sessionFamily   map[string]string   // the family that created each session (sessions.go)
	familySession   map[string]string   // the session each exchanged family joined
	DeviceScopes    []string            // the scope of each device authorization request
	Authorizations  []gen.OauthAuthorizeParams
	codes           map[string]*authCode
	// RemoteSignIns are the PKCE challenges devices announced (StartRemoteSignIn).
	RemoteSignIns []string
	// DenyAuthorize, when set, answers the authorization request with this error instead of a code.
	DenyAuthorize string
	// WellKnownRedirect, when set, answers /.well-known/kelso with a redirect there.
	WellKnownRedirect string
	// VerificationBase, when set, replaces the origin of the device flow's verification URIs.
	VerificationBase string
	// PublicURL, when set, is the origin the gateway calls itself (token resource, device flow) instead of URL().
	PublicURL string
	// JoinTokenGID, when set, is the gateway identity hash join tokens carry instead of the fake's own.
	JoinTokenGID []byte
	// BrowserHostTokens are the bodies of the browser hosts' join tokens made (browsers.go).
	BrowserHostTokens []gen.BrowserHostTokenRequest
	// BrowserHosts are the browser hosts the caller may manage, removed ones too (browsers.go).
	BrowserHosts []gen.BrowserHost
	id           *identity
	Puts         []gen.PutConnectionCredentialJSONRequestBody
	Adopts       []gen.ConnectionAdopt
	Creates      []gen.ConnectionCreate
	// Connectors is what listConnectors answers; config hosts outside its well-known patterns are refused with
	// fence_requires_local, as the gateway refuses them without an owner confirmation.
	// Without a DefaultScope it is shared; with NoDefaultScope the answer names none, as an older gateway's.
	Connectors     gen.ConnectorList
	NoDefaultScope bool
	Renames        []gen.ConnectionRename
	// OAuthBegins records each beginConnectionOAuth body; AuthorizeURL is the URL begin returns (default Slack's
	// authorize URL). OAuthPoll plays the sign-in: called with g.mu held for the n-th poll (from 1) of the
	// flow, it returns the flow's status, result and reason ("" status: pending); it may change g.Connections. With
	// OAuthNoFlow begin answers without a flow id (an older gateway).
	OAuthBegins  []gen.BeginConnectionOAuthJSONRequestBody
	AuthorizeURL string
	OAuthPoll    func(n int) (status, result, reason string)
	OAuthDetail  string // the outcome's detail, when not empty
	OAuthRefusal string // the broker refuses to begin, with this code
	OAuthRuns    string // the kind the broker runs when the request names none
	OAuthMore    bool   // the sign-in asks for more than the present one was granted
	OAuthNoFlow  bool
	oauthPolls   int
	// Brokers and Groups are what the broker admin routes answer from and change.
	Brokers   []gen.Broker
	Groups    []gen.BrokerGroup
	Decisions []gen.ApprovalDecisionInput
	Tests     []gen.TestPolicyJSONRequestBody
	Explains  []gen.ExplainRequest
	Policy    PolicyState // policy versions and agents (policy_agents.go)
	Admin     AdminState  // token families, content releases, connection and broker state changes (admin_state.go)
	Perms     PermState   // permission settings (permissions.go)
	Team      TeamState   // team, invites, members, identities, providers and settings (team.go)

	// UpstreamStepUp puts the workspace in the upstream confirmation method (ADR-0027): step-up options answer
	// confirmation_method_mismatch, and a step-up is a challenge from POST /v1/confirm that the CLI polls with GET
	// /v1/confirm/{id}. ConfirmStatuses are the statuses the polls answer in order (the last one repeats; none:
	// confirmed at the first poll); ConfirmFloor marks the challenges floor actions (both halves).
	UpstreamStepUp  bool
	ConfirmStatuses []string
	ConfirmFloor    bool
}

type device struct {
	userCode string
	polls    int
	jkt      string
}

type tokenInfo struct {
	jkt, resource, family string
	expiry                time.Time
	top                   bool // from the code flow at the top level: the only token with admin:* and approvals:decide
}

type refreshInfo struct {
	jkt, family string
	used        bool
}

type authCode struct {
	challenge, redirect, resource, jkt string
	top                                bool
}

type stepUp struct {
	hash      string
	family    string // the login that asked: nobody else sees it or uses it
	summary   string
	polls     int
	used      bool
	expired   bool
	completed bool
}

// Request is one recorded authenticated request.
type Request struct {
	Method string
	Path   string
	Query  url.Values
	Header http.Header // without Authorization and DPoP
	Body   []byte
}

type ctxKey struct{}

type topKey struct{}

type familyKey struct{}

// needsTop reports whether a request needs a session-only scope (admin:*, approvals:decide), which only a top-level
// token carries, as the gateway's scope check does.
func needsTop(r *http.Request) bool {
	p := r.URL.Path
	return (strings.HasPrefix(p, "/v1/admin/") && !proposable(r)) || p == "/v1/policy/test" ||
		(r.Method == http.MethodPost && strings.HasPrefix(p, "/v1/approvals/") && strings.HasSuffix(p, "/decision"))
}

// proposable are the admin requests admin:propose makes without the top level, as the gateway's (30 Agent-driven
// setup): the reads a change set is built on, previews and checks, proposing and reading sets, and the setup mode's
// state and end.
func proposable(r *http.Request) bool {
	p, m := r.URL.Path, r.Method
	switch {
	case m == http.MethodGet && (p == "/v1/admin/permissions" || strings.HasPrefix(p, "/v1/admin/policies") ||
		p == "/v1/admin/workspace-settings" || p == "/v1/admin/broker-groups"):
		return true
	case m == http.MethodPost && (p == "/v1/admin/permissions/preview" || p == "/v1/admin/policies/check" ||
		p == "/v1/admin/policies/coverage" || p == "/v1/admin/policies/draft-rule"):
		return true
	case p == "/v1/admin/change-sets" || (m == http.MethodGet && strings.HasPrefix(p, "/v1/admin/change-sets/")):
		return true
	case (m == http.MethodGet && p == "/v1/admin/setup-mode") || (m == http.MethodPost && p == "/v1/admin/setup-mode/end"):
		return true
	}
	return false
}

// changesByID refuses a change that names a connection or a broker group otherwise than by its id, as the gateway does: a
// command that passes on what was typed fails here.
func changesByID(f gen.StrictHandlerFunc, _ string) gen.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
		conn, group := r.PathValue("connection"), r.PathValue("group")
		for _, tier := range []string{"ops/{op}", "http", "graphql", "mcp"} {
			if strings.HasSuffix(r.Pattern, "/v1/connections/{connection}/"+tier) {
				conn = ""
			}
		}
		switch b := req.(type) {
		case gen.CreateConnectionRequestObject:
			group = b.Body.BrokerGroup
		case gen.PrepareConnectionConfirmationRequestObject:
			group = b.Body.BrokerGroup
		case gen.MoveBrokerRequestObject:
			group = b.Body.Group
		}
		if r.Method != http.MethodGet && (conn != "" && !strings.HasPrefix(conn, "con_") || group != "" && !strings.HasPrefix(group, "bgr_")) {
			raw, _ := json.Marshal(Prob("invalid_input", 400, "a change takes ids"))
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write(raw)
			return nil, nil
		}
		return f(ctx, w, r, req)
	}
}

// Start runs the fake over TLS on loopback.
func Start(t testing.TB) *Gateway {
	g := &Gateway{
		T:               t,
		Checker:         &dpopcheck.Checker{},
		nonce:           "nonce-" + canary.New("nonce")[12:20],
		setupStepUp:     canary.New("setup-mode"),
		devices:         map[string]*device{},
		access:          map[string]tokenInfo{},
		refresh:         map[string]*refreshInfo{},
		families:        map[string]bool{},
		stepups:         map[string]*stepUp{},
		codes:           map[string]*authCode{},
		polls:           map[string]int{},
		Approvals:       map[string]*gen.Approval{},
		WaitResult:      map[string]gen.ApprovalWait{},
		HandoffDecision: map[string]gen.ApprovalDecisionsVerdict{},
		id:              newIdentity(),
		Groups:          []gen.BrokerGroup{{Id: "bgr_default", Name: "default", RequiredAssurance: gen.BrokerGroupRequiredAssuranceNone}},
	}
	strict := gen.NewStrictHandler(g, []gen.StrictMiddlewareFunc{changesByID})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/auth/step-up/{challenge}", g.stepUpHandoff)
	mux.Handle("/", gen.Handler(strict))
	g.Server = httptest.NewUnstartedServer(g.middleware(mux))
	// The TLS key comes from the fake's own test CA and can change between connections (RotateTLSKey).
	g.Server.TLS = &tls.Config{GetConfigForClient: g.tlsConfig, MinVersion: tls.VersionTLS12}
	g.Server.StartTLS()
	t.Cleanup(g.Server.Close)
	g.id.mu.Lock()
	g.id.signLocked(g.publicURL(), g.now(), 24*time.Hour, g.id.leafSPKI[:])
	g.id.mu.Unlock()
	return g
}

// Workspace is the workspace of the signed-in session (GetMe).
const Workspace = "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"

// URL is the gateway base URL.
func (g *Gateway) URL() string { return g.Server.URL }

// publicURL is PublicURL, or URL() when unset.
func (g *Gateway) publicURL() string {
	if g.PublicURL != "" {
		return g.PublicURL
	}
	return g.URL()
}

func (g *Gateway) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

// Requests returns the recorded authenticated requests.
func (g *Gateway) Requests() []Request {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]Request(nil), g.requests...)
}

// Tokens returns every token the fake issued (access and refresh), for canary assertions.
func (g *Gateway) Tokens() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for t := range g.access {
		out = append(out, t)
	}
	for t := range g.refresh {
		out = append(out, t)
	}
	return out
}

// RevokeAll revokes every family (the user signed out everywhere).
func (g *Gateway) RevokeAll() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range g.refresh {
		g.families[r.family] = true
	}
}

// ExpireAccess makes every issued access token invalid, as if their TTL passed.
func (g *Gateway) ExpireAccess() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, v := range g.access {
		v.expiry = g.now().Add(-time.Minute)
		g.access[k] = v
	}
}

func (g *Gateway) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := *r.URL
		u.Scheme, u.Host = "https", r.Host
		switch {
		case r.URL.Path == "/.well-known/kelso" && g.WellKnownRedirect != "":
			http.Redirect(w, r, g.WellKnownRedirect, http.StatusFound)
			return
		case r.URL.Path == "/oauth2/token":
			proof := r.Header.Get("DPoP")
			g.mu.Lock()
			nonce := ""
			if g.RequireNonce {
				nonce = g.nonce
			}
			g.mu.Unlock()
			// A token exchange proves the subject token's key with ath over the subject token.
			body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
			r.Body = io.NopCloser(bytes.NewReader(body))
			ath := ""
			if form, err := url.ParseQuery(string(body)); err == nil && form.Get("grant_type") == grantTokenExchange {
				ath = form.Get("subject_token")
			}
			jkt, err := g.Checker.Check(proof, dpopcheck.Request{Method: r.Method, URL: &u, AccessToken: ath, Nonce: nonce})
			if err == dpopcheck.ErrNonce { //nolint:errorlint // sentinel from our own checker
				w.Header().Set("DPoP-Nonce", nonce)
				oauthError(w, http.StatusBadRequest, "use_dpop_nonce")
				return
			}
			if err != nil {
				g.T.Errorf("fakegw: token endpoint proof refused: %v", err)
				oauthError(w, http.StatusBadRequest, "invalid_dpop_proof")
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, jkt)))
		case strings.HasPrefix(r.URL.Path, "/v1/agents/") && strings.HasSuffix(r.URL.Path, "/key"): // without a token, as the machine has none
			if r.Header.Get("Kelso-Client") == "" {
				g.T.Errorf("fakegw: %s without Kelso-Client", r.URL.Path)
				unauthorized(w, "invalid_token")
				return
			}
			g.mu.Lock()
			nonce := ""
			if g.RequireNonce {
				nonce = g.nonce
			}
			g.mu.Unlock()
			jkt, err := g.Checker.Check(r.Header.Get("DPoP"), dpopcheck.Request{Method: r.Method, URL: &u, Nonce: nonce})
			if err != nil {
				w.Header().Set("DPoP-Nonce", nonce)
				unauthorized(w, "use_dpop_nonce")
				return
			}
			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, jkt)))
		case g.Browser.CDP != nil && strings.HasSuffix(r.URL.Path, "/cdp"): // the token in the address opens it
			g.Browser.CDP.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/v1/") || r.URL.Path == "/mcp":
			resource := g.publicURL() + "/v1"
			if r.URL.Path == "/mcp" {
				resource = g.publicURL() + "/mcp"
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, 8<<20))
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			info, ok := g.authenticate(w, r, &u, resource)
			if !ok {
				return
			}
			if needsTop(r) && !info.top && g.elevated(r) {
				// Setup mode: the opening touch is the step-up, whatever the request carries.
				r.Header.Set("Kelso-Step-Up", g.elevatedStepUp())
			} else if needsTop(r) && !info.top {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(Prob("insufficient_scope", http.StatusForbidden, "needs the top level"))
				return
			}
			r = r.WithContext(context.WithValue(context.WithValue(r.Context(), topKey{}, info.top), familyKey{}, info.family))
			h := r.Header.Clone()
			h.Del("Authorization")
			h.Del("DPoP")
			g.mu.Lock()
			g.requests = append(g.requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Header: h, Body: body})
			g.mu.Unlock()
			if strings.HasPrefix(r.URL.Path, "/v1/audit/") {
				g.mu.Lock()
				a := g.Audit
				g.mu.Unlock()
				if a == nil {
					http.NotFound(w, r)
					return
				}
				a.ServeHTTP(w, r)
				return
			}
			if ev := g.Events; ev != nil && eventsRoute(r.URL.Path) {
				ev.ServeHTTP(w, r)
				return
			}
			if r.URL.Path == "/mcp" {
				if g.MCP == nil {
					http.NotFound(w, r)
					return
				}
				g.MCP.ServeHTTP(w, r)
				return
			}
			next.ServeHTTP(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// eventsRoute reports whether a path is one of the watch, subscription or app routes (23 Events).
func eventsRoute(p string) bool {
	for _, prefix := range []string{"/v1/watches", "/v1/subscriptions", "/v1/me/apps", "/v1/admin/apps"} {
		if p == prefix || strings.HasPrefix(p, prefix+"/") {
			return true
		}
	}
	return strings.HasPrefix(p, "/v1/connections/") && strings.HasSuffix(p, "/watch-kinds")
}

// authenticate checks Authorization: DPoP and the proof; it writes the 401 itself.
func (g *Gateway) authenticate(w http.ResponseWriter, r *http.Request, u *url.URL, resource string) (tokenInfo, bool) {
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if scheme != "DPoP" || tok == "" {
		g.T.Errorf("fakegw: %s %s without a DPoP token", r.Method, r.URL.Path)
		unauthorized(w, "invalid_token")
		return tokenInfo{}, false
	}
	g.mu.Lock()
	info, ok := g.access[tok]
	revoked := g.families[info.family]
	nonce := ""
	if g.RequireNonce {
		nonce = g.nonce
	}
	g.mu.Unlock()
	jkt, err := g.Checker.Check(r.Header.Get("DPoP"), dpopcheck.Request{Method: r.Method, URL: u, AccessToken: tok, Nonce: nonce})
	if err == dpopcheck.ErrNonce { //nolint:errorlint // sentinel from our own checker
		w.Header().Set("DPoP-Nonce", nonce)
		unauthorized(w, "use_dpop_nonce")
		return tokenInfo{}, false
	}
	if err != nil {
		g.T.Errorf("fakegw: proof for %s %s refused: %v", r.Method, r.URL.Path, err)
		unauthorized(w, "invalid_dpop_proof")
		return tokenInfo{}, false
	}
	if !ok || revoked || info.resource != resource || !g.now().Before(info.expiry) {
		unauthorized(w, "invalid_token")
		return tokenInfo{}, false
	}
	if jkt != info.jkt {
		g.T.Errorf("fakegw: proof key %s is not the token's key %s", jkt, info.jkt)
		unauthorized(w, "invalid_token")
		return tokenInfo{}, false
	}
	return info, true
}

func unauthorized(w http.ResponseWriter, code string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`DPoP algs="ES256", error=%q`, code))
	writeProblem(w, http.StatusUnauthorized, "unauthenticated")
}

func writeProblem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(Prob(code, status, ""))
}

func oauthError(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code})
}

// Prob builds a problem body.
func Prob(code string, status int, detail string) gen.Problem {
	p := gen.Problem{Type: kelsoErrors + code, Title: code, Status: status, Code: gen.ErrorCode(code)}
	if detail != "" {
		p.Detail = &detail
	}
	return p
}

const kelsoErrors = "https://viakelso.com/errors/"

// ---- OAuth -------------------------------------------------------------------------------------------------------

// OauthDeviceAuthorization starts a device authorization.
func (g *Gateway) OauthDeviceAuthorization(_ context.Context, req gen.OauthDeviceAuthorizationRequestObject) (gen.OauthDeviceAuthorizationResponseObject, error) {
	if req.Body == nil || req.Body.ClientId != kelso.DefaultClientID {
		return gen.OauthDeviceAuthorization400JSONResponse{OAuthErrorJSONResponse: gen.OAuthErrorJSONResponse{Error: "invalid_client"}}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.DeviceScopes = append(g.DeviceScopes, deref(req.Body.Scope))
	g.n++
	dc := fmt.Sprintf("dc-%d", g.n)
	uc := fmt.Sprintf("WDJB-%04d", g.n)
	g.devices[dc] = &device{userCode: uc}
	interval := 5
	base := g.publicURL()
	if g.VerificationBase != "" {
		base = g.VerificationBase
	}
	complete := base + "/device?user_code=" + uc
	return gen.OauthDeviceAuthorization200JSONResponse{
		AgentPairing: new(req.Body.AgentName != nil),
		DeviceCode:   dc, UserCode: uc, VerificationUri: base + "/device",
		VerificationUriComplete: &complete, ExpiresIn: 600, Interval: &interval,
	}, nil
}

func (g *Gateway) issue(jkt, resource, family string) (gen.OauthToken200JSONResponse, string) {
	g.n++
	at := canary.New(fmt.Sprintf("at%d", g.n))
	rt := canary.Refresh(fmt.Sprintf("rt%d", g.n))
	ttl := g.AccessTTL
	if ttl == 0 {
		ttl = 10 * time.Minute
	}
	g.access[at] = tokenInfo{jkt: jkt, resource: resource, family: family, expiry: g.now().Add(ttl)}
	g.refresh[rt] = &refreshInfo{jkt: jkt, family: family}
	return gen.OauthToken200JSONResponse{AccessToken: at, TokenType: gen.DPoP, ExpiresIn: int(ttl / time.Second), RefreshToken: &rt}, rt
}

func tokenErr(code string) gen.OauthTokenResponseObject {
	return gen.OauthToken400JSONResponse{OAuthErrorJSONResponse: gen.OAuthErrorJSONResponse{Error: code}}
}

// OauthToken serves the device_code, refresh_token and token-exchange grants with DPoP binding and refresh rotation.
func (g *Gateway) OauthToken(ctx context.Context, req gen.OauthTokenRequestObject) (gen.OauthTokenResponseObject, error) {
	jkt, _ := ctx.Value(ctxKey{}).(string)
	f := req.Body
	if f == nil {
		return tokenErr("invalid_request"), nil
	}
	resource := ""
	if f.Resource != nil {
		resource = *f.Resource
	}
	if resource != g.publicURL()+"/v1" && resource != g.publicURL()+"/mcp" {
		return tokenErr("invalid_target"), nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	switch f.GrantType {
	case "urn:ietf:params:oauth:grant-type:device_code":
		d := g.devices[deref(f.DeviceCode)]
		if d == nil {
			return tokenErr("invalid_grant"), nil
		}
		if d.jkt != "" && d.jkt != jkt {
			return tokenErr("invalid_dpop_proof"), nil
		}
		d.jkt = jkt
		d.polls++
		if g.DenyDevice {
			return tokenErr("access_denied"), nil
		}
		if d.polls <= g.DevicePendingPolls {
			return tokenErr("authorization_pending"), nil
		}
		delete(g.devices, deref(f.DeviceCode))
		g.n++
		resp, _ := g.issue(jkt, resource, fmt.Sprintf("fam_%d", g.n))
		return resp, nil
	case "refresh_token":
		r := g.refresh[deref(f.RefreshToken)]
		if r == nil || g.families[r.family] {
			return tokenErr("invalid_grant"), nil
		}
		if r.jkt != jkt {
			return tokenErr("invalid_dpop_proof"), nil
		}
		if g.sessionOver(g.familySession[r.family]) { // the renewal is refused, the token stays unused (05 Work sessions)
			return oauthRefusal{status: http.StatusBadRequest, code: "invalid_grant", desc: "session ended", cause: "session_ended"}, nil
		}
		if r.used {
			g.families[r.family] = true // reuse of a rotated refresh token revokes the family (05)
			return tokenErr("invalid_grant"), nil
		}
		r.used = true
		resp, _ := g.issue(jkt, resource, r.family)
		return resp, nil
	case grantTokenExchange:
		return g.exchange(jkt, resource, f), nil
	case "authorization_code":
		ac := g.codes[deref(f.Code)]
		delete(g.codes, deref(f.Code))
		sum := sha256.Sum256([]byte(deref(f.CodeVerifier)))
		if ac == nil || ac.redirect != deref(f.RedirectUri) || ac.resource != resource ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != ac.challenge {
			return tokenErr("invalid_grant"), nil
		}
		if ac.jkt != "" && ac.jkt != jkt { // the code is bound to the key that asked for it (dpop_jkt)
			return tokenErr("invalid_dpop_proof"), nil
		}
		g.n++
		resp, rt := g.issue(jkt, resource, fmt.Sprintf("fam_%d", g.n))
		if ac.top { // top is not refreshable
			delete(g.refresh, rt)
			resp.RefreshToken = nil
			ti := g.access[resp.AccessToken]
			ti.top = true
			g.access[resp.AccessToken] = ti
		}
		return resp, nil
	}
	return tokenErr("unsupported_grant_type"), nil
}

// OauthAuthorize stands in for the browser part of the code flow: it checks the request like the gateway (the
// CLI's loopback redirect or the copy-the-code page with dpop_jkt, PKCE S256, a resource) and, the user being signed in with a fresh passkey, redirects
// back with a code, the state and iss.
func (g *Gateway) OauthAuthorize(_ context.Context, req gen.OauthAuthorizeRequestObject) (gen.OauthAuthorizeResponseObject, error) {
	p := req.Params
	ru, err := url.Parse(p.RedirectUri)
	loopback := err == nil && ru.Scheme == "http" && ru.Hostname() == "127.0.0.1" && ru.Path == "/callback"
	copyCode := p.RedirectUri == g.publicURL()+"/cli/code" && deref(p.DpopJkt) != "" &&
		deref(p.KelsoTicket) == remoteTicket(p.CodeChallenge)
	if p.ClientId != kelso.DefaultClientID || err != nil || (!loopback && !copyCode) {
		return gen.OauthAuthorize400JSONResponse{OAuthErrorJSONResponse: gen.OAuthErrorJSONResponse{Error: "invalid_request"}}, nil
	}
	back := ru.Query()
	back.Set("iss", g.publicURL())
	if p.State != nil {
		back.Set("state", *p.State)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Authorizations = append(g.Authorizations, p)
	switch {
	case g.DenyAuthorize != "":
		back.Set("error", g.DenyAuthorize)
	case !g.signedInLocked(deref(p.DpopJkt)): // the gateway refuses a key that is none of the user's signed-in devices
		back.Set("error", "access_denied")
	case p.ResponseType != "code" || p.CodeChallengeMethod != "S256" || len(p.CodeChallenge) != 43:
		back.Set("error", "invalid_request")
	case p.Resource != g.publicURL()+"/v1" && p.Resource != g.publicURL()+"/mcp":
		back.Set("error", "invalid_target")
	default:
		g.n++
		code := canary.New(fmt.Sprintf("code%d", g.n))
		g.codes[code] = &authCode{challenge: p.CodeChallenge, redirect: p.RedirectUri, resource: p.Resource,
			jkt: deref(p.DpopJkt), top: p.KelsoLevel != nil && *p.KelsoLevel == "top"}
		back.Set("code", code)
	}
	ru.RawQuery = back.Encode()
	loc := ru.String()
	return gen.OauthAuthorize302Response{Headers: gen.OauthAuthorize302ResponseHeaders{Location: &loc}}, nil
}

// signedInLocked reports whether a device signed in with the key and still is.
func (g *Gateway) signedInLocked(jkt string) bool {
	for _, r := range g.refresh {
		if r.jkt == jkt && !r.used && !g.families[r.family] {
			return true
		}
	}
	return false
}

const grantTokenExchange = "urn:ietf:params:oauth:grant-type:token-exchange" //nolint:gosec // G101: a grant type URN, not a credential

// Exchange is a token exchange the fake granted.
type Exchange struct {
	Agent, AgentJKT, SubjectJKT, Resource, Scope, Constraints, Session, Taint string
}

// exchange is the RFC 8693 grant as the gateway checks it (05 Act chains): a live subject token whose key signed the
// proof (the middleware checked ath), an actor token by the agent's key for the token endpoint, no admin or deciding
// scope; the new family is bound to the agent's key. g.mu is held.
func (g *Gateway) exchange(jkt, resource string, f *gen.OauthTokenFormdataRequestBody) gen.OauthTokenResponseObject {
	if deref(f.SubjectTokenType) != "urn:ietf:params:oauth:token-type:access_token" || deref(f.ActorTokenType) != "urn:ietf:params:oauth:token-type:jwt" {
		return tokenErr("invalid_request")
	}
	subj, ok := g.access[deref(f.SubjectToken)]
	if !ok || g.families[subj.family] || !g.now().Before(subj.expiry) {
		return tokenErr("invalid_grant")
	}
	if subj.jkt != jkt {
		g.T.Errorf("fakegw: exchange proof by %s, not the subject token's key %s", jkt, subj.jkt)
		return tokenErr("invalid_dpop_proof")
	}
	actor, err := g.Checker.CheckActor(deref(f.ActorToken), g.publicURL()+"/oauth2/token")
	if err != nil {
		g.T.Errorf("fakegw: actor token refused: %v", err)
		return tokenErr("invalid_request")
	}
	scope := deref(f.Scope)
	for _, sc := range strings.Fields(scope) {
		if oauthscope.SessionOnly(sc) {
			return tokenErr("invalid_scope")
		}
	}
	if refused := g.joinSession(subj.family, deref(f.KelsoSession)); refused != nil {
		return refused
	}
	taint := ""
	if f.KelsoSessionTaint != nil {
		taint = string(*f.KelsoSessionTaint)
	}
	g.Exchanges = append(g.Exchanges, Exchange{
		Agent: actor.Agent, AgentJKT: actor.JKT, SubjectJKT: jkt, Resource: resource, Scope: scope,
		Constraints: deref(f.KelsoConstraints), Session: deref(f.KelsoSession), Taint: taint,
	})
	g.n++
	fam := fmt.Sprintf("fam_%d", g.n)
	if g.familySession == nil {
		g.familySession = map[string]string{}
	}
	g.familySession[fam] = deref(f.KelsoSession)
	resp, _ := g.issue(actor.JKT, resource, fam)
	return resp
}

// OauthRevoke revokes the family of a refresh or access token.
func (g *Gateway) OauthRevoke(_ context.Context, req gen.OauthRevokeRequestObject) (gen.OauthRevokeResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if req.Body != nil {
		if r := g.refresh[req.Body.Token]; r != nil {
			g.families[r.family] = true
		}
		if a, ok := g.access[req.Body.Token]; ok {
			g.families[a.family] = true
		}
	}
	return gen.OauthRevoke200Response{}, nil
}

// TopRevoked reports whether every family of a top-level token was revoked, and that there was one.
func (g *Gateway) TopRevoked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, a := range g.access {
		if a.top {
			n++
			if !g.families[a.family] {
				return false
			}
		}
	}
	return n > 0
}

// FamilyRevoked reports whether any family was revoked.
func (g *Gateway) FamilyRevoked() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.families) > 0
}

// GetMe returns a fixed device principal, or its user at the top level for a top-level token.
func (g *Gateway) GetMe(ctx context.Context, _ gen.GetMeRequestObject) (gen.GetMeResponseObject, error) {
	if g.MeUnavailable.Load() {
		return gen.GetMedefaultApplicationProblemPlusJSONResponse{Body: Prob("unavailable", 503, ""), StatusCode: 503}, nil
	}
	if top, _ := ctx.Value(topKey{}).(bool); top {
		chain := []string{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
		return gen.GetMe200JSONResponse{
			Workspace: Workspace, Principal: chain[0], Kind: gen.MeKindUser, Level: gen.Top, Chain: &chain,
			Scopes: []string{"ops:read", "ops:write", "admin:policy", "admin:connections", "admin:brokers", "approvals:decide"},
			Roles:  []string{"owner"},
		}, nil
	}
	if g.AgentAccess != nil {
		g.Looks++
		return gen.GetMe200JSONResponse{Workspace: Workspace, Principal: "agt_aaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: gen.MeKindAgent,
			Level: gen.Standard, Scopes: []string{"ops:read"}, Roles: []string{"owner"}, Access: g.AgentAccess, Chain: g.AgentChain}, nil
	}
	return gen.GetMe200JSONResponse{
		Workspace: Workspace, Principal: "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa", Kind: gen.MeKindDevice,
		Level: gen.Standard, Scopes: []string{"ops:read", "ops:write"}, Roles: []string{"owner"}, EndingSoon: g.endingSoon(), Ended: g.Ended, AskedAbout: g.AskedAbout, WithOthers: g.Team.WithOthers,
	}, nil
}

// endingSoon are the accesses in SignedIn whose end is near.
func (g *Gateway) endingSoon() *[]gen.EndingAccess {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := slices.Clone(g.EndingShared)
	for _, d := range g.SignedIn {
		if d.Access != nil && d.Access.Soon {
			out = append(out, gen.EndingAccess{Holder: d.Id, Name: d.Name, Access: *d.Access})
		}
	}
	if out == nil {
		return nil
	}
	return &out
}

// StartRemoteSignIn answers a device's remote sign-in with a ticket naming the challenge (checked by
// OauthAuthorize for the copy-the-code redirect).
func (g *Gateway) StartRemoteSignIn(ctx context.Context, req gen.StartRemoteSignInRequestObject) (gen.StartRemoteSignInResponseObject, error) {
	if top, _ := ctx.Value(topKey{}).(bool); top {
		return gen.StartRemoteSignIndefaultApplicationProblemPlusJSONResponse{Body: Prob("insufficient_scope", 403, ""), StatusCode: 403}, nil
	}
	g.mu.Lock()
	g.RemoteSignIns = append(g.RemoteSignIns, req.Body.CodeChallenge)
	g.mu.Unlock()
	return gen.StartRemoteSignIn200JSONResponse{Ticket: remoteTicket(req.Body.CodeChallenge), Check: "ABC-DEF",
		ExpiresAt: time.Now().Add(10 * time.Minute)}, nil
}

func remoteTicket(challenge string) string { return "tkt-" + challenge }

// GetCatalog returns g.Catalog.
func (g *Gateway) GetCatalog(context.Context, gen.GetCatalogRequestObject) (gen.GetCatalogResponseObject, error) {
	return gen.GetCatalog200JSONResponse(g.Catalog), nil
}

// ListConnections returns g.Connections.
func (g *Gateway) ListConnections(context.Context, gen.ListConnectionsRequestObject) (gen.ListConnectionsResponseObject, error) {
	return gen.ListConnections200JSONResponse{Items: g.Connections, Complete: true}, nil
}

// GetConnection finds a connection by id or label.
func (g *Gateway) GetConnection(_ context.Context, req gen.GetConnectionRequestObject) (gen.GetConnectionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, c := range g.Connections {
		if c.Id == req.Connection || c.Label == req.Connection {
			etag := ConnectionETag(c)
			return gen.GetConnection200JSONResponse{Body: c, Headers: gen.GetConnection200ResponseHeaders{ETag: &etag}}, nil
		}
	}
	return gen.GetConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// CallOp delegates to g.OpResult.
func (g *Gateway) CallOp(_ context.Context, req gen.CallOpRequestObject) (gen.CallOpResponseObject, error) {
	if g.OpResult == nil {
		return gen.CallOpdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	return g.OpResult(req), nil
}

// ListApprovals lists g.Approvals.
func (g *Gateway) ListApprovals(_ context.Context, req gen.ListApprovalsRequestObject) (gen.ListApprovalsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ApprovalQueries = append(g.ApprovalQueries, req.Params)
	pr := req.Params
	var items []gen.Approval
	for _, a := range g.Approvals {
		opID, _, _ := strings.Cut(a.Op, "@")
		if pr.Connection != nil && a.Connection != *pr.Connection ||
			pr.Op != nil && a.Op != *pr.Op && opID != *pr.Op ||
			pr.Requester != nil && !slices.Contains(a.Requester.Chain, *pr.Requester) ||
			pr.Since != nil && a.CreatedAt.Before(*pr.Since) || pr.Until != nil && !a.CreatedAt.Before(*pr.Until) {
			continue
		}
		if req.Params.Status != nil {
			match := false
			for _, s := range *req.Params.Status {
				match = match || s == a.Status
			}
			if !match {
				continue
			}
		}
		items = append(items, *a)
	}
	if items == nil {
		items = []gen.Approval{}
	}
	return gen.ListApprovals200JSONResponse{Items: items, Complete: true}, nil
}

// GetApproval returns an approval, applying HandoffDecision after HandoffAfter polls.
func (g *Gateway) GetApproval(_ context.Context, req gen.GetApprovalRequestObject) (gen.GetApprovalResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.Approvals[req.Approval]
	if a == nil {
		return gen.GetApprovaldefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.polls[req.Approval]++
	if g.OnGetApproval != nil {
		g.OnGetApproval(a)
	}
	if v, ok := g.HandoffDecision[req.Approval]; ok && g.polls[req.Approval] > g.HandoffAfter && a.Status == gen.ApprovalStatusPending {
		g.decide(a, v, nil)
	}
	return gen.GetApproval200JSONResponse(*a), nil
}

func (g *Gateway) decide(a *gen.Approval, v gen.ApprovalDecisionsVerdict, comment *string) {
	ds := []struct {
		ActingUser     *gen.ActingUser              `json:"acting_user,omitempty"`
		At             gen.Time                     `json:"at"`
		By             string                       `json:"by"`
		Comment        *string                      `json:"comment,omitempty"`
		Level          *gen.Level                   `json:"level,omitempty"`
		ServiceAnswers *gen.ServiceQuestionAnswers  `json:"service_answers,omitempty"`
		Verdict        gen.ApprovalDecisionsVerdict `json:"verdict"`
		ViaApp         *string                      `json:"via_app,omitempty"`
	}{}
	if a.Decisions != nil {
		ds = *a.Decisions
	}
	ds = append(ds, struct {
		ActingUser     *gen.ActingUser              `json:"acting_user,omitempty"`
		At             gen.Time                     `json:"at"`
		By             string                       `json:"by"`
		Comment        *string                      `json:"comment,omitempty"`
		Level          *gen.Level                   `json:"level,omitempty"`
		ServiceAnswers *gen.ServiceQuestionAnswers  `json:"service_answers,omitempty"`
		Verdict        gen.ApprovalDecisionsVerdict `json:"verdict"`
		ViaApp         *string                      `json:"via_app,omitempty"`
	}{At: g.now(), By: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Verdict: v, Comment: comment})
	a.Decisions = &ds
	if v == gen.ApprovalDecisionsVerdictDeny {
		a.Status = gen.ApprovalStatusDenied
	} else {
		a.Status = gen.ApprovalStatusApproved
	}
}

// DecideApproval records a decision; approve needs a credential (the CLI only denies directly).
func (g *Gateway) DecideApproval(_ context.Context, req gen.DecideApprovalRequestObject) (gen.DecideApprovalResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	a := g.Approvals[req.Approval]
	if a == nil || req.Body == nil {
		return gen.DecideApprovaldefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.Decisions = append(g.Decisions, *req.Body)
	if a.Status != gen.ApprovalStatusPending {
		return gen.DecideApprovaldefaultApplicationProblemPlusJSONResponse{Body: Prob("approval_closed", 409, ""), StatusCode: 409}, nil
	}
	if req.Body.Verdict == gen.ApprovalDecisionInputVerdictApprove && req.Body.Credential == nil {
		return gen.DecideApprovaldefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.decide(a, gen.ApprovalDecisionsVerdict(req.Body.Verdict), req.Body.Comment)
	return gen.DecideApproval200JSONResponse(*a), nil
}

// WaitApproval returns WaitResult for the approval, or its current state.
func (g *Gateway) WaitApproval(_ context.Context, req gen.WaitApprovalRequestObject) (gen.WaitApprovalResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if w, ok := g.WaitResult[req.Approval]; ok {
		return gen.WaitApproval200JSONResponse(w), nil
	}
	a := g.Approvals[req.Approval]
	if a == nil {
		return gen.WaitApprovaldefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	return gen.WaitApproval200JSONResponse{Approval: *a}, nil
}

// StepUpOptions issues a step-up challenge bound to request_hash.
func (g *Gateway) StepUpOptions(ctx context.Context, req gen.StepUpOptionsRequestObject) (gen.StepUpOptionsResponseObject, error) {
	if g.UpstreamStepUp {
		return gen.StepUpOptionsdefaultApplicationProblemPlusJSONResponse{StatusCode: http.StatusConflict,
			Body: Prob("confirmation_method_mismatch", http.StatusConflict, "this workspace confirms through its identity provider")}, nil
	}
	// Like the gateway, recompute request_hash from the request object and refuse a mismatch.
	if req.Body.Request.Workspace != Workspace {
		return gen.StepUpOptionsdefaultApplicationProblemPlusJSONResponse{StatusCode: http.StatusForbidden,
			Body: Prob("workspace_mismatch", http.StatusForbidden, "")}, nil
	}
	sr := kelso.StepUpRequest{Workspace: Workspace, Method: string(req.Body.Request.Method), Route: req.Body.Request.Route, Body: req.Body.Request.Body}
	if req.Body.Request.Params != nil {
		sr.Params = *req.Body.Request.Params
	}
	if req.Body.Request.ExpectedVersion != nil {
		sr.ExpectedVersion = *req.Body.Request.ExpectedVersion
	}
	if h, err := kelso.StepUpRequestHash(sr); err != nil || h != req.Body.RequestHash {
		return gen.StepUpOptionsdefaultApplicationProblemPlusJSONResponse{StatusCode: http.StatusBadRequest,
			Body: Prob("invalid_input", http.StatusBadRequest, "request_hash does not match request")}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	id := fmt.Sprintf("cch_%026d", g.n)
	g.stepups[id] = &stepUp{hash: req.Body.RequestHash, summary: req.Body.Summary, family: familyOf(ctx)}
	g.StepUpSummaries = append(g.StepUpSummaries, req.Body.Summary)
	g.StepUpRequests = append(g.StepUpRequests, req.Body.Request)
	return gen.StepUpOptions200JSONResponse{ChallengeId: id, PublicKey: gen.JSONObject{"challenge": "c", "rpId": "kelso.test", "userVerification": "required"}}, nil
}

// stepUpHandoff serves GET /v1/auth/step-up/{challenge}: the challenge status, with the assertion once the user has
// confirmed it in the browser hand-off (after StepUpAfter polls).
func (g *Gateway) stepUpHandoff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("challenge")
	g.mu.Lock()
	s := g.stepups[id]
	var st map[string]any
	if s != nil && s.family == familyOf(r.Context()) && !g.NoStepUpRoute {
		s.polls++
		status := "pending"
		switch {
		case s.used:
			status = "consumed"
		case s.expired:
			status = "expired"
		case s.polls > g.StepUpAfter && g.StepUpsExpire > 0:
			g.StepUpsExpire--
			s.expired, status = true, "expired"
		case s.polls > g.StepUpAfter && g.StepUpOutcome != "":
			status = g.StepUpOutcome
		case s.polls > g.StepUpAfter:
			s.completed, status = true, "completed"
		}
		cid := id
		if g.StepUpChallengeOverride != "" {
			cid = g.StepUpChallengeOverride
		}
		st = map[string]any{"challenge_id": cid, "status": status, "summary": s.summary, "expires_at": g.now().Add(5 * time.Minute)}
		if status == "completed" {
			st["assertion"] = gen.StepUpAssertion{
				ChallengeId: cid, CredentialId: "Y3JlZA", AuthenticatorData: "YXV0aA", ClientDataJson: "Y2Rq", Signature: "c2ln",
			}
		}
	}
	g.mu.Unlock()
	if st == nil {
		writeProblem(w, http.StatusNotFound, "not_found")
		return
	}
	if st["status"] == "denied" {
		writeProblem(w, http.StatusForbidden, "step_up_denied")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(st)
}

// StepUps is how many confirmations were asked for.
func (g *Gateway) StepUps() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.stepups)
}

// checkStepUp validates a Kelso-Step-Up header against the challenge issued for the hash of this request.
func (g *Gateway) checkStepUp(header *string, r kelso.StepUpRequest) bool {
	if header == nil {
		return false
	}
	if *header == g.elevatedStepUp() {
		return true
	}
	raw, err := base64.RawURLEncoding.DecodeString(*header)
	if err != nil {
		return false
	}
	var a struct {
		gen.StepUpAssertion
		Method string `json:"method"`
	}
	if json.Unmarshal(raw, &a) != nil || (a.Method == "upstream") != g.UpstreamStepUp {
		return false
	}
	r.Workspace = Workspace // the request is for the session's workspace (the hash binds it)
	want, err := kelso.StepUpRequestHash(r)
	if err != nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.stepups[a.ChallengeId]
	if s == nil || s.used || !s.completed || s.hash != want {
		return false
	}
	s.used = true
	return true
}

// ListBrokers answers from Brokers.
func (g *Gateway) ListBrokers(_ context.Context, _ gen.ListBrokersRequestObject) (gen.ListBrokersResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListBrokers200JSONResponse{Items: append([]gen.Broker{}, g.Brokers...), Complete: true}, nil
}

// ListBrokerGroups answers from Groups.
func (g *Gateway) ListBrokerGroups(_ context.Context, _ gen.ListBrokerGroupsRequestObject) (gen.ListBrokerGroupsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.ListBrokerGroups200JSONResponse{Items: append([]gen.BrokerGroup{}, g.Groups...), Complete: true}, nil
}

// RenameBroker names a broker after a step-up.
func (g *Gateway) RenameBroker(_ context.Context, req gen.RenameBrokerRequestObject) (gen.RenameBrokerResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/brokers/{broker}/rename",
		Params: map[string]string{"broker": req.Broker}, Body: map[string]any{"name": req.Body.Name}}) {
		return gen.RenameBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, b := range g.Brokers {
		if b.Id == req.Broker {
			n := req.Body.Name
			g.Brokers[i].Name = &n
			return gen.RenameBroker200JSONResponse(g.Brokers[i]), nil
		}
	}
	return gen.RenameBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// MoveBroker moves a broker and the connections it holds after a step-up.
func (g *Gateway) MoveBroker(_ context.Context, req gen.MoveBrokerRequestObject) (gen.MoveBrokerResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/brokers/{broker}/move",
		Params: map[string]string{"broker": req.Broker}, Body: map[string]any{"group": req.Body.Group}}) {
		return gen.MoveBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	to := ""
	for _, x := range g.Groups {
		if x.Id == req.Body.Group {
			to = x.Id
		}
	}
	if to == "" {
		return gen.MoveBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	for i, b := range g.Brokers {
		if b.Id != req.Broker {
			continue
		}
		from, moved := b.Group, []string{}
		g.Brokers[i].Group = to
		for j, c := range g.Connections {
			if c.Broker != nil && *c.Broker == b.Id {
				g.Connections[j].BrokerGroup = to
				moved = append(moved, c.Id)
			}
		}
		return gen.MoveBroker200JSONResponse{Broker: g.Brokers[i], From: from, Connections: moved}, nil
	}
	return gen.MoveBrokerdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// GetWorkspaceSettings answers the workspace's connection settings.
func (g *Gateway) GetWorkspaceSettings(context.Context, gen.GetWorkspaceSettingsRequestObject) (gen.GetWorkspaceSettingsResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return gen.GetWorkspaceSettings200JSONResponse(g.workspaceSettings()), nil
}

// limitDefaults are the gateway's defaults of the limit settings (core.LimitSettingDefaults).
var limitDefaults = []struct {
	setting string
	def     int
}{{"watches_per_principal", 500}, {"watches_per_workspace", 5000}, {"subscriptions_per_principal", 20},
	{"subscriptions_per_workspace", 500}, {"pending_approvals_per_principal", 20}, {"joiners_per_approval", 16}}

// workspaceSettings is the settings as GetWorkspaceSettings answers them; g.mu is held.
func (g *Gateway) workspaceSettings() gen.WorkspaceSettings {
	limits := make([]gen.WorkspaceLimit, 0, len(limitDefaults))
	for _, d := range limitDefaults {
		v, set := g.Limits[d.setting]
		if !set {
			v = d.def
		}
		limits = append(limits, gen.WorkspaceLimit{Setting: gen.WorkspaceLimitSetting(d.setting), Value: v,
			Default: d.def, Set: &set, NearAt: max(1, v-v/5), Used: g.LimitUsed[d.setting]})
	}
	return gen.WorkspaceSettings{SharedPersonAccounts: g.SharedPersonAccounts, Limits: &limits}
}

// UpdateWorkspaceSettings changes the workspace's connection settings after a step-up.
func (g *Gateway) UpdateWorkspaceSettings(_ context.Context, req gen.UpdateWorkspaceSettingsRequestObject) (gen.UpdateWorkspaceSettingsResponseObject, error) {
	body := map[string]any{}
	if req.Body.SharedPersonAccounts != nil {
		body["shared_person_accounts"] = *req.Body.SharedPersonAccounts
	}
	changes := map[string]int{}
	if l := req.Body.Limits; l != nil {
		for name, v := range map[string]*int{"watches_per_principal": l.WatchesPerPrincipal,
			"watches_per_workspace": l.WatchesPerWorkspace, "subscriptions_per_principal": l.SubscriptionsPerPrincipal,
			"subscriptions_per_workspace":     l.SubscriptionsPerWorkspace,
			"pending_approvals_per_principal": l.PendingApprovalsPerPrincipal, "joiners_per_approval": l.JoinersPerApproval} {
			if v != nil {
				changes[name] = *v
			}
		}
		lb := map[string]any{}
		for k, v := range changes {
			lb[k] = v
		}
		body["limits"] = lb
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/workspace-settings", Body: body}) {
		return gen.UpdateWorkspaceSettingsdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.HoldsLimitRaises {
		for _, d := range limitDefaults {
			v, ok := changes[d.setting]
			if !ok || (d.setting != "pending_approvals_per_principal" && d.setting != "joiners_per_approval") {
				continue
			}
			cur, set := g.Limits[d.setting]
			if !set {
				cur = d.def
			}
			if v == 0 {
				v = d.def
			}
			if v > cur {
				now := time.Now().UTC()
				return gen.UpdateWorkspaceSettings202JSONResponse(gen.Approval{Id: "apr_limits", Op: "kelso.settings.limits@1",
					Summary: "Raise the workspace's approval limits", Status: gen.ApprovalStatusPending, Effects: []string{},
					CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}), nil
			}
		}
	}
	if req.Body.SharedPersonAccounts != nil {
		g.SharedPersonAccounts = *req.Body.SharedPersonAccounts
	}
	for k, v := range changes {
		if g.Limits == nil {
			g.Limits = map[string]int{}
		}
		if v == 0 {
			delete(g.Limits, k)
		} else {
			g.Limits[k] = v
		}
	}
	return gen.UpdateWorkspaceSettings200JSONResponse(g.workspaceSettings()), nil
}

// UpdateBrokerGroup changes a group after a step-up.
func (g *Gateway) UpdateBrokerGroup(_ context.Context, req gen.UpdateBrokerGroupRequestObject) (gen.UpdateBrokerGroupResponseObject, error) {
	body := map[string]any{}
	if req.Body.Name != nil {
		body["name"] = *req.Body.Name
	}
	if req.Body.Labels != nil {
		body["labels"] = *req.Body.Labels
	}
	if req.Body.RequiredAssurance != nil {
		body["required_assurance"] = string(*req.Body.RequiredAssurance)
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/broker-groups/{group}/settings",
		Params: map[string]string{"group": req.Group}, Body: body}) {
		return gen.UpdateBrokerGroupdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, x := range g.Groups {
		if x.Id != req.Group {
			continue
		}
		if req.Body.Name != nil {
			g.Groups[i].Name = *req.Body.Name
		}
		if req.Body.Labels != nil {
			g.Groups[i].Labels = req.Body.Labels
		}
		if req.Body.RequiredAssurance != nil {
			g.Groups[i].RequiredAssurance = gen.BrokerGroupRequiredAssurance(*req.Body.RequiredAssurance)
		}
		return gen.UpdateBrokerGroup200JSONResponse(g.Groups[i]), nil
	}
	return gen.UpdateBrokerGroupdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// RenameConnection renames a connection after a step-up.
func (g *Gateway) RenameConnection(_ context.Context, req gen.RenameConnectionRequestObject) (gen.RenameConnectionResponseObject, error) {
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{
		Method: "POST", Route: "/v1/admin/connections/{connection}/rename",
		Params: map[string]string{"connection": req.Connection}, Body: map[string]any{"label": req.Body.Label},
	}) {
		return gen.RenameConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.Renames = append(g.Renames, *req.Body)
	for i, c := range g.Connections {
		if c.Id == req.Connection || c.Label == req.Connection {
			g.Connections[i].Label = req.Body.Label
			return gen.RenameConnection200JSONResponse(g.Connections[i]), nil
		}
	}
	return gen.RenameConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// BeginConnectionOAuth checks the step-up over the body and answers with AuthorizeURL and a flow.
func (g *Gateway) BeginConnectionOAuth(_ context.Context, req gen.BeginConnectionOAuthRequestObject) (gen.BeginConnectionOAuthResponseObject, error) {
	body := map[string]any{}
	if req.Body != nil {
		raw, _ := json.Marshal(req.Body)
		_ = json.Unmarshal(raw, &body)
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/connections/{connection}/oauth",
		Params: map[string]string{"connection": req.Connection}, Body: body}) {
		return gen.BeginConnectionOAuthdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if req.Body != nil {
		g.OAuthBegins = append(g.OAuthBegins, *req.Body)
	} else {
		g.OAuthBegins = append(g.OAuthBegins, gen.BeginConnectionOAuthJSONRequestBody{})
	}
	if g.OAuthRefusal != "" {
		p := Prob("broker_refused", 403, "")
		p.Refusal = &g.OAuthRefusal
		return gen.BeginConnectionOAuthdefaultApplicationProblemPlusJSONResponse{Body: p, StatusCode: 403}, nil
	}
	g.oauthPolls = 0
	u := g.AuthorizeURL
	if u == "" {
		u = "https://slack.com/oauth/v2/authorize?client_id=Iv1.fake&state=brk.con.x"
	}
	out := gen.BeginConnectionOAuth200JSONResponse{AuthorizeUrl: u, Broker: "brk_fake"}
	if v := cmp.Or(deref(g.OAuthBegins[len(g.OAuthBegins)-1].Variant), g.OAuthRuns); v != "" {
		out.Variant = &v
	}
	if g.OAuthMore {
		out.AsksMore = &g.OAuthMore
	}
	if !g.OAuthNoFlow {
		flow, exp := "oaf_AAAAAAAAAAAAAAAAAAAAAA", time.Now().Add(10*time.Minute)
		out.Flow, out.ExpiresAt = &flow, &exp
	}
	return out, nil
}

// GetConnectionOAuthFlow answers from OAuthPoll.
func (g *Gateway) GetConnectionOAuthFlow(_ context.Context, req gen.GetConnectionOAuthFlowRequestObject) (gen.GetConnectionOAuthFlowResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if req.Flow != "oaf_AAAAAAAAAAAAAAAAAAAAAA" || g.OAuthPoll == nil {
		return gen.GetConnectionOAuthFlowdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	g.oauthPolls++
	status, result, reason := g.OAuthPoll(g.oauthPolls)
	out := gen.GetConnectionOAuthFlow200JSONResponse{Flow: req.Flow, Connection: req.Connection, Status: "pending",
		ExpiresAt: time.Now().Add(time.Minute)}
	if status == "not_found" {
		return gen.GetConnectionOAuthFlowdefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
	}
	if status != "" {
		out.Status = status
	}
	if result != "" {
		r := result
		out.Result = &r
	}
	if reason != "" {
		out.Reason = &reason
	}
	if g.OAuthDetail != "" {
		out.Detail = &g.OAuthDetail
	}
	return out, nil
}

// CheckConnection plays the broker's identity probe: ok with the stored account, or failing with change_required
// when the connection has no account.
func (g *Gateway) CheckConnection(_ context.Context, req gen.CheckConnectionRequestObject) (gen.CheckConnectionResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for i, c := range g.Connections {
		if c.Id == req.Connection || c.Label == req.Connection {
			if g.SlotCheck != nil && req.Body != nil && req.Body.Slot != nil && *req.Body.Slot == g.SlotCheck.Slot {
				c.SlotCheck = g.SlotCheck
				return gen.CheckConnection200JSONResponse(c), nil
			}
			now := time.Now().UTC().Truncate(time.Second)
			g.Connections[i].HealthCheckedAt = &now
			if c.AccountId == nil {
				code := "change_required"
				g.Connections[i].Health, g.Connections[i].HealthCode = gen.ConnectionHealthFailing, &code
			} else {
				g.Connections[i].Health, g.Connections[i].HealthCode = gen.ConnectionHealthOk, nil
			}
			return gen.CheckConnection200JSONResponse(g.Connections[i]), nil
		}
	}
	return gen.CheckConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// AdoptConnection adopts a connection after a step-up.
// ListConnectors answers Connectors.
func (g *Gateway) ListConnectors(context.Context, gen.ListConnectorsRequestObject) (gen.ListConnectorsResponseObject, error) {
	l := g.Connectors
	if l.DefaultScope == "" && !g.NoDefaultScope {
		l.DefaultScope = gen.ConnectorListDefaultScopeShared
	}
	return gen.ListConnectors200JSONResponse(l), nil
}

// CreateConnection checks the step-up and creates the connection; a config host that isn't well-known is refused.
func (g *Gateway) CreateConnection(_ context.Context, req gen.CreateConnectionRequestObject) (gen.CreateConnectionResponseObject, error) {
	if req.Body.Confirmation != nil {
		return g.createConfirmed(req)
	}
	raw, _ := json.Marshal(req.Body)
	var body any
	_ = json.Unmarshal(raw, &body)
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{Method: "POST", Route: "/v1/admin/connections", Body: body}) {
		return gen.CreateConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	if g.Confirm.Required {
		pr := Prob("invalid_input", 400, "the broker's host requires an owner's passkey confirmation for every new connection")
		refusal := brokerlocal.CodeConfirmationRequired
		pr.Refusal = &refusal
		return gen.CreateConnectiondefaultApplicationProblemPlusJSONResponse{Body: pr, StatusCode: 400}, nil
	}
	if req.Body.Config != nil {
		host := (*req.Body.Config)["host"]
		known := false
		for _, it := range g.Connectors.Items {
			if it.Connector == req.Body.Connector && it.Config != nil {
				for _, f := range *it.Config {
					for _, p := range ptrSlice(f.WellKnown) {
						known = known || manifest.MatchWellKnown(p, host)
					}
				}
			}
		}
		if !known {
			pr := Prob("invalid_input", 400, "this host isn't run by the provider")
			refusal := brokerlocal.CodeFenceRequiresLocal
			pr.Refusal = &refusal
			return gen.CreateConnectiondefaultApplicationProblemPlusJSONResponse{Body: pr, StatusCode: 400}, nil
		}
	}
	g.mu.Lock()
	g.Creates = append(g.Creates, *req.Body)
	g.mu.Unlock()
	c := gen.Connection{Id: "con_created00000000000000000", Label: req.Body.Label, Connector: req.Body.Connector, ConnectorMajor: 1,
		BrokerGroup: req.Body.BrokerGroup, Status: gen.ConnectionStatusActive, Scope: gen.ConnectionScopeShared, Config: req.Body.Config}
	return gen.CreateConnection201JSONResponse(c), nil
}

func ptrSlice(p *[]string) []string {
	if p == nil {
		return nil
	}
	return *p
}

func (g *Gateway) AdoptConnection(_ context.Context, req gen.AdoptConnectionRequestObject) (gen.AdoptConnectionResponseObject, error) {
	body := map[string]any{"label": req.Body.Label, "scope": string(req.Body.Scope), "record": req.Body.Record}
	if req.Body.Shortcut != nil {
		body["shortcut"] = string(*req.Body.Shortcut)
	}
	if req.Body.Owner != nil {
		body["owner"] = *req.Body.Owner
	}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{
		Method: "POST", Route: "/v1/admin/connections/{connection}/adopt",
		Params: map[string]string{"connection": req.Connection}, Body: body,
	}) {
		return gen.AdoptConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	g.Adopts = append(g.Adopts, *req.Body)
	g.mu.Unlock()
	for _, c := range g.Connections {
		if c.Id == req.Connection || c.Label == req.Connection {
			c.Label, c.Status, c.Scope = req.Body.Label, gen.ConnectionStatusActive, gen.ConnectionScope(req.Body.Scope)
			return gen.AdoptConnection200JSONResponse(c), nil
		}
	}
	return gen.AdoptConnectiondefaultApplicationProblemPlusJSONResponse{Body: Prob("not_found", 404, ""), StatusCode: 404}, nil
}

// GetSealTarget returns g.SealTarget with a number of its own, which is good until the next one is given.
func (g *Gateway) GetSealTarget(context.Context, gen.GetSealTargetRequestObject) (gen.GetSealTargetResponseObject, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	number := make([]byte, hpke.NumberSize)
	_, _ = rand.Read(number)
	g.SealTarget.Number = base64.RawURLEncoding.EncodeToString(number)
	t := g.SealTarget
	if g.OnSealTarget != nil {
		g.OnSealTarget(&g.SealTarget)
	}
	return gen.GetSealTarget200JSONResponse(t), nil
}

// PutConnectionCredential records a sealed credential after a step-up.
func (g *Gateway) PutConnectionCredential(_ context.Context, req gen.PutConnectionCredentialRequestObject) (gen.PutConnectionCredentialResponseObject, error) {
	body := map[string]any{"broker": req.Body.Broker, "slot": req.Body.Slot, "op": string(req.Body.Op), "sealed": req.Body.Sealed, "number": req.Body.Number}
	if !g.checkStepUp(req.Params.KelsoStepUp, kelso.StepUpRequest{
		Method: "POST", Route: "/v1/admin/connections/{connection}/credentials",
		Params: map[string]string{"connection": req.Connection}, Body: body,
	}) {
		return gen.PutConnectionCredentialdefaultApplicationProblemPlusJSONResponse{Body: Prob("step_up_required", 401, ""), StatusCode: 401}, nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.EntriesEnded > 0 {
		g.EntriesEnded--
		g.SealTarget.Number = ""
	}
	if req.Body.Number != g.SealTarget.Number {
		p, ended := Prob("broker_refused", 400, ""), grant.RefusalEntryEnded
		p.Refusal = &ended
		return gen.PutConnectionCredentialdefaultApplicationProblemPlusJSONResponse{Body: p, StatusCode: 400}, nil
	}
	g.Puts = append(g.Puts, *req.Body)
	label := "octocat"
	return gen.PutConnectionCredential200JSONResponse{Slot: req.Body.Slot, AccountLabel: &label}, nil
}

// TestPolicy records the request and returns g.TestResult.
func (g *Gateway) TestPolicy(_ context.Context, req gen.TestPolicyRequestObject) (gen.TestPolicyResponseObject, error) {
	g.mu.Lock()
	g.Tests = append(g.Tests, *req.Body)
	g.mu.Unlock()
	if g.Policy.OnTest != nil {
		g.Policy.OnTest()
	}
	return gen.TestPolicy200JSONResponse(g.TestResult), nil
}

// ExplainPolicy records the request and returns g.Explanation.
func (g *Gateway) ExplainPolicy(_ context.Context, req gen.ExplainPolicyRequestObject) (gen.ExplainPolicyResponseObject, error) {
	g.mu.Lock()
	g.Explains = append(g.Explains, *req.Body)
	g.mu.Unlock()
	return gen.ExplainPolicy200JSONResponse(g.Explanation), nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// elevatedStepUp is the step-up header the middleware puts on a request setup mode elevates: random, so no client
// can send it.
func (g *Gateway) elevatedStepUp() string { return g.setupStepUp }
