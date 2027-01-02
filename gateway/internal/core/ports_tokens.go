package core

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
)

// This file adds the token service's REST-facing ports: AuthorizationServer and TokenAdmin, both implemented by
// gateway/internal/tokens. It is an addition to the ports of ports.go and follows the same rules; the HTTP handlers
// stay thin and delegate here.

// ---------------------------------------------------------------------------------------------------------------
// OAuth authorization server (05 Authorization server)
// ---------------------------------------------------------------------------------------------------------------

// NonceWanted is the cause of an error that refuses a DPoP proof only for its server nonce: nonces are per workspace,
// so the answer carries one of the workspace the refused token belongs to.
type NonceWanted struct{ Workspace WorkspaceID }

func (*NonceWanted) Error() string { return "a current DPoP nonce is required" }

// NonceWorkspace is the workspace whose nonce answers err: the refused token's, or home for a proof that came without
// one (a web session's).
func NonceWorkspace(err error, home WorkspaceID) WorkspaceID {
	var w *NonceWanted
	if errors.As(err, &w) {
		return w.Workspace
	}
	return home
}

// AuthorizationServer is the gateway's OAuth 2.x authorization server: RFC 8414 and RFC 9728 metadata, device
// authorization (RFC 8628) with the confirm page's lookup and decision, the token endpoint (device code, token
// exchange, refresh, authorization code), the authorization endpoint (code + PKCE S256), revocation (RFC 7009) and
// the token-signing JWKS.
//
// Errors: the /oauth2/* methods (DeviceAuthorization, Token, Authorize, Revoke) return *OAuthError, which the HTTP
// layer renders as an RFC 6749 error body with OAuthError.Status (and the DPoP-Nonce header when set). The /v1 methods
// return *kelso.Error like every other port.
type AuthorizationServer interface {
	// Metadata is the RFC 8414 document for /.well-known/oauth-authorization-server.
	Metadata(ctx context.Context, wsp WorkspaceID) (map[string]any, error)
	// ProtectedResourceMetadata is the RFC 9728 document for resource "v1" or "mcp".
	ProtectedResourceMetadata(ctx context.Context, wsp WorkspaceID, resource string) (map[string]any, error)
	// JWKS is the token-signing key set: the staged, active and still-verifying retiring keys.
	JWKS(ctx context.Context, wsp WorkspaceID) (json.RawMessage, error)
	// DPoPNonce is the current server nonce (RFC 9449 §8, §9). The HTTP layer sends it as DPoP-Nonce on every response
	// that refuses a proof with use_dpop_nonce (TokenService.VerifyAccess returns invalid_dpop, detail
	// "use_dpop_nonce").
	DPoPNonce(ctx context.Context, wsp WorkspaceID) (string, error)
	// DeviceAuthorization starts RFC 8628 device authorization (POST /oauth2/device_authorization).
	DeviceAuthorization(ctx context.Context, wsp WorkspaceID, req DeviceAuthorizationRequest) (DeviceAuthorizationGrant, error)
	// Token is the token endpoint (POST /oauth2/token).
	Token(ctx context.Context, wsp WorkspaceID, req TokenRequest) (TokenResult, error)
	// Authorize handles GET /oauth2/authorize. p is the caller's web session principal, nil when there is none.
	// It sends errors back to the client, or asks for the consent page (an Interaction).
	Authorize(ctx context.Context, wsp WorkspaceID, p *Principal, req AuthorizeRequest) (AuthorizeResult, error)
	// DescribeAuthorization is what the consent page shows of an authorization request. p must be a user with a
	// web session.
	DescribeAuthorization(ctx context.Context, p Principal, req AuthorizeRequest) (AuthorizationConsent, error)
	// DecideAuthorization is the consent page's answer: allowing (after a passkey step-up the caller checked)
	// issues a code; denying sends access_denied. Either way the result is the redirect back to the client.
	DecideAuthorization(ctx context.Context, p Principal, req AuthorizeRequest, d AuthorizationDecision) (AuthorizeResult, error)
	// StartRemoteSignIn is a CLI device announcing a copy-the-code sign-in (`kelso login --admin --remote`) for the
	// PKCE challenge it will send: the ticket it returns goes into the authorization request as kelso_ticket, and the
	// copy-the-code redirect needs one, from the device the code is bound to, at most 10 minutes old. p must be a
	// device; clientAddr is where it called from (shown on the consent page).
	StartRemoteSignIn(ctx context.Context, p Principal, codeChallenge, clientAddr string) (RemoteSignInTicket, error)
	// Revoke is RFC 7009 revocation: a refresh or access token revokes its family. Unknown tokens succeed.
	Revoke(ctx context.Context, wsp WorkspaceID, token, hint string) error
	// GetDeviceAuthorization looks up a pending device authorization by user code for the confirm page. p must be a
	// user with a web session.
	GetDeviceAuthorization(ctx context.Context, p Principal, userCode string) (DeviceAuthorization, error)
	// DecideDeviceAuthorization approves (with a passkey step-up, checked through the Authenticator) or denies a
	// device authorization. p must be a user with a web session. Only the first decision of a code counts; later or
	// concurrent ones get approval_closed.
	DecideDeviceAuthorization(ctx context.Context, p Principal, userCode string, d DeviceDecision) (DeviceAuthorization, error)
}

// OAuthError is an RFC 6749 §5.2 error (also RFC 8628 §3.5 and RFC 9449 codes). Description is safe to show: it
// never contains a token, code or secret.
type OAuthError struct {
	Code        string // e.g. invalid_request, invalid_grant, authorization_pending, use_dpop_nonce
	Description string
	Status      int          // HTTP status: 400 (use_dpop_nonce too, RFC 9449 §8), or 401 for invalid_client and invalid_dpop_proof
	DPoPNonce   string       // a fresh nonce to send as DPoP-Nonce, when the error asks for one
	Problem     problem.Code // the cause's stable code, beside the standard one; "" when there is none
	CanPass     *bool        // with Problem: whether the same request may succeed later as it is
	Detail      string       // with Problem: its safe detail
	History     string       // with Problem: the database's history the answer was read from (37)
	RetryAfter  time.Duration
	Err         error // internal cause; logged, never sent
}

// Error renders the code and description only.
func (e *OAuthError) Error() string {
	if e.Description == "" {
		return "oauth: " + e.Code
	}
	return "oauth: " + e.Code + ": " + e.Description
}

// Unwrap returns the internal cause.
func (e *OAuthError) Unwrap() error { return e.Err }

// AgentPairingRequest names the agent and machine whose local key starts a device-flow pairing.
// Connection is an optional account to offer beside all of the approving person's accounts.
type AgentPairingRequest struct {
	Name       string `json:"name"`
	Machine    string `json:"machine"`
	Connection string `json:"connection,omitempty"`
}

// AgentPairingChoice is the exact reach approved in the browser. Personal includes later personal accounts;
// connection names only the offered account; all includes shared and other people's accessible accounts too.
type AgentPairingChoice struct {
	Reach      string `json:"reach"`
	UntilEnded *bool  `json:"until_ended,omitempty"`
}

// AgentPairing is the public pairing request as known by the gateway, never its secret device code.
type AgentPairing struct {
	AgentPairingRequest
	ID  string `json:"id"`
	JKT string `json:"jkt"`
}

// DeviceAuthorizationRequest is the RFC 8628 §3.1 request.
type DeviceAuthorizationRequest struct {
	ClientID string
	Scope    string
	Pairing  *AgentPairingRequest
	// DPoP is the optional DPoP header; when present its key is bound to the request and the token request must
	// prove the same key. Method and URL are the request's, for the proof's htm and htu.
	DPoP   string
	Method string
	URL    string
	// ClientAddr is the address the request came from (the peer, or the trusted proxy's forwarded client), shown on
	// the confirm page. Empty when unknown.
	ClientAddr string
}

// DeviceAuthorizationGrant is the RFC 8628 §3.2 response. DeviceCode is a secret: it is shown once.
type DeviceAuthorizationGrant struct {
	AgentPairing    bool
	DeviceCode      string
	UserCode        string // XXXX-XXXX
	VerificationURI string
	// VerificationURIComplete stays empty: a link with the code in it skips the user's comparison of the code on the
	// device with the code on the confirm page (RFC 8628 §5.4), so the user types the code.
	VerificationURIComplete string
	ExpiresIn               int // seconds
	Interval                int // seconds
}

// TokenRequest is a token endpoint request: the TokenForm fields of the OpenAPI spec, the DPoP header, and the
// method and URL the proof must name.
type TokenRequest struct {
	Assertion           string
	GrantType           string
	DeviceCode          string
	ClientID            string
	RefreshToken        string
	Code                string
	CodeVerifier        string
	RedirectURI         string
	SubjectToken        string
	SubjectTokenType    string
	ActorToken          string
	ActorTokenType      string
	Resource            string
	Scope               string
	ClientAssertion     string
	ClientAssertionType string
	KelsoConstraints    string // JSON: {"connections":[…],"ops":[…],"ttl":"1h","ip_allow":[…]}
	KelsoSession        string // "new", a ws_ id to join, or empty to inherit
	KelsoSessionTaint   string // "", "none", "base" or "high"
	KelsoTaintFrom      string // with KelsoSession "child": space-separated evt_ and itm_ references and fh_ handles

	DPoP   string // the DPoP header, empty if none
	Method string // "POST"
	URL    string // the request URL (htu)
	// ClientAddr is the address the request came from, as for DeviceAuthorizationRequest; it is recorded as a
	// device's or agent's last use. Empty when unknown.
	ClientAddr string
}

// TokenResult is the RFC 6749 §5.1 response plus the kelso fields. The HTTP layer sends DPoPNonce as the DPoP-Nonce
// header.
type TokenResult struct {
	AccessToken     string
	TokenType       string // "DPoP" or "Bearer"
	ExpiresIn       int    // seconds
	RefreshToken    string // empty when the family isn't refreshable
	Scope           string
	IssuedTokenType string // token exchange only
	Session         SessionID
	AccessEnds      time.Time // when the access ends if nothing more happens; zero for never
	DPoPNonce       string
	History         string // only to a managing app: the database's history the answer was read from (37)
}

// AuthorizeRequest is the authorization request (GET /oauth2/authorize).
type AuthorizeRequest struct {
	ResponseType        string
	ClientID            string
	RedirectURI         string
	CodeChallenge       string
	CodeChallengeMethod string
	State               string
	Scope               string
	Resource            string
	Level               Level  // "" means standard
	DPoPJKT             string // dpop_jkt (RFC 9449 §10): the key that must redeem the code
	Ticket              string // kelso_ticket: StartRemoteSignIn's ticket, required for the copy-the-code redirect
	// TTL is kelso_ttl, the length of the admin session (level top only; 05 Access levels): the top family ends this
	// long after the code is redeemed. 0 is the default (the top access token's lifetime, 15 minutes); at most the
	// operator's cap (TopSession.Max).
	TTL time.Duration
}

// TopSession is what the consent page offers for the length of an admin session (level top): the default, the
// operator's cap, and the length the request asked for (kelso_ttl; 0 when it asked for none).
type TopSession struct {
	Default   time.Duration
	Max       time.Duration
	Requested time.Duration
}

// RemoteSignInTicket is StartRemoteSignIn's answer. Check is the short value the terminal and the consent page
// both show, derived from the PKCE challenge.
type RemoteSignInTicket struct {
	Ticket    string
	Check     string
	ExpiresAt time.Time
}

// RemoteSignIn is what the consent page shows of a copy-the-code request: the device that started it, from where
// and when, and the check value its terminal shows.
type RemoteSignIn struct {
	AskedFrom        string
	AskedAt          time.Time
	DeviceSignedInAt time.Time
	Check            string
}

// Interactions Authorize may ask for before it can issue a code.
const (
	// InteractionSignIn: there is no web session; sign in and repeat the request.
	InteractionSignIn = "sign_in"
	// InteractionConsent: a signed-in user confirms the request on the consent page with a passkey step-up.
	InteractionConsent = "consent"
)

// AuthorizationConsent is an authorization request as the consent page shows it. Error is set (and Resource, Level
// and Scopes are not) when the request is refused with an error the client is sent back with.
type AuthorizationConsent struct {
	ClientID    string
	ClientName  string
	RedirectURI string
	Resource    string
	Level       Level
	Scopes      []string
	Device      string // the name of the user's signed-in device the code is bound to (dpop_jkt), if any
	// Remote is set for the copy-the-code redirect (the browser on another machine than the CLI).
	Remote *RemoteSignIn
	Error  string
	// Connections are the connections a registered app may use, for the user to untick; empty for kelso's own clients.
	Connections []ConsentConnection
	// Rules are the grant rules the user's consent to the app holds now (connector ids); empty for a first consent.
	Rules []string
	// TopSession is set for the top level: the session lengths the user may choose from.
	TopSession *TopSession
}

// ConsentConnection is a connection on the consent page.
type ConsentConnection struct {
	ID       ConnectionID
	Service  string
	Label    string
	Selected bool
}

// AuthorizationDecision is the consent page's answer. PasskeyAt is when the passkey step-up bound to an allow was
// made (zero for a deny).
type AuthorizationDecision struct {
	Allow     bool
	PasskeyAt time.Time
	// Connections are the connections the user left ticked for a registered app; nil when none were shown. The consent
	// records them (AppRegistry.Consent).
	Connections []ConnectionID
	// Rules are the connectors whose connections the user adds later join the app's grant; nil keeps the rules of
	// the consent before.
	Rules []string
}

// AuthorizeResult is either a redirect back to the client (RedirectURI, carrying code or error, state and iss) or an
// interaction the user must complete in the web UI first (Interaction, RedirectURI empty).
type AuthorizeResult struct {
	RedirectURI string
	Interaction string
}

// DeviceAuthorization is a device authorization as the confirm page sees it (never the device code).
type DeviceAuthorization struct {
	Pairing    *AgentPairing `json:"pairing,omitempty"`
	UserCode   string        `json:"user_code"`
	ClientID   string        `json:"client_id"`
	ClientName string        `json:"client_name"` // the registered client's display name
	Scopes     []string      `json:"scopes"`
	Status     string        `json:"status"`     // pending | approved | denied | consumed | expired
	CreatedAt  time.Time     `json:"created_at"` // when the device asked: the page shows "was this you, just now?"
	ExpiresAt  time.Time     `json:"expires_at"`
	// ClientAddress is the address the device request came from, raw; empty when unknown.
	ClientAddress string `json:"client_address,omitempty"`
}

// DeviceDecision is the confirm page's decision. Approve needs StepUp, a passkey assertion bound to the request
// hash the token service computes itself from the user code, verdict and device name (tokens.DeviceDecisionHash
// documents the exact request the page asks its challenge for); deny needs only the session.
type DeviceDecision struct {
	Pairing    *AgentPairingChoice
	Verdict    string // "approve" | "deny"
	DeviceName string
	// Scopes narrows an approval to these scopes (a non-empty subset of the request's within the approver's
	// roles); nil grants them all.
	Scopes []string
	StepUp *StepUpAssertion
}

// ---------------------------------------------------------------------------------------------------------------
// Token administration (05 Act chains, Work sessions)
// ---------------------------------------------------------------------------------------------------------------

// TokenAdmin manages the caller's token families, agents and work sessions (/v1/tokens, /v1/agents,
// /v1/sessions). Every method sees only what p may: families, agents and sessions in p's own lineage (rooted at p
// for a user's web session; p's family and its descendants for a token). Anything else is not_found.
type TokenAdmin interface {
	// ListFamilies lists the families p can see.
	ListFamilies(ctx context.Context, p Principal, page TokenPage) ([]TokenFamily, string, error)
	// RevokeFamilyAs revokes a family p can see and its subtree (narrowing: a session suffices).
	RevokeFamilyAs(ctx context.Context, p Principal, fam FamilyID) error
	// ListAgents lists the active agents registered under p.
	ListAgents(ctx context.Context, p Principal, page TokenPage) ([]AgentRecord, string, error)
	// CreateAgent registers an agent principal under p with the RFC 7638 thumbprint of its DPoP key (05 Agent identity,
	// step 2). p is a user's web session, a device or an agent token, never an app.
	// bundles are the ids of the person's access bundles it is authorized from: a note, which gives nothing.
	CreateAgent(ctx context.Context, p Principal, name, jkt string, bundles ...string) (AgentRecord, error)
	// DeleteAgent revokes an agent p registered (or one in p's tree) and every family it holds.
	DeleteAgent(ctx context.Context, p Principal, agent AgentID) error
	// CreateSession creates a work session (users and devices only; an app gets insufficient_scope, an agent session_inherit_required).
	CreateSession(ctx context.Context, p Principal, req SessionRequest) (WorkSession, error)
	// GetSession returns a work session in p's lineage.
	GetSession(ctx context.Context, p Principal, id SessionID) (WorkSession, error)
	// CloseSession closes a work session in p's lineage.
	CloseSession(ctx context.Context, p Principal, id SessionID) error
}

// TokenPage is a page request: Limit 0 means the default (50), at most 200; Cursor is the previous page's cursor.
type TokenPage struct {
	Limit  int
	Cursor string
}

// TokenFamily is the API view of a token family (never a secret).
type TokenFamily struct {
	ID          FamilyID    `json:"id"`
	Principal   PrincipalID `json:"principal"`
	Parent      FamilyID    `json:"parent,omitempty"`
	Level       Level       `json:"level"`
	Scopes      []string    `json:"scopes"`
	Constraints Constraints `json:"constraints"`
	// LimitsUnreadable: this gateway can't read the limits stored for it and refuses it. Constraints then allow nothing.
	LimitsUnreadable bool       `json:"limits_unreadable,omitempty"`
	Reach            string     `json:"reach"`
	Follows          []Named    `json:"-"`
	Session          SessionID  `json:"session,omitempty"`
	ClientID         string     `json:"client_id,omitempty"`
	DPoP             bool       `json:"dpop"`
	CreatedAt        time.Time  `json:"created_at"`
	ExpiresAt        time.Time  `json:"expires_at,omitzero"` // zero: never
	RevokedAt        *time.Time `json:"revoked_at,omitempty"`
}

// AgentRecord is the API view of an agent principal.
type AgentRecord struct {
	ID        AgentID     `json:"id"`
	Name      string      `json:"name"`
	Parent    PrincipalID `json:"parent"`
	JKT       string      `json:"jkt"`
	CreatedAt time.Time   `json:"created_at"`
}

// SessionRequest creates a work session: an optional starting taint and TTL (default 24 h, at most 7 days).
type SessionRequest struct {
	Taint Taint
	TTL   time.Duration
}

// WorkSession is the API view of a work session.
type WorkSession struct {
	ID        SessionID  `json:"id"`
	Taint     Taint      `json:"taint"`
	ConfMax   string     `json:"conf_max"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt time.Time  `json:"expires_at"`
	ClosedAt  *time.Time `json:"closed_at,omitempty"`
}

// EndingAccess is an access whose end is near, with the name of who holds it: a device, an agent or an app.
type EndingAccess struct {
	Holder      string
	Name        string
	End         AccessEnd
	OfWorkspace bool // of an agent of the workspace, which its owners and admins look after
}

// NearEnd is an end that a person is told of through their own channel, once.
type NearEnd struct {
	EndingAccess
	Family FamilyID
	Told   bool // of this end
	Notice int  // how many notices of an end there were before
}

// EndedAccess is an access that ended by itself.
type EndedAccess struct {
	Holder string
	Name   string
	At     time.Time
	Reason problem.Code // authorization_inactive or authorization_expired
	// OfWorkspace is as for EndingAccess.
	OfWorkspace bool
}

// ---------------------------------------------------------------------------------------------------------------
// Signed-in devices and agents (22 Screens: Account; /v1/me/devices, /v1/agents/{agent}/login)
// ---------------------------------------------------------------------------------------------------------------

// DeviceAdmin shows a user, in the web admin, what is signed in on their behalf, and lets them sign it out or
// issue an agent a login. Every method takes a user's web session.
type DeviceAdmin interface {
	// ListSignedIn lists the user's active devices and agents that hold a live token family.
	ListSignedIn(ctx context.Context, p Principal) ([]SignedInDevice, error)
	// RevokeSignedIn signs out a device (and removes its agents) or removes an agent, revoking every family each
	// holds with their subtrees.
	RevokeSignedIn(ctx context.Context, p Principal, id PrincipalID) error
	// KeepAccess says how long the accesses the user gave to a holder last: a device, an agent or an app of theirs.
	KeepAccess(ctx context.Context, p Principal, holder string, how Keep) (AccessEnd, error)
	// AccessEnds says when the accesses end that a user gave, by holder. The caller has checked who asks.
	AccessEnds(ctx context.Context, wsp WorkspaceID, user UserID) (map[string]AccessEnd, error)
	// EndingSoon lists the accesses of the person p whose end is near, the nearest first. An agent or an app gets none.
	EndingSoon(ctx context.Context, p Principal) ([]EndingAccess, error)
	// StateWithoutAgent states of a device of the user that no AI agent or model is behind it, or takes that back.
	StateWithoutAgent(ctx context.Context, p Principal, device PrincipalID, stated bool) error
	// OwnAccess says when the access ends that p itself holds, nil when it has none of its own: a web session, a token without
	// renewal, and what was lent.
	OwnAccess(ctx context.Context, p Principal) (*AccessEnd, error)
	// AskedAbout lists the agents of the workspace about which the person p is asked, and for 7 days those about which somebody else
	// is asked now. An agent or an app gets none.
	AskedAbout(ctx context.Context, p Principal) ([]AskedAbout, error)
	// Ended lists the accesses of the person p that ended by themselves and that they haven't seen as ended, the latest first.
	// An agent or an app gets none.
	Ended(ctx context.Context, p Principal) ([]EndedAccess, error)
	// EndSeen says that the user has seen that the accesses of a holder ended.
	EndSeen(ctx context.Context, p Principal, holder string) error
	// CreateAgentLogin mints login families for an agent that p registered: the user's web session, or a signed-in CLI of theirs.
	// The agent then belongs to the user.
	CreateAgentLogin(ctx context.Context, p Principal, agent AgentID, req AgentLoginRequest) (AgentLogin, error)
	// ResetAgentKey ends every token of an agent of the user, pauses its watches, and returns a code with which its machine binds a
	// new key to its accesses.
	ResetAgentKey(ctx context.Context, p Principal, agent AgentID) (AgentKeyCode, error)
	// BindAgentKey binds the key that req proves to an agent that waits for one. Nobody is signed in: the code is what allows it.
	BindAgentKey(ctx context.Context, wsp WorkspaceID, agent AgentID, req AgentKeyRequest) ([]AgentLogin, error)
	// AgentLimits returns what an agent of the user may do with its own logins.
	AgentLimits(ctx context.Context, p Principal, agent AgentID) (AgentLimits, error)
	// SetAgentLimits replaces them in all its own logins at once, if they are still of version. A change that gives any of them
	// more needs a step-up (stepped); one that only takes away doesn't.
	SetAgentLimits(ctx context.Context, p Principal, agent AgentID, version string, want LimitsOfAgent, stepped bool) (AgentLimits, error)
	// OfferAgent offers an agent of the user to the workspace (05 Handing an agent over), in place of an earlier offer. The HTTP layer
	// has verified the step-up: it is the user's consent, and nothing else stands in for it.
	OfferAgent(ctx context.Context, p Principal, agent AgentID, req AgentOfferRequest) (AgentOffered, error)
	// WithdrawAgentOffer takes an offer back that nobody has accepted yet, conflict without one.
	WithdrawAgentOffer(ctx context.Context, p Principal, agent AgentID) error
}

// LimitsOfAgent is what a person lets an agent's own logins do.
type LimitsOfAgent struct {
	PersonalOnly bool                // with no list, all of the person's own accounts, later ones too
	Connections  []string            // ids; nil: every connection the user can use, later ones too
	May          map[string][]string // as Constraints.May, by an id in Connections
	ReadOnly     bool                // without the right to change anything
}

// AgentLimits is what an agent's own logins may do now, together. Version names exactly this state.
type AgentLimits struct {
	LimitsOfAgent
	Differ    bool    // its logins don't all have the same limits
	Following bool    // one of them follows access bundles, also when none is left: Connections can only be reduced
	Follows   []Named // those bundles; Connections has what is in them now
	Version   string
}

// AgentKeyCode is the code for a new key of an agent. It works once, until ExpiresAt.
type AgentKeyCode struct {
	Code      string
	ExpiresAt time.Time
}

// AgentKeyRequest redeems an AgentKeyCode. DPoP is a proof by the new key over the request.
type AgentKeyRequest struct {
	Code, DPoP, Method, URL string
}

// Keep is what a person can say about how long an access of theirs lasts (05 The clock).
type Keep int

const (
	// KeepNow counts as a use now.
	KeepNow Keep = iota + 1
	// KeepUntilEnded lifts the default limit without use: only the person ends the access, or a maximum of whoever runs kelso.
	KeepUntilEnded
	// KeepByDefault lets the default limit hold again, from now on.
	KeepByDefault
	// KeepWithoutChosenEnd takes the end off that the person chose for an agent's login. The other limits hold.
	KeepWithoutChosenEnd
)

// AccessEnd is when an access ends if nothing more happens.
type AccessEnd struct {
	At         *time.Time    // nil: never
	UnlessUsed bool          // each use moves At
	Soon       bool          // near enough to tell its person
	Kept       bool          // KeepUntilEnded
	Chosen     bool          // the person chose an end for this login of an agent, and may take it off
	LimitedBy  LimitedBy     // whose limit At comes from, "" without one
	IdleLimit  time.Duration // the time without use that ends it, when UnlessUsed
}

// WorkspaceIdle is the workspace's time without use where that ends the access, 0 otherwise. A notice names it.
func (e AccessEnd) WorkspaceIdle() time.Duration {
	if e.LimitedBy != LimitedByWorkspace || !e.UnlessUsed {
		return 0
	}
	return e.IdleLimit
}

// LimitedBy says whose limit ends an access.
type LimitedBy string

// Those who can limit an access (05 The clock).
const (
	LimitedByPerson    LimitedBy = "person"
	LimitedByOperator  LimitedBy = "operator" // the 30 days that hold when nobody set anything included
	LimitedByWorkspace LimitedBy = "workspace"
)

// What a login reaches, chosen when it is made (token_families.reach).
const (
	ReachPersonal = "personal" // all of the person's own accounts, later ones too; no shared accounts
	ReachFixed    = "fixed"    // the connections in its list, no later one
	ReachAll      = "all"      // every connection its person can use, later ones too
	// ReachBundles is a login that follows access bundles: what is in them now, and the connections of its own list.
	ReachBundles = "bundles"
)

// SignedInDevice is a device or an agent with what its live families allow.
type SignedInDevice struct {
	ID               PrincipalID
	Kind             string // "device" | "agent"
	Name             string
	Parent           PrincipalID // agents
	AppName          string      // agents: the app that registered it, "" if none did
	ClientID         string
	ClientName       string
	CreatedAt        time.Time
	LastUsedAt       *time.Time
	LastAddress      string
	Level            Level
	Scopes           []string
	Connections      []string            // ids; nil: no fixed list (personal reach may apply), empty: it reaches none
	May              map[string][]string // as Constraints.May, its families together
	ConnectionLabels map[string]string   // the present labels of Connections, by id, of those the user can use
	Reach            string              // ReachFixed, ReachAll, ReachPersonal or ReachBundles; named connections may stand beside personal reach
	Follows          []Named             // the access bundles its logins follow
	Bundles          []Named             // agents: the access bundles they were authorized from
	ExpiresAt        *time.Time
	Families         int
	Access           *AccessEnd // nil: it holds none of its own, but was lent one
	// WithoutAgentAt is when the user stated of a device that no AI agent is behind it; nil: not stated.
	WithoutAgentAt *time.Time
	// Stopped: somebody closed the work session of all its families, so none of them works or is renewed again.
	Stopped bool
	// LimitsUnreadable: this gateway can't read the limits stored for one of its families, or for one that family was lent from,
	// and refuses that family. Connections and May are about the others.
	LimitsUnreadable bool
	// Offer is the open offer of this agent to the workspace, nil without one.
	Offer                    *AgentOffer
	HandoverNamedConnections bool // a living own login has per-connection action caps
	// AwaitsKey: the agent was reset, and nothing of it works before its machine has entered the code (BindAgentKey).
	AwaitsKey bool
}

// WorkspaceAgentAdmin is for the agents that belong to the workspace and have no person behind them (05 Agents of the workspace). The
// caller is an owner or admin, and the HTTP layer has verified the step-up of whatever gives one of them more.
type WorkspaceAgentAdmin interface {
	ListWorkspaceAgents(ctx context.Context, p Principal) ([]WorkspaceAgent, error)
	// CreateWorkspaceAgent makes the agent with its access, in one step. The caller is who is responsible for it.
	CreateWorkspaceAgent(ctx context.Context, p Principal, req WorkspaceAgentRequest) (AgentLogin, error)
	// SetWorkspaceAgentChoice replaces the connections it was given. It holds from the agent's next use on. A choice that gives it
	// anything more needs a step-up (stepped); one that only takes away doesn't.
	SetWorkspaceAgentChoice(ctx context.Context, p Principal, agent AgentID, c ConnectionChoice, stepped bool) (WorkspaceAgent, error)
	// ResetWorkspaceAgentKey is ResetAgentKey for one of them. One whose access has ended gets a new access with the new key.
	ResetWorkspaceAgentKey(ctx context.Context, p Principal, agent AgentID) (AgentKeyCode, error)
	// EndWorkspaceAgent needs no step-up: stopping an agent mustn't wait for a passkey.
	EndWorkspaceAgent(ctx context.Context, p Principal, agent AgentID) error
	// SetAgentResponsible names another person to ask about it, who gets no right by that.
	SetAgentResponsible(ctx context.Context, p Principal, agent AgentID, user UserID) (WorkspaceAgent, error)

	// ListAgentOffers lists the agents that their persons offer to the workspace (05 Handing an agent over).
	ListAgentOffers(ctx context.Context, p Principal) ([]AgentOffer, error)
	// AcceptAgentOffer makes the agent the workspace's and gives the code for its new key, as ResetAgentKey does.
	AcceptAgentOffer(ctx context.Context, p Principal, agent AgentID, req AgentOfferAnswer) (AgentKeyCode, error)
	DeclineAgentOffer(ctx context.Context, p Principal, agent AgentID, offer string) error
}

// AgentOffer is a person's offer of an agent of theirs to the workspace, while it is open. Given and Scopes are what the agent would
// have: a connection that was removed and a right that no agent of the workspace has are left out.
type AgentOffer struct {
	ID                       string
	Agent                    AgentID
	Name                     string
	By                       UserID
	RequiresNamedConnections bool
	PolicyWarnings           []string
	EveryShared              bool
	Given                    []GivenConnection
	Scopes                   []string
	CreatedAt, ExpiresAt     time.Time
}

// AgentOfferRequest is what a person offers: the agent with these shared connections. With Accept somebody who may accept it too does
// both in one step, and Name is as in AgentOfferAnswer.
type AgentOfferRequest struct {
	Choice ConnectionChoice
	Accept bool
	Name   string
}

// AgentOffered is the open offer, or the code for the agent's new key if it was accepted in the same step.
type AgentOffered struct {
	Offer *AgentOffer
	Code  *AgentKeyCode
}

// AgentOfferAnswer names the offer that is accepted: one that took its place meanwhile isn't. Name, when set, is the agent's from then on.
type AgentOfferAnswer struct{ Offer, Name string }

// ConnectionChoice is what an agent of the workspace is given: the shared connections named (each by its id), or every shared one,
// also those made later. Neither is a mistake of the caller, and never every one.
type ConnectionChoice struct {
	EveryShared bool
	Connections []string
	May         map[string][]string // as Constraints.May, by an id in Connections; not with EveryShared
}

// WorkspaceAgentRequest asks for an agent of the workspace. Login's Connections and May stay empty: its choice is what limits it.
type WorkspaceAgentRequest struct {
	Name, JKT string
	Choice    ConnectionChoice
	Login     AgentLoginRequest
}

// WorkspaceAgentAct is what somebody confirms about an agent of the workspace.
type WorkspaceAgentAct int

const (
	MakeWorkspaceAgent WorkspaceAgentAct = iota + 1
	ChooseForWorkspaceAgent
	ResetWorkspaceAgent
)

// AskedAbout is an agent of the workspace that names a person to ask about it, as that person sees it.
type AskedAbout struct {
	Agent AgentID
	Name  string
	// ChangedAt is when an owner or admin named the person, or somebody in their place. Zero if that is more than 7 days ago or
	// never was.
	ChangedAt time.Time
	// Instead is who is asked now, when the person no longer is.
	Instead string
}

// WorkspaceAgent is one of them as an owner or admin sees it. The device part has no Connections: what it was given is below.
type WorkspaceAgent struct {
	SignedInDevice
	Responsible UserID
	// ResponsibleName is their name, and ResponsibleInactive says that they left or are disabled: then nobody who is here is named.
	ResponsibleName     string
	ResponsibleInactive bool
	EveryShared         bool
	Given               []GivenConnection // without EveryShared
	// LeftOut are the shared connections, given or not, that list who may use them without this agent.
	LeftOut []GivenConnection
	// Drafts is how many drafts it made kelso keeps alive. They stay when it ends.
	Drafts int
}

// GivenConnection is a connection an agent of the workspace was given. Usable is false while the connection is off, or has a list of
// members without the agent.
type GivenConnection struct {
	ID        ConnectionID
	Label     string
	Connector string
	May       []string // nil: no limit of its own
	Usable    bool
}

// AgentLoginRequest is what a web user asks for an agent's login.
type AgentLoginRequest struct {
	Connections []string // ids or labels; nil: every connection the user can use, or with Follow none beside the bundles'
	Follow      []FollowBundle
	May         map[string][]string // as Constraints.May, by a name or id in Connections
	TTL         time.Duration       // 0: no chosen end
	UntilEnded  bool                // as KeepUntilEnded
	Ops         []string            // globs of the ops the agent may call; nil: all
	Scopes      []string            // nil: the default agent scopes within the user's roles
	Resources   []string            // "api", "mcp"; nil: both
	StepUp      *StepUpAssertion
}

// AgentLogin is an issued agent login: the refresh token of each family, by resource path ("/v1", "/mcp").
type AgentLogin struct {
	Agent         AgentRecord
	Scopes        []string
	Connections   []string // what it reaches now, nil for every connection the user can use
	May           map[string][]string
	Reach         string
	Follows       []Named
	Session       SessionID
	ExpiresAt     *time.Time // the chosen end, nil for none
	UntilEnded    bool       // asked for, or the person keeps another login of this agent already
	RefreshTokens map[string]string
}
