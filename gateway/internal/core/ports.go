package core

import (
	"context"
	"crypto"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/mcpwire"
	"viakelso.com/kelso/pkg/tlog"
	"viakelso.com/kelso/screen"
)

// This file lists the ports: the interfaces the other packages implement and the pipeline consumes. Each has an
// in-memory fake in core/fakes. The store is not a port: store.WithWorkspace(ctx, ten, func(q *store.Queries) error) is
// concrete and tested against real Postgres (conformance/testkit).
//
// Errors: every method returns *kelso.Error for expected refusals (wrapped causes stay internal).

// KeyWrapper is the only code that touches key material (pkg/keywrap). Implemented by pkg/keywrap/localfile; workspace
// keys over it by gateway/internal/keys.
type KeyWrapper = keywrap.KeyWrapper

// ---------------------------------------------------------------------------------------------------------------
// Identity (gateway/internal/{webauthn,authn})
// ---------------------------------------------------------------------------------------------------------------

// Authenticator runs step 1 of the pipeline for a request with a web session cookie (users). A request with an access
// token is verified by the TokenService, called by the surface that takes it. Implemented by gateway/internal/authn.
type Authenticator interface {
	// Authenticate returns the principal for r, or kelso.Error unauthenticated / invalid_dpop. Workspace resolution is
	// part of it (the gateway's one workspace).
	Authenticate(ctx context.Context, r *http.Request) (Principal, error)
	// VerifyStepUp checks a fresh passkey assertion bound to the exact request (05 Human authentication):
	// requestHash is SHA-256(JCS({method, route, params, body-without-secrets, expected_version})). Single-use.
	// Returns step_up_required when absent or stale.
	VerifyStepUp(ctx context.Context, p Principal, requestHash [32]byte, assertion StepUpAssertion) error
}

// StepUpAssertion is the WebAuthn assertion sent with a step-up request.
type StepUpAssertion struct {
	ChallengeID string `json:"challenge_id"`
	// Method is "upstream" for a challenge the upstream callback confirmed (ADR-0027 §2.6; the other fields are then
	// empty); empty or "passkey" for a WebAuthn assertion.
	Method            string `json:"method,omitempty"`
	CredentialID      []byte `json:"credential_id"`
	AuthenticatorData []byte `json:"authenticator_data"`
	ClientDataJSON    []byte `json:"client_data_json"`
	Signature         []byte `json:"signature"`
}

// PasskeyKeys gives approvals the registered public key for a passkey credential, so it can verify approval evidence
// with pkg/evidence. Implemented by gateway/internal/authn.
type PasskeyKeys interface {
	PublicKey(ctx context.Context, wsp WorkspaceID, credentialID []byte) (PasskeyKey, error)
}

// OwnerPasskeys gives the tunnel hub and the admin what owner confirmations need from authn (26 Owner-confirmed
// connections): the approver set brokers pin, and WebAuthn request options for a confirmation's challenge.
type OwnerPasskeys interface {
	Approvers(ctx context.Context, wsp WorkspaceID) (brokerlocal.ApproverSet, error)
	ConfirmationOptions(ctx context.Context, challenge []byte, allow [][]byte, ttl time.Duration) (json.RawMessage, error)
}

// ConfirmationHandOffs keeps owner confirmations the CLI hands to a browser (28 Owner confirmations from the CLI): a
// WebAuthn challenge whose challenge is the statement's own, which only the principal that opened it polls and only a
// web session of the same user completes. Implemented by gateway/internal/authn.
type ConfirmationHandOffs interface {
	// OpenConnectionHandOff keeps statement st (checked by the caller: this workspace, unexpired, an active broker) for
	// the browser until exp. Only a principal that may open a step-up may open one.
	OpenConnectionHandOff(ctx context.Context, p Principal, st []byte, summary string, exp time.Time) (ConfirmationHandOffStatus, error)
	// ConnectionHandOffStatus is the opener's poll: not_found for anyone else.
	ConnectionHandOffStatus(ctx context.Context, p Principal, id string) (ConfirmationHandOffStatus, error)
	// ConnectionHandOff is what the browser page of a web session of the same root user confirms: the statement
	// and the WebAuthn request options over its challenge, while the hand-off is pending.
	ConnectionHandOff(ctx context.Context, p Principal, id string) (ConfirmationHandOff, error)
	// CompleteConnectionHandOff verifies the browser's assertion (AuthenticationResponseJSON) over the statement's
	// challenge with one of the user's passkeys and keeps it for the opener. Rate-limited.
	CompleteConnectionHandOff(ctx context.Context, p Principal, id string, credential json.RawMessage, c ClientInfo) error
}

// ConfirmationLifetime is how long an owner confirmation statement is valid (26 Owner-confirmed connections), and so
// the longest a confirmation hand-off waits for the browser (28).
const ConfirmationLifetime = 5 * time.Minute

// Confirmation hand-off states.
const (
	HandOffPending   = "pending"
	HandOffCompleted = "completed"
	HandOffExpired   = "expired"
)

// ConfirmationHandOffStatus is a confirmation hand-off as its opener sees it; Credential is set once completed.
type ConfirmationHandOffStatus struct {
	ChallengeID string
	Status      string
	ExpiresAt   time.Time
	Credential  json.RawMessage
}

// ConfirmationHandOff is what the browser page decodes and signs.
type ConfirmationHandOff struct {
	ChallengeID string
	Statement   []byte
	Options     json.RawMessage // PublicKeyCredentialRequestOptionsJSON over the statement's challenge
	RequestedBy StepUpRequester
	ExpiresAt   time.Time
}

// PasskeyService runs passkey enrolment and sign-in, web sessions, step-up challenges (with the browser hand-off
// for the CLI) and the caller's own passkeys (05 Human authentication, 22 Authentication to the API). Implemented by
// gateway/internal/authn; the REST handlers delegate to it.
//
// AddPasskey and RemovePasskey take the step-up of their own request and verify and spend it themselves; every
// other widening route is checked by the caller with Authenticator.VerifyStepUp.
type PasskeyService interface {
	// EnrolOptions spends a single-use enrol code (first run or recovery) and starts a registration ceremony for
	// the code's user. A wrong, used or expired code is unauthenticated; repeated failures are rate_limited.
	EnrolOptions(ctx context.Context, req EnrolRequest, c ClientInfo) (WebAuthnOptions, error)
	// EnrolComplete registers the passkey and starts a web session. Recovery (the user already had passkeys)
	// removes the old passkeys and ends the user's sessions.
	EnrolComplete(ctx context.Context, resp WebAuthnResponse, c ClientInfo) (SignedIn, error)
	// SignInOptions starts a sign-in with a discoverable credential (no allowCredentials).
	SignInOptions(ctx context.Context, c ClientInfo) (WebAuthnOptions, error)
	// SignIn verifies the assertion and starts a web session.
	SignIn(ctx context.Context, resp WebAuthnResponse, c ClientInfo) (SignedIn, error)
	// SignOut ends the caller's web session, or every session of the user with everywhere.
	SignOut(ctx context.Context, p Principal, everywhere bool) error
	// StepUpOptions issues a single-use challenge bound to the caller and to the exact request req, valid for
	// StepUpLifetime. Only a user's own web session or a CLI device token may ask (forbidden otherwise), and only for a
	// route that takes a step-up (x-kelso-step-up in the OpenAPI document; invalid_input otherwise). The service
	// hashes req itself; requestHash is what the client computed and must match (invalid_input). The summary the
	// user is shown, and that is logged, is derived from the route metadata and req, never supplied by the client.
	StepUpOptions(ctx context.Context, p Principal, req StepUpRequest, requestHash [32]byte) (WebAuthnOptions, error)
	// StepUpStatus is GET /v1/auth/step-up/{challenge_id}: the creating principal polls a step-up it hands off to
	// the browser. not_found for anyone else.
	StepUpStatus(ctx context.Context, p Principal, challengeID string) (StepUpStatus, error)
	// StepUpHandOff is GET /v1/auth/step-up/{challenge_id}/hand-off: the browser page of a web session of the same
	// root user reads what it is asked to confirm and the WebAuthn request options.
	StepUpHandOff(ctx context.Context, p Principal, challengeID string) (StepUpHandOff, error)
	// CompleteStepUpHandOff is POST /v1/auth/step-up/{challenge_id}/hand-off: the browser deposits the assertion it
	// made. It is verified now and stays unconsumed until the bound request presents it. Rate-limited.
	CompleteStepUpHandOff(ctx context.Context, p Principal, a StepUpAssertion, c ClientInfo) error
	// DenyStepUpHandOff is POST /v1/auth/step-up/{challenge_id}/deny: a web session of the same root user ends a
	// pending step-up it didn't ask for (05 Confirmations). It can't be confirmed or used afterwards, the creator's
	// poll answers step_up_denied, and the denial is a stepup.denied audit entry. not_found as for StepUpHandOff.
	DenyStepUpHandOff(ctx context.Context, p Principal, challengeID string, c ClientInfo) error
	// ListPasskeys lists the caller's passkeys.
	ListPasskeys(ctx context.Context, p Principal) ([]Passkey, error)
	// AddPasskeyOptions starts registering another passkey for the caller (a user with a web session).
	AddPasskeyOptions(ctx context.Context, p Principal) (WebAuthnOptions, error)
	// AddPasskey finishes it. su is the step-up of this request (POST /v1/me/passkeys with resp as its body); it
	// is verified and spent here (step_up_required when missing, stale or bound to another request).
	AddPasskey(ctx context.Context, p Principal, resp WebAuthnResponse, su StepUp) (Passkey, error)
	// RemovePasskey removes one of the caller's passkeys and ends the sessions signed in with it. The last one
	// can't be removed (conflict). su is the step-up of DELETE /v1/me/passkeys/{passkey}, verified and spent here.
	RemovePasskey(ctx context.Context, p Principal, id PasskeyID, su StepUp) error
}

// WebSessionCookie is the name of the web session cookie (Secure; HttpOnly; SameSite=Strict; Path=/).
const WebSessionCookie = "__Host-kelso_session"

// StepUpTTL is how long a step-up challenge is valid (05 Step-up).
const StepUpTTL = 120 * time.Second

// AgentLoginStepUpTTL is StepUpTTL when a CLI asks for an agent's login: whoever runs the command often passes the link on to a person
// who isn't watching.
const AgentLoginStepUpTTL = 10 * time.Minute

// StepUpLifetime is how long the challenge for req, asked for by p, is valid.
func StepUpLifetime(p Principal, req StepUpRequest) time.Duration {
	if p.ID.Kind() == ids.KindDevice && req.Method == "POST" && req.Route == "/v1/agents/{agent}/login" {
		return AgentLoginStepUpTTL
	}
	return StepUpTTL
}

// ClientInfo is what the passkey service needs to know about the HTTP request.
type ClientInfo struct {
	RemoteAddr string // the peer address the rate limits count (no port)
	UserAgent  string
	Origin     string // the Origin header
	DPoP       string // the DPoP header: binds a new web session to the key (22); its htu is computed by the service
}

// EnrolRequest starts an enrolment.
type EnrolRequest struct {
	Code        string
	DisplayName string // shown by the authenticator; optional
}

// WebAuthnOptions are ceremony options for the browser.
type WebAuthnOptions struct {
	ChallengeID string          `json:"challenge_id"`
	PublicKey   json.RawMessage `json:"public_key"` // PublicKeyCredential{Creation,Request}OptionsJSON
	// Details (step-up only) are what the request loosens, one line each, in English, unescaped: the lines the
	// logged summary ends with (authn Config.StepUpDetails).
	Details []string `json:"details,omitempty"`
}

// WebAuthnResponse is a ceremony response from the browser.
type WebAuthnResponse struct {
	ChallengeID string          `json:"challenge_id"`
	Name        string          `json:"name,omitempty"` // a new passkey's name
	Credential  json.RawMessage `json:"credential"`     // RegistrationResponseJSON or AuthenticationResponseJSON
}

// SignedIn is a started web session. Cookie is the session secret for the WebSessionCookie; it is returned once
// and stored only as a hash.
type SignedIn struct {
	Principal     Principal
	Handle        string
	DisplayName   string
	Cookie        string
	IdleExpiresAt time.Time
	ExpiresAt     time.Time
}

// Passkey is one of a user's passkeys as the API shows it.
type Passkey struct {
	ID         PasskeyID  `json:"id"`
	Name       string     `json:"name"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Transports []string   `json:"transports,omitempty"`
	// CredentialID is the WebAuthn credential id, for matching the approvers brokers report pinned (26); never
	// serialised.
	CredentialID []byte `json:"-"`
}

// Step-up challenge states seen by the creator.
const (
	StepUpPending   = "pending"   // waiting for the browser
	StepUpCompleted = "completed" // the browser deposited an assertion; Assertion is set
	StepUpExpired   = "expired"
	StepUpConsumed  = "consumed" // the bound request used it
)

// StepUpStatus answers the creator's poll. A step-up the user denied answers step_up_denied instead.
type StepUpStatus struct {
	ChallengeID string
	Status      string
	Summary     string
	ExpiresAt   time.Time
	Assertion   *StepUpAssertion
}

// StepUpHandOff is what the browser page shows and signs: the gateway-written summary, the bound request (the
// page may show it and recompute RequestHash) and who asked.
type StepUpHandOff struct {
	ChallengeID string
	Summary     string
	RequestHash [32]byte
	Request     StepUpRequest
	RequestedBy StepUpRequester
	ExpiresAt   time.Time
	// Options are the passkey assertion's options: the step-up's over the request hash, or in the upstream method the
	// floor passkey half's (Floor) over FloorStepUpValue, and none otherwise.
	Options WebAuthnOptions
	// Method is the challenge's method: upstream begins a sign-in at the provider with the challenge id.
	Method ConfirmMethod
	// Floor: the upstream confirmation, then a passkey over the challenge's own value (ADR-0027 §7).
	Floor bool
}

// StepUpRequest is the exact request a step-up is bound to (05 Step-up). Its hash is
// SHA-256(JCS({workspace, method, route, params, body, expected_version})) as pinned by api/testvectors/stepup.json, with
// params {} when nil and body and expected_version null when absent.
type StepUpRequest struct {
	// Workspace is the workspace the request is for (29 Step-up and confirmations per workspace): an assertion for one
	// workspace never passes in another.
	Workspace       string            `json:"workspace"`
	Method          string            `json:"method"`
	Route           string            `json:"route"`  // the OpenAPI route template
	Params          map[string]string `json:"params"` // path and query parameters as strings
	Body            json.RawMessage   `json:"body"`   // the full JSON body as sent; nil for none
	ExpectedVersion *string           `json:"expected_version"`
}

// StepUpRequester is who opened a step-up: a user's web session (via "web") or a CLI device (via "cli").
type StepUpRequester struct {
	Principal PrincipalID   `json:"principal"`
	Kind      PrincipalKind `json:"kind"`
	Via       string        `json:"via"`
}

// StepUp is a request's step-up: the request as the gateway received it and the Kelso-Step-Up assertion.
type StepUp struct {
	Request   StepUpRequest
	Assertion StepUpAssertion
}

// PasskeyKey is a registered passkey.
type PasskeyKey struct {
	ID        PasskeyID
	User      UserID
	COSEKey   []byte // the credential public key as COSE_Key
	Alg       int    // COSE algorithm (-7 ES256, -8 or -19 Ed25519)
	RPID      string
	Origin    string // the gateway web origin the assertion must carry
	SignCount uint32 // advisory
	Removed   bool
}

// ---------------------------------------------------------------------------------------------------------------
// Tokens (gateway/internal/tokens)
// ---------------------------------------------------------------------------------------------------------------

// TokenService verifies kelso access tokens and answers lineage questions. Implemented by gateway/internal/tokens. The
// OAuth endpoints (/oauth2/*) are methods of the generated HTTP server that delegate to the AuthorizationServer port.
type TokenService interface {
	// VerifyAccess checks an access token and its DPoP proof (RFC 9449: htm, htu, ath, jti replay, nonce) and
	// returns the principal with its effective constraints (the intersection along the chain).
	VerifyAccess(ctx context.Context, req AccessRequest) (Principal, error)
	// CheckLineage re-validates a stored requester at approval execution (08 State machine, rule 3): the family and
	// every ancestor still unrevoked and the request still inside the family's current constraints. A session of the request
	// that ran out may go on in a next one, which this starts. It returns the requester in the session it acts in now.
	CheckLineage(ctx context.Context, wsp WorkspaceID, family FamilyID, d Descriptor) (Principal, error)
	// RevokeFamily revokes a family and its subtree immediately at every gateway instance.
	RevokeFamily(ctx context.Context, wsp WorkspaceID, family FamilyID, reason string) error
}

// AccessRequest is what VerifyAccess needs from an HTTP request.
type AccessRequest struct {
	Token    string // the access token (Authorization: DPoP … or Bearer …)
	Scheme   string // "DPoP" | "Bearer"
	DPoP     string // the DPoP header, empty if none
	Method   string
	URL      string // the normalised request URL (htu)
	Resource string // the resource the request targets ("/v1" or "/mcp" audience)
	// ClientAddr is the client's address, checked against the family's ip_allow constraint. The HTTP layer fills it
	// from the connection's remote address, never from a header (X-Forwarded-For, Forwarded) unless a trusted proxy is
	// configured and the header comes from it. A token restricted by ip_allow is refused when it is not valid.
	ClientAddr netip.Addr
}

// ---------------------------------------------------------------------------------------------------------------
// Policy (gateway/internal/policy)
// ---------------------------------------------------------------------------------------------------------------

// PolicyEngine decides descriptors (07). Implemented by gateway/internal/policy.
type PolicyEngine interface {
	// Decide never fails: an internal error yields deny with a reason, so callers can't skip it.
	Decide(ctx context.Context, d Descriptor, dc DecisionContext) Decision
	// Explain returns every matched rule, the floor and taint effects and the final outcome.
	Explain(ctx context.Context, d Descriptor, dc DecisionContext) (Explanation, error)
}

// DecisionContext carries what a decision needs beyond the descriptor.
type DecisionContext struct {
	// Approved is set when re-deciding at execution with the approval counted (08 rule 3).
	Approved bool
	// DryRun marks a dry-run call (logged, no approval created).
	DryRun bool
	// Listing marks a question about an op before any call of it (the catalog): there are no arguments, so what the op
	// covers only for some calls is left out, and is decided with the call.
	Listing bool
	// PolicyVersion pins a policy version hash; zero means the active version.
	PolicyVersion [32]byte
	// Latest reads the active version from the database, the owners' entries and the way of confirming included, where a
	// decision may otherwise come from a version some seconds old. For what goes on after its request was admitted.
	Latest bool
	// KeepTaint decides by the descriptor's taint, where the session's present one would raise it. For a running call: its
	// input was fixed before, so what the session has read since can't have steered it.
	KeepTaint bool
	// Draft, when set, is a policy document evaluated instead of the stored versions (kelso policy test).
	Draft json.RawMessage
}

// Explanation is the output of explain.
type Explanation struct {
	Decision  Decision          `json:"decision"`
	Matched   []RuleExplanation `json:"matched"`
	Unmatched string            `json:"unmatched,omitempty"` // defaults.unmatched when nothing matched
	// Categories are the call's action categories (30 Categories), from the loosest to the strictest.
	Categories []string `json:"categories,omitempty"`
	// Permissions notes what the permission settings set aside (an override the op outgrew).
	Permissions []string `json:"permissions,omitempty"`
	Floor       []string `json:"floor,omitempty"` // floor conditions that applied
	Taint       []string `json:"taint,omitempty"` // taint gate effects
	Hard        []string `json:"hard,omitempty"`  // hard invariants that lowered to deny
	// Content lists the data rules and locks that apply to the call's results on its connection (10 Data rules). Which
	// of them act depends on the output, which `kelso policy test` content fixtures check.
	Content []ContentExplanation `json:"content,omitempty"`
}

// ContentExplanation is one data rule or lock in an explanation. It names the rule and what it does, never a value
// it matches.
type ContentExplanation struct {
	Kind    string   `json:"kind"`              // "rule" or "lock"
	Name    string   `json:"name,omitempty"`    // a rule's name; a lock has none
	Action  string   `json:"action"`            // drop, withhold, mask, flag or keep; a lock drops
	Unit    string   `json:"unit,omitempty"`    // span, field or item (the effective unit)
	Classes []string `json:"classes,omitempty"` // a lock's never_pass classes
}

// RuleExplanation is one matched rule.
type RuleExplanation struct {
	ID      string  `json:"id"`
	Outcome Outcome `json:"outcome"`
	When    string  `json:"when,omitempty"`
	Reason  string  `json:"reason,omitempty"`
}

// PolicyStore keeps a workspace's policy versions (07 Policy lifecycle): immutable versions, an active pointer,
// widening detection with step-up, and `kelso policy test`. Implemented by gateway/internal/policy (policy.Store). It
// serves listPolicyVersions, createPolicyVersion, getActivePolicy, getPolicyVersion, activatePolicyVersion and
// testPolicy. Creating and activating versions append config audit entries in the same transaction.
type PolicyStore interface {
	// List returns versions newest first. cursor is opaque ("" for the first page); limit is clamped to 1..100.
	List(ctx context.Context, wsp WorkspaceID, limit int, cursor string) (PolicyVersionPage, error)
	// Create parses and checks a YAML document and stores it as a new version without activating it. An identical
	// document returns the existing version. Errors: invalid_input naming the offending path.
	Create(ctx context.Context, wsp WorkspaceID, author PrincipalID, source string) (PolicyVersion, error)
	// Active returns the active version (not_found when there is none).
	Active(ctx context.Context, wsp WorkspaceID) (PolicyVersion, error)
	// Get returns one version by number.
	Get(ctx context.Context, wsp WorkspaceID, version int) (PolicyVersion, error)
	// Activate points the workspace at a version (rollback included). ifMatch, when not empty, must equal the active
	// version's ETag (conflict otherwise). A widening activation needs stepUp: the caller verified a fresh passkey
	// assertion bound to this request (step_up_required otherwise).
	Activate(ctx context.Context, wsp WorkspaceID, version int, by PrincipalID, ifMatch string, stepUp bool) (PolicyVersion, error)
	// Test replays recent decisions against a draft and runs the draft's fixtures.
	Test(ctx context.Context, wsp WorkspaceID, req PolicyTestRequest) (PolicyTestResult, error)
	// Check parses and checks a draft without storing it, for an editor: the first error with its line, or the
	// lint findings of a valid draft and the results of its fixtures (YAML, optional). It reads no recorded decision.
	Check(ctx context.Context, wsp WorkspaceID, source, fixtures string) (PolicyCheck, error)
	// DraftRule adds a structured rule to a draft (the active version's source when d.Source is empty) and returns
	// the new draft; nothing is stored. Errors: invalid_input naming the offending path.
	DraftRule(ctx context.Context, wsp WorkspaceID, d PolicyRuleDraft) (PolicyDraft, error)
	// Coverage says, for each op, which rules of a draft (the active version when source is empty) can match a call
	// of it on con, and what decides per call; nothing is stored.
	Coverage(ctx context.Context, wsp WorkspaceID, source string, con ConnectionRef, ops []OpRef) ([]OpCoverage, error)
	// RoleRules are the rules of a draft (the active version when source is empty) about roles that also hold for an agent of the
	// workspace on cons, because it has no role; nothing is stored.
	RoleRules(ctx context.Context, wsp WorkspaceID, source string, cons []ConnectionRef) ([]RoleRule, error)
	// HandoverWarnings names restrictive rules that can cease holding after this person offers this agent to the workspace.
	HandoverWarnings(ctx context.Context, wsp WorkspaceID, person, agent string, cons []ConnectionRef) ([]string, error)
	// EnsureConnection requires a connection that hasn't ended (removed or ending), checked under the policy
	// and connection locks in its write transaction (conflict otherwise). It gives the connection its entry
	// ("no connection without a policy"), and, when shortcut names
	// one, its permission settings set to that shortcut (30 Shortcuts; none: the workspace's), as a new active
	// version. Called by connection creation, which carries its own step-up, so it needs none here. locks are the
	// connector's default locks (its manifest's defaults), written into masking.locks for the new label as ordinary
	// entries. When the entry exists (written ahead of the connection) only the locks the document doesn't hold yet
	// are added, and nothing changes when it holds them all. con is the connection being created or adopted (its
	// label; for a personal one its scope, owner, connector, env and id too): a personal connection's shortcut is
	// the baseline what was written ahead for its label is checked against, and a widening is refused.
	EnsureConnection(ctx context.Context, wsp WorkspaceID, con ConnectionRef, shortcut string, locks []DefaultLock, by PrincipalID) (PolicyVersion, error)
	// CheckConnection refuses what EnsureConnection would refuse for con, writing nothing: connection creation asks
	// it before the broker creates anything.
	CheckConnection(ctx context.Context, wsp WorkspaceID, con ConnectionRef, shortcut string, locks []DefaultLock, by PrincipalID) error
}

// PersonalRefusal says why a version can't be activated: for other members' personal connections it loosens what only
// their owners may. TrustShared: it can once what it newly trusts is moved to the shared connections (trust_shared).
type PersonalRefusal struct {
	Reasons     []string `json:"reasons"`
	TrustShared bool     `json:"trust_shared"`
}

// PolicyVersion is the API view of a policy version.
type PolicyVersion struct {
	Version   int         `json:"version"`
	Hash      [32]byte    `json:"-"`
	Author    PrincipalID `json:"author"`
	CreatedAt time.Time   `json:"created_at"`
	Active    bool        `json:"active"`
	Widening  bool        `json:"widening"` // activating it relative to the active version needs step-up
	// WideningReasons say why it widens the active version (policy.WideningReasons); empty when Widening is false.
	WideningReasons []string `json:"widening_reasons,omitempty"`
	// KeepsSettings are the labels of other members' personal connections that activating it would loosen: they keep the
	// settings they have until their owner follows the workspace again.
	KeepsSettings []string `json:"keeps_settings,omitempty"`
	// PersonalRefusal: why it can't be activated because of other members' personal connections; nil when it can.
	PersonalRefusal *PersonalRefusal `json:"personal_refusal,omitempty"`
	Source          string           `json:"source,omitempty"`
	Document        json.RawMessage  `json:"document,omitempty"`
	// Warnings are the save-time checks a stored version fails (a canonicaliser changed since it was saved): rules
	// that may not work as written. Such a version can't be activated; the active one keeps deciding.
	Warnings []string `json:"warnings,omitempty"`
	// Lint are the lint findings of the version (policy.Lint): rules that save but may not do what their author
	// meant. Set by Create, Get and Active, not by List.
	Lint []PolicyLint `json:"lint,omitempty"`
	// LintOmitted counts the findings past policy.MaxLintFindings, which are not listed.
	LintOmitted int    `json:"lint_omitted,omitempty"`
	ETag        string `json:"-"` // strong ETag of the version (quoted)
}

// PolicyLint is one lint finding of a policy document (07 Lint): Path names the matcher, Line its line in the source
// (0 when unknown), Rule the rule's deciding id. Fix, when set, is a value to replace and its replacement.
type PolicyLint struct {
	Code    string         `json:"code"`
	Path    string         `json:"path"`
	Rule    string         `json:"rule,omitempty"`
	Line    int            `json:"line,omitempty"`
	Column  int            `json:"column,omitempty"` // of the value the fix replaces, or of the matcher
	Message string         `json:"message"`
	Fix     *PolicyLintFix `json:"fix,omitempty"`
}

// PolicyLintFix replaces one value of a lint finding's path.
type PolicyLintFix struct {
	Value       string `json:"value"`
	Replacement string `json:"replacement"`
}

// PolicyProblem is why a draft is invalid: the path it names, its line in the source (0 when unknown) and the
// message, which quotes no value from the source.
type PolicyProblem struct {
	Path    string `json:"path,omitempty"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
}

// PolicyCheck is the result of checking a draft: Error is set when it is invalid (the first problem; parsing
// stops there), and Lint lists the findings of a valid one.
type PolicyCheck struct {
	Valid bool           `json:"valid"`
	Error *PolicyProblem `json:"error,omitempty"`
	Lint  []PolicyLint   `json:"lint"`
	// LintOmitted counts the findings past policy.MaxLintFindings.
	LintOmitted int `json:"lint_omitted,omitempty"`
	// Fixtures are the results of the fixtures sent with the draft.
	Fixtures []PolicyFixtureResult `json:"fixtures,omitempty"`
	// Document is a valid draft's canonical JSON, as a stored version's Document (for a change set's diff; not
	// part of the API's answer).
	Document json.RawMessage `json:"-"`
}

// PolicyRuleDraft is a structured rule for one connection (policy.RuleDraft), added to Source (the active version's
// source when empty).
type PolicyRuleDraft struct {
	Source     string
	Connection string
	Kind       string // allow_op, read_only, ask_writes, trust_shared (no connection, no rule)
	Op         string // allow_op: the exact op id
	App        AppID  // optional: only the calls made through this app
}

// PolicyDraft is a draft with a structured rule added: the new source, the rule's id, path and line, and the
// draft's lint findings.
type PolicyDraft struct {
	Source string       `json:"source"`
	Rule   string       `json:"rule"`
	Path   string       `json:"path"`
	Line   int          `json:"line,omitempty"`
	Lint   []PolicyLint `json:"lint"`
	// LintOmitted counts the findings past policy.MaxLintFindings.
	LintOmitted int `json:"lint_omitted,omitempty"`
}

// Coverage statuses: what a policy does with an op on a connection before any caller or argument is known
// (policy.Coverage says how each is reached).
const (
	// CoverageNeedsRule: defaults.unmatched refuses every call and no rule can allow or ask for it.
	CoverageNeedsRule = "needs_rule"
	// CoverageConditional: some calls may be allowed or asked for and others refused, by the caller, the
	// arguments or a condition.
	CoverageConditional = "conditional"
	// CoverageCovered: every call is allowed or asked for (defaults.unmatched included).
	CoverageCovered = "covered"
	// CoverageRefused: a deny rule or a hard check (Reason) refuses every call.
	CoverageRefused = "refused"
)

// RuleCoverage is one rule that can match a call of an op on a connection. Conditions name the matchers that
// decide per call (principal, session, targets, args, files, when); none means it matches every call. args also stands
// for a rule on an op that this one covers only for some inputs.
type RuleCoverage struct {
	ID         string   `json:"id"`
	Outcome    Outcome  `json:"outcome"`
	Preset     bool     `json:"preset,omitempty"` // generated by the permission settings
	Conditions []string `json:"conditions,omitempty"`
}

// RoleRule is a rule about roles that also holds for an agent of the workspace, or one that allows by role and so opens nothing for it,
// and the connections it is about.
type RoleRule struct {
	Rule        string
	Outcome     string // of the rule: deny, ask, ask_judge or allow; of a data rule its action
	Data        bool   // a data rule, by its name
	Connections []ConnectionID
}

// OpCoverage is what a policy's rules do with one op on one connection.
type OpCoverage struct {
	Op     string         `json:"op"`
	Status string         `json:"status"`
	Rules  []RuleCoverage `json:"rules"`
	// Reason names a check outside the rules that refuses every call: no entry for the connection, a write on a
	// read-only connection, approver sets that intersect to nobody.
	Reason string `json:"reason,omitempty"`
	// DecidedAs names the ops this one covers that the policy is stricter on: they decide the status.
	DecidedAs []string `json:"decided_as,omitempty"`
}

// PolicyVersionPage is one page of versions.
type PolicyVersionPage struct {
	Items []PolicyVersion `json:"items"`
	Next  string          `json:"next,omitempty"`
}

// PolicyTestRequest is `kelso policy test`.
type PolicyTestRequest struct {
	Source   string        // the draft policy YAML
	Since    time.Duration // replay window; 0 = 7 days
	Fixtures string        // optional YAML fixtures
}

// PolicyTestResult lists decisions that would change and fixture results.
type PolicyTestResult struct {
	Replayed int                   `json:"replayed"`
	Changed  []PolicyChange        `json:"changed"`
	Fixtures []PolicyFixtureResult `json:"fixtures,omitempty"`
	// Lint are the draft's lint findings (07 Lint).
	Lint []PolicyLint `json:"lint,omitempty"`
	// LintOmitted counts the findings past policy.MaxLintFindings.
	LintOmitted int `json:"lint_omitted,omitempty"`
}

// PolicyChange is one replayed decision whose outcome differs under the draft.
type PolicyChange struct {
	Seq        uint64   `json:"seq"`
	Op         string   `json:"op,omitempty"`
	Connection string   `json:"connection,omitempty"`
	Before     Outcome  `json:"before"`
	After      Outcome  `json:"after"`
	Rules      []string `json:"rules,omitempty"`
}

// PolicyFixtureResult is one fixture's result.
type PolicyFixtureResult struct {
	Name    string `json:"name"`
	Passed  bool   `json:"passed"`
	Message string `json:"message,omitempty"`
}

// ---------------------------------------------------------------------------------------------------------------
// Approvals (gateway/internal/approvals)
// ---------------------------------------------------------------------------------------------------------------

// ApprovalService runs the approval state machine (08). Implemented by gateway/internal/approvals.
type ApprovalService interface {
	// Hold creates a pending approval for an ask outcome, or joins an identical pending one (same chain root and
	// descriptor hash). It seals the input. Returns too_many_pending beyond the per-principal cap. The approval comes
	// back as the requester sees it: without its preview.
	Hold(ctx context.Context, h HoldRequest) (Approval, error)
	// Get returns an approval with its masked preview, never the sealed input. Trusted callers only (the pipeline,
	// the audit view): it checks nobody. Request handlers (getApproval) use View.
	Get(ctx context.Context, wsp WorkspaceID, id ApprovalID) (Approval, error)
	// View returns an approval as p may see it (08 Delivery): not_found unless p is in the requester's chain or may
	// decide it; the preview only when p may decide it.
	View(ctx context.Context, p Principal, id ApprovalID) (ApprovalView, error)
	// MayDecide reports whether p has the right to decide approval id itself, whether or not it is still open; false for
	// an approval that doesn't exist. Seeing an approval isn't enough, and an app needs the right for this approval.
	MayDecide(ctx context.Context, p Principal, id ApprovalID) (bool, error)
	// List returns approvals visible to p, newest first.
	List(ctx context.Context, p Principal, f ApprovalFilter) ([]ApprovalView, string, error)
	// Statement builds the approval statement (or batch) to sign now: it picks the broker (BrokerRouter.Pick),
	// sets iat/exp and a fresh nonce, and returns the dCBOR bytes and the WebAuthn challenge.
	Statement(ctx context.Context, p Principal, ids []ApprovalID) (StatementToSign, error)
	// Decide records an approve (with evidence, verified with pkg/evidence and PasskeyKeys, consumed in the same
	// transaction) or a deny. Deny deletes the sealed input.
	Decide(ctx context.Context, p Principal, d DecisionInput) (Approval, error)
	// Cancel cancels a pending approval at the request of p (the requester's chain or a decider). It returns the
	// approval as p may see it (View): no preview for a requester.
	Cancel(ctx context.Context, p Principal, id ApprovalID, reason string) (Approval, error)
	// Withdraw cancels a pending approval on the gateway's own account (the requester's chain was revoked, the
	// policy no longer asks); by names the cause in the audit entry. Trusted callers only.
	Withdraw(ctx context.Context, wsp WorkspaceID, id ApprovalID, by, reason string) (Approval, error)
	// Wait long-polls until the approval reaches a terminal state or timeout. It answers p as its access
	// stands then (AccessWatcher), with the access to judge the rest of the answer by, or refuses it.
	Wait(ctx context.Context, p Principal, id ApprovalID, timeout time.Duration) (Approval, ApprovalAccess, error)
	// Claim moves approved → executing exactly once (compare-and-set) and returns the unsealed input for execution.
	Claim(ctx context.Context, wsp WorkspaceID, id ApprovalID) (Claimed, error)
	// Finish records the execution result: executed, failed or unknown. It deletes the sealed input.
	Finish(ctx context.Context, wsp WorkspaceID, id ApprovalID, r ExecutionResult) error
	// FinishIn is Finish in the caller's transaction q, which records the call's end, so an approval never says another
	// end than its call's entry. after wakes the approval's waiters and is run once q's transaction is committed. It is
	// nil when the approval wasn't executing any more: it has its end already, nothing changed, and that end counts.
	FinishIn(ctx context.Context, q *store.Queries, wsp WorkspaceID, id ApprovalID, r ExecutionResult) (after func(context.Context), err error)
	// LockHolder returns an approval of connection con that holds one of the lock keys (manifest locks: the call
	// was held with them, HoldRequest.Locks) and is approved and not expired, or executing; "" when there is none.
	LockHolder(ctx context.Context, wsp WorkspaceID, con ConnectionID, keys []string) (ApprovalID, error)
	// UseGrant counts one grant signed for an executing approval against its consumed statement's n, before exp
	// (06 Consumption at the gateway); approval_expired when none is left.
	UseGrant(ctx context.Context, wsp WorkspaceID, id ApprovalID) error
	// ReturnGrant gives back one grant UseGrant counted that no broker executed: the router refused it before
	// sending, or the broker refused it rate_limited or endpoint_unreachable (06 Held requests). The statement's n counts the grants a
	// broker may have executed, so a run can send such a request again under a fresh grant.
	ReturnGrant(ctx context.Context, wsp WorkspaceID, id ApprovalID) error
	// CoversPage decides a page of a long read that the policy asks for (d, asked) under approval id, which its cursor
	// names: the decision with the approval counted, and true, while the approval holds for the read and d is of the same
	// requester. The recorded approvals must satisfy the approver rule asked names now. False: the page asks for itself.
	// The caller must see to it that the cursor is one of that approval's read. keepTaint is DecisionContext.KeepTaint.
	CoversPage(ctx context.Context, id ApprovalID, d Descriptor, asked Decision, keepTaint bool) (Decision, bool, error)
	// EndRead ends in q what approval id covers beyond its own call: p's read gave its last page.
	EndRead(ctx context.Context, q *store.Queries, id ApprovalID, p Principal) error
	// Sweep expires the workspace's open approvals past their expiry and deletes their sealed inputs; it returns how
	// many it ended. The gateway runs it periodically (every minute).
	Sweep(ctx context.Context, wsp WorkspaceID) (int, error)
	// Recover turns the workspace's approvals whose gateway ended while executing them into unknown (never re-run); it
	// returns how many. The gateway runs it periodically.
	Recover(ctx context.Context, wsp WorkspaceID) (int, error)
}

// ApprovalView is an approval as one principal may see it (ApprovalService.View).
type ApprovalView struct {
	Approval  Approval
	CanDecide bool // p may decide it now (approve needs a passkey)
	// ByPasskey: p's user may decide it now on kelso's approval page with a passkey. It is CanDecide for a
	// principal that decides itself, and also set for the user's own client whose token can't decide (the CLI's
	// device login), so the CLI sends its user to the page rather than refusing them.
	ByPasskey bool
	// SingleReason, set by List for an approval p may decide now, says why it is approved on its own, never in a
	// group (30 Approving in bulk): SingleNotOwn, SingleInternal, SingleTaint or SingleHighRisk. Empty means it may
	// be approved together with others in one statement. The statement build checks it again.
	SingleReason string
}

// Reasons an approval is approved on its own (ApprovalView.SingleReason; problem not_groupable names them).
const (
	SingleNotOwn   = "not_own"   // the request is rooted at another member
	SingleService  = "service"   // an exact response to a service, never a batch
	SingleInternal = "internal"  // a content release or detokenisation, decided after its own preview
	SingleTaint    = "taint"     // held by the protection against steering, or its session is tainted now
	SingleHighRisk = "high_risk" // a risky action while the settings keep those to one touch each
)

// ApprovalGroup is where the inbox shows an approval (30 Approving in bulk): the account (connection), the service
// (the connector, or the MCP server of a tier-2 tool) and the action (the op, or the tool). Key is opaque and the
// same for approvals of one group. It is a hint for the UI, never an authorization.
type ApprovalGroup struct {
	Key             string       `json:"key"`
	Connection      ConnectionID `json:"connection"`
	ConnectionLabel string       `json:"connection_label,omitempty"`
	Service         string       `json:"service,omitempty"`
	Action          string       `json:"action"`
}

// HoldRequest is a call held for approval.
type HoldRequest struct {
	Service    *ServiceHold // service-originated question; never joins another pending request
	Call       CallID
	Descriptor Descriptor
	Decision   Decision
	DH         [32]byte
	RH         []byte            // wire:single only
	Bind       map[string]string // target fields signed into the statement
	BH         map[string][32]byte
	N          int // grants this approval may authorise
	Summary    string
	Preview    kit.Preview // already masked
	Input      json.RawMessage
	// Locks are the lock keys the call holds while it is approved or executing (manifest.LockKeys with hold).
	Locks []string
	// LongRead: the approval holds for the pages that follow too (ApprovalService.CoversPage).
	LongRead bool
	// Origin is what the preview's content came by. Hold refuses a request that doesn't state it.
	Origin Origin
	// Scopes are the op's (manifest.Op.Scopes), none for a raw request or an MCP tool: what the call will need.
	Scopes []string
	// TiedHistory is the op's (OpDef.TiedHistory).
	TiedHistory bool
}

// LongReadLasts is how long after its decision the approval of a long read covers further pages (39).
const LongReadLasts = 24 * time.Hour

// ApprovalStatus values (08 State machine).
type ApprovalStatus string

// Approval statuses.
const (
	ApprovalPending   ApprovalStatus = "pending"
	ApprovalApproved  ApprovalStatus = "approved"
	ApprovalDenied    ApprovalStatus = "denied"
	ApprovalExpired   ApprovalStatus = "expired"
	ApprovalCancelled ApprovalStatus = "cancelled"
	ApprovalExecuting ApprovalStatus = "executing"
	ApprovalExecuted  ApprovalStatus = "executed"
	ApprovalFailed    ApprovalStatus = "failed"
	ApprovalUnknown   ApprovalStatus = "unknown"
)

// ApprovalTarget is what an approval acts on, as its descriptor hash and statement name it: its connection, or the
// workspace itself for a change held for the workspace (the two-person rule), which names no connection. The API
// returns it (Approval.Target) so a client compares a statement's connection with the same rule.
func ApprovalTarget(wsp WorkspaceID, con ConnectionID) string {
	if con == "" {
		return string(wsp)
	}
	return string(con)
}

// CallStatus is what has become of the call a is for. A service's question ends before its call does: it can be denied or expire, and
// the call still has its own outcome.
func (a Approval) CallStatus() ApprovalStatus {
	if !a.ServiceCall {
		return a.Status
	}
	switch a.ServiceStatus {
	case "completed":
		return ApprovalExecuted
	case "refused":
		return ApprovalFailed
	case "unknown":
		return ApprovalUnknown
	case "pending", "executing":
		if a.Status != ApprovalPending && a.Status != ApprovalApproved {
			return ApprovalExecuting
		}
	}
	return a.Status
}

// ApprovalPage is where a person decides id on kelso's own page, for p to pass on; "" in a managed workspace, whose people
// decide in the product.
func ApprovalPage(origin string, p Principal, id ApprovalID) string {
	if p.Ceiling != nil {
		return ""
	}
	return strings.TrimSuffix(origin, "/") + "/approve/" + url.PathEscape(string(id))
}

// Target is a's ApprovalTarget.
func (a Approval) Target() string { return ApprovalTarget(a.Workspace, a.Connection) }

// Approval is the API view of an approval record.
type Approval struct {
	ActingUser      *ActingUser          `json:"acting_user,omitempty"`
	ServiceStatus   string               `json:"service_status,omitempty"`
	ServiceCode     string               `json:"service_code,omitempty"`
	ServiceDetail   string               `json:"service_detail,omitempty"`
	ServiceCall     bool                 `json:"service_call,omitempty"`  // this call has a durable service-question result
	NextApproval    ApprovalID           `json:"next_approval,omitempty"` // the service question holding an already-approved call
	ServiceQuestion *ServiceQuestionView `json:"service_question,omitempty"`
	Kind            string               `json:"kind,omitempty"` // service for a service-originated question; empty for a kelso decision
	ID              ApprovalID           `json:"id"`
	Workspace       WorkspaceID          `json:"workspace"`
	Call            CallID               `json:"call"`
	Requester       Chain                `json:"requester"`
	// App is the registered app the requester's chain acted through (ADR-0031), if any.
	App        AppID        `json:"app,omitempty"`
	Session    SessionID    `json:"session,omitempty"`
	Connection ConnectionID `json:"connection"`
	// ConnectionLabel is the connection's label when the call was held (display-escaped), for display only.
	ConnectionLabel string `json:"connection_label,omitempty"`
	// Tool is the vendor MCP tool's name, its server's words (display-escaped); empty for another op.
	Tool      string            `json:"tool,omitempty"`
	Op        string            `json:"op"` // op@version
	Tier      Tier              `json:"tier"`
	Effects   []string          `json:"effects"`
	Critical  bool              `json:"critical"`
	Summary   string            `json:"summary"`
	Preview   kit.Preview       `json:"preview"`
	Bind      map[string]string `json:"bind"`
	Rules     []string          `json:"rules"`
	Approvers ApproverSpec      `json:"approvers"`
	Quorum    int               `json:"quorum"`
	Status    ApprovalStatus    `json:"status"`
	// PendingReason says why a pending approval can't be decided yet (empty when nothing blocks it).
	PendingReason PendingReason      `json:"pending_reason,omitempty"`
	Decisions     []ApprovalDecision `json:"decisions"`
	CreatedAt     time.Time          `json:"created_at"`
	ExpiresAt     time.Time          `json:"expires_at"`
	Result        *ExecutionResult   `json:"result,omitempty"`
	// File is the file block of a held download's card: delivery, class, declared type and size. The file name is the
	// preview's text, screened like any preview.
	File *ApprovalFile `json:"file,omitempty"`
	// Escapes names the displayed fields in which hidden or confusable characters were made visible
	// (screen.EscapeForDisplay), for example "bind.repo: 1 confusable", so a client can highlight them.
	Escapes []string `json:"escapes,omitempty"`
	// Categories are the call's action categories (30 Categories), as the policy saw them when it was held.
	Categories []string `json:"categories,omitempty"`
	// DecidedAs names the ops the call's op covers, or that a raw request counts as, whose rules (Rules) asked, empty when only its own did.
	DecidedAs []string `json:"decided_as,omitempty"`
	// Group is where the inbox shows it (30 Approving in bulk).
	Group ApprovalGroup `json:"group"`
	// Taint and ConfMax are the requester's work session's taint and highest confidentiality label when the call was
	// held (08 Record, context), as the record keeps them; empty for a record without them.
	Taint   Taint  `json:"taint,omitempty"`
	ConfMax string `json:"conf_max,omitempty"`
	// Withheld says that the preview, the file and the result aren't shown, and why.
	Withheld *Withheld `json:"withheld,omitempty"`
	// Origin is what the preview's content and the call's answer came by. Not part of the approval's view.
	Origin Origin `json:"-"`
	// DH is the descriptor hash of the held call, which its execution runs under. Not part of the approval's view.
	DH [32]byte `json:"-"`
	// Use is for what use the requester is as the call runs (05 The use of a caller): set for an internal op's execution only.
	// Not part of the approval's view.
	Use Use `json:"-"`
}

// MadeBy reports whether p is the principal that made the held call: its leaf, through the same app (an app's
// token and its user's own clients share the leaf), with a token. Only it takes the call's result. A web session is
// where the owner decides: the admin waits on the approval to show its status, and must not take the output its
// requester (the user's CLI, which shares the leaf) is waiting for.
func (a Approval) MadeBy(p Principal) bool {
	return a.Requester.Leaf() == p.ID && a.App == AppID(p.App) && p.WebSession == ""
}

// ApprovalFile is the file block of an approval card (25 Approvals).
type ApprovalFile struct {
	Deliver string `json:"deliver,omitempty"` // downloads only
	Class   string `json:"class,omitempty"`
	Type    string `json:"type,omitempty"` // declared, display-escaped
	Size    *int64 `json:"size,omitempty"`

	// Uploads (25 Approvals): the staged file's facts, all computed by kelso from the staged bytes except the name.
	// Display-escaped like the preview.
	Direction string   `json:"direction,omitempty"` // "upload"
	Name      string   `json:"name,omitempty"`
	Stage     string   `json:"stage,omitempty"`
	SHA256    string   `json:"sha256,omitempty"`
	Sniffed   string   `json:"sniffed_type,omitempty"`
	Findings  []string `json:"findings,omitempty"`
	Unscanned string   `json:"unscanned,omitempty"`
	Preview   string   `json:"preview,omitempty"`
	// Files lists every staged file of an upload of several, in input order, each with its own facts; the fields
	// above then sum them up (the size is the total, the name says how many).
	Files []ApprovalFile `json:"files,omitempty"`
}

// ApprovalDecision is one recorded decision.
type ApprovalDecision struct {
	By      PrincipalID `json:"by"`
	Level   Level       `json:"level"`
	Verdict string      `json:"verdict"` // "approve" | "answer" | "deny"
	Comment string      `json:"comment,omitempty"`
	At      time.Time   `json:"at"`
	// ViaApp is the client app that decided for By with a signed decision (35 Client approvals); "" on kelso's
	// own page.
	ViaApp AppID `json:"via_app,omitempty"`
	// Answers is what was chosen in answer to a service's question, for those who may decide it.
	Answers []mcpwire.Answer `json:"service_answers,omitempty"`
}

// ApprovalFilter narrows List.
type ApprovalFilter struct {
	Status []ApprovalStatus
	Limit  int
	Cursor string
	// History filters; empty matches everything.
	Connection ConnectionID // the connection's id
	Op         string       // an op id (any version) or op@version
	Requester  PrincipalID  // a principal anywhere in the requester's chain
	Since      time.Time    // created at or after
	Until      time.Time    // created before
}

// StatementToSign is what the approver's client signs.
type StatementToSign struct {
	Statement   []byte    // dCBOR statement or batch (pkg/evidence)
	Challenge   [32]byte  // SHA-256("kelso-approval-v2" || Statement)
	ChallengeID string    // single-use challenge record
	Broker      BrokerID  // brk in the statement
	ExpiresAt   time.Time // statement exp
	// Method is the challenge's confirmation method: upstream begins a sign-in at the provider (ADR-0027 §2).
	Method ConfirmMethod
	// Floor: a floor action under floor_passkey; the passkey half follows the upstream half (ADR-0027 §7).
	Floor bool
}

// DecisionInput is an approve, an answer to a service's question, or a deny.
type DecisionInput struct {
	IDs         []ApprovalID
	Verdict     string // "approve" | "answer" | "deny"
	Comment     string
	ChallengeID string
	Evidence    []byte // dCBOR evidence (approve, answer); a deny needs only a session
	PreviewSeen bool
	PreviewMS   int
}

// Claimed is an approval ready to execute.
type Claimed struct {
	Approval   Approval
	Descriptor Descriptor // as stored; re-decided by the caller
	Input      json.RawMessage
	Statement  []byte   // the consumed statement, for the audit entry
	Decision   Decision // the re-decision at claim (08 rule 3) the grants carry
	// RH is the exact request the approver approved (HoldRequest.RH), for wire:single holds and raw requests: a raw
	// request runs only if it is still that request.
	RH []byte
	// Again judges the running call as the claim did, by what holds then (WithJudge), on the connection that conn has for the
	// caller of now, whom it returns. It changes nothing.
	Again func(ctx context.Context, conn ConnectionNow) (Principal, error)
}

// ConnectionNow is the connection of a running call for d.Principal, or why they may not use it any more.
type ConnectionNow func(ctx context.Context, d Descriptor) (ConnectionRef, error)

// ExecutionResult records how an approved call ended.
type ExecutionResult struct {
	Status  ApprovalStatus `json:"status"` // executed | failed | unknown
	Code    string         `json:"code,omitempty"`
	Summary string         `json:"summary,omitempty"`
}

// ---------------------------------------------------------------------------------------------------------------
// Audit (gateway/internal/audit, pkg/tlog)
// ---------------------------------------------------------------------------------------------------------------

// AuditLog is the per-workspace tamper-evident log (12). Implemented by gateway/internal/audit.
type AuditLog interface {
	// Append inserts an entry in the caller's transaction (q comes from store.WithWorkspace), so the entry is durable
	// exactly when the state change is. The sequencer assigns seq later.
	Append(ctx context.Context, q *store.Queries, e AuditEntry) error
	// Checkpoint returns the latest signed checkpoint (C2SP signed note) and its cosignatures.
	Checkpoint(ctx context.Context, wsp WorkspaceID) (Checkpoint, error)
	// Verify recomputes commitments and the chain between two sequence numbers (0, 0 = everything).
	Verify(ctx context.Context, wsp WorkspaceID, fromSeq, toSeq uint64) (VerifyReport, error)
}

// AuditKind is an entry kind (12 What is logged).
type AuditKind string

// Audit kinds.
const (
	AuditCall     AuditKind = "call"
	AuditRefusal  AuditKind = "refusal"
	AuditApproval AuditKind = "approval"
	AuditContent  AuditKind = "content"
	AuditAdmin    AuditKind = "admin"
	AuditAuth     AuditKind = "auth"
	AuditConfig   AuditKind = "config"
	AuditStaff    AuditKind = "staff"
	AuditSystem   AuditKind = "system"
)

// AuditEntry is an entry before commitment (12 Entry shape). Fields hold summaries and ids only, never content
// bodies or secrets; sensitive fields are already redacted.
type AuditEntry struct {
	Workspace WorkspaceID `json:"workspace"`
	Kind      AuditKind   `json:"kind"`
	Event     string      `json:"event"` // e.g. "call.completed", "approval.decided", "passkey.registered"
	Time      time.Time   `json:"time"`
	// Fields is the entry body in the shape of 12 Entry shape (chain, call, connection, op, summary, decision,
	// approval, grant, broker, receipt, result, screening, …).
	Fields map[string]any `json:"fields"`
	// ID is the entry's id when the record of its call's start has promised one (callstart); "" gets a new one.
	ID string `json:"-"`
}

// Checkpoint is a signed tree head.
type Checkpoint struct {
	Origin       string    `json:"origin"`
	TreeSize     uint64    `json:"tree_size"`
	RootHash     [32]byte  `json:"-"`
	SignedNote   string    `json:"signed_note"`
	Cosignatures []string  `json:"cosignatures"`
	CreatedAt    time.Time `json:"created_at"`
}

// VerifyReport is the result of Verify.
type VerifyReport struct {
	From     uint64   `json:"from"`
	To       uint64   `json:"to"`
	OK       bool     `json:"ok"`
	Pruned   []uint64 `json:"pruned,omitempty"`
	Erased   []uint64 `json:"erased,omitempty"`
	Problems []string `json:"problems,omitempty"`
	Pending  uint64   `json:"pending"`
	// Checkpoints is how many signed checkpoint roots were recomputed and matched, Covered the largest such size:
	// a report with OK and no checkpoint checked proves less than one that checked several.
	Checkpoints int    `json:"checkpoints"`
	Covered     uint64 `json:"covered"`
}

// AuditReader serves the audit routes (12 API, 13): listing, erasure, checkpoints, proofs and approval evidence.
// Implemented by gateway/internal/audit. Scope checks (audit:read, admin:audit with step-up, agents reading only their
// own entries) are the caller's: the reader filters only by what the query names.
type AuditReader interface {
	// List returns sequenced entries after q.SinceSeq in sequence order, and the count of unsequenced ones.
	List(ctx context.Context, wsp WorkspaceID, q AuditQuery) (AuditPage, error)
	// Erase drops the body and salt of entry seq (the commitment stays) and appends an admin entry naming by and
	// reason, in one transaction. NotFound for an unknown seq; Conflict for one already erased or pruned, and for
	// one that can't be erased: an audit record (audit.*) or an entry approval evidence rests on (approval.decided,
	// passkey.registered).
	Erase(ctx context.Context, wsp WorkspaceID, seq uint64, by PrincipalID, reason string) error
	// LatestCheckpoint is AuditLog.Checkpoint.
	LatestCheckpoint(ctx context.Context, wsp WorkspaceID) (Checkpoint, error)
	// InclusionProof proves entry seq (1-based) in the tree of the given size (a checkpoint's size).
	InclusionProof(ctx context.Context, wsp WorkspaceID, seq, size uint64) (AuditProof, error)
	// ConsistencyProof proves that the tree of size to extends the tree of size from.
	ConsistencyProof(ctx context.Context, wsp WorkspaceID, from, to uint64) (AuditProof, error)
	// ApprovalEvidence returns the decisions of an approval with their entries, statements and passkey evidence,
	// the passkey.registered entries of the credentials used, and inclusion proofs of all of them against the latest
	// checkpoint: enough to check the approval offline with tlog.VerifyApprovalBundle.
	ApprovalEvidence(ctx context.Context, wsp WorkspaceID, apr ApprovalID) (ApprovalEvidence, error)
}

// AuditQuery filters AuditReader.List. Zero values don't filter.
type AuditQuery struct {
	SinceSeq   uint64
	Kind       AuditKind
	Connection ConnectionID
	Principal  PrincipalID // the root or the leaf of the entry's chain
	Since      time.Time   // written at or after (the entry's time); zero: no bound
	Until      time.Time   // written before; zero: no bound
	Limit      int         // default 100, at most 1000
}

// AuditRecord is one sequenced entry as served (12 Entry shape plus its hashes).
type AuditRecord struct {
	Seq   uint64          `json:"seq"`
	Kind  AuditKind       `json:"kind"`
	Time  time.Time       `json:"time"`
	Entry json.RawMessage `json:"entry,omitempty"` // nil once pruned or erased
	Salt  []byte          `json:"salt,omitempty"`
	// Content is the entry's second part (12 The entry), which Entry commits to with ContentSalt; nil for an entry from
	// before the split. What describes the entry can be in either part: audit.Body has both.
	Content     json.RawMessage `json:"content,omitempty"`
	ContentSalt []byte          `json:"content_salt,omitempty"`
	Commit      []byte          `json:"commit"`
	Leaf        []byte          `json:"leaf"`
	Prev        []byte          `json:"prev"`  // the chain value including this entry
	State       string          `json:"state"` // present | pruned | erased
	// Redacted: Entry and Content are what this reader may see of the committed parts, and both salts are withheld
	// (audit.Scoped).
	Redacted bool `json:"redacted,omitempty"`
	// Withheld says why Content is left out of a redacted record, if it is because of for whom it came (audit.Withholding).
	Withheld *Withheld `json:"withheld,omitempty"`
	// Inclusion proves the entry in the tree of a checkpoint, when the response names one (approval evidence).
	Inclusion *AuditProof `json:"inclusion,omitempty"`
}

// AuditPage is a page of AuditReader.List.
type AuditPage struct {
	Items    []AuditRecord `json:"items"`
	Pending  uint64        `json:"pending"`
	NextSeq  uint64        `json:"next_seq,omitempty"` // SinceSeq of the next page; 0 when Complete
	Complete bool          `json:"complete"`
}

// AuditProof is an RFC 6962 inclusion proof (LeafIndex = seq-1, TreeSize) or consistency proof (From, To).
type AuditProof struct {
	LeafIndex uint64   `json:"leaf_index"` // 0 for seq 1, so never omitted
	TreeSize  uint64   `json:"tree_size"`
	From      uint64   `json:"from,omitempty"`
	To        uint64   `json:"to,omitempty"`
	Hashes    [][]byte `json:"hashes"`
}

// ApprovalEvidence is everything needed to re-verify an approval offline (kelso audit verify-approval).
type ApprovalEvidence struct {
	Approval  ApprovalID                 `json:"approval"`
	Decisions []ApprovalDecisionEvidence `json:"decisions"`
	Passkeys  []AuditRecord              `json:"passkeys"`
	// AppKeys are the app.keys_seen entries of the apps that made client decisions (35 Audit): the decision's key
	// must be one of them, logged before the decision.
	AppKeys    []AuditRecord `json:"app_keys"`
	Checkpoint *Checkpoint   `json:"checkpoint,omitempty"`
}

// ApprovalDecisionEvidence is one approval.decided entry: the statement, the WebAuthn evidence and the credential,
// and the entry itself (body and salt) whose leaf the inclusion proof proves, so the statement can be tied to the
// signed checkpoint without trusting the server.
type ApprovalDecisionEvidence struct {
	Seq          uint64      `json:"seq"`
	Statement    []byte      `json:"statement"`
	Evidence     []byte      `json:"evidence"`
	CredentialID []byte      `json:"credential_id"`
	Inclusion    *AuditProof `json:"inclusion,omitempty"`
	Entry        AuditRecord `json:"entry"`
}

// ---------------------------------------------------------------------------------------------------------------
// Content (screen/)
// ---------------------------------------------------------------------------------------------------------------

// ContentFilter runs the rule-based filters on a projected op output (02 pipeline steps 8–10, 10 Filters). The screen
// library implements it without importing gateway code. It never fails: when filtering can't run, free text is withheld
// with [kelso:withheld filter-unavailable] (fail closed).
type ContentFilter interface {
	FilterResponse(ctx context.Context, conn screen.Connection, op screen.Op, fieldMap screen.FieldMap,
		output []byte) (screen.FilteredOutput, screen.Screening)
}

// ---------------------------------------------------------------------------------------------------------------
// Brokers (gateway/internal/{tunnelhub,routing})
// ---------------------------------------------------------------------------------------------------------------

// BrokerRouter picks a broker of a connection's group and executes over its tunnel. Implemented by
// gateway/internal/tunnelhub.
type BrokerRouter interface {
	// Pick chooses the broker that will execute for a connection now (approval statements name it).
	// broker_unavailable when no broker of the group is connected.
	Pick(ctx context.Context, wsp WorkspaceID, con ConnectionID) (BrokerID, error)
	// Execute sends one ExecRequest with its grant to a broker and waits for the result. Body streams are
	// assembled: Body is the request body, ExecResult.Body the response body after the broker's leak scan.
	Execute(ctx context.Context, req ExecRequest) (ExecResult, error)
	// Propose sends a ChangeProposal to a broker and waits for its ChangeOutcome.
	Propose(ctx context.Context, wsp WorkspaceID, brk BrokerID, p *brokerv1.ChangeProposal) (ChangeOutcome, error)
	// ConsumerProtocol returns a connected broker's Hello.consumer_protocol, 0 for one that isn't connected (GrantCaller).
	ConsumerProtocol(wsp WorkspaceID, brk BrokerID) uint32
}

// GrantCaller is what a grant for brk says of p: for whom it is (Principal.Consumer) and what for (Principal.Use). Each is ""
// for a broker that would refuse the grant for a field it doesn't know. It reads nothing from the database.
func GrantCaller(r interface {
	ConsumerProtocol(wsp WorkspaceID, brk BrokerID) uint32
}, p Principal, wsp WorkspaceID, brk BrokerID) (consumer, use string) {
	takes := r.ConsumerProtocol(wsp, brk)
	if takes >= grant.ConsumerProtocol {
		consumer = p.Consumer()
	}
	if takes >= grant.UseProtocol {
		use = string(p.Use())
	}
	return consumer, use
}

// ChangeOutcome is a broker's answer to a proposal. Run is the broker's, as ExecResult.Run.
type ChangeOutcome struct {
	*brokerv1.ChangeOutcome
	Run int64
}

// Place is where the change stands in the order of the broker's records.
func (o ChangeOutcome) Place() RecordPlace { return PlaceOf(o.Run, o.GetRecordRevision()) }

// NoConnection reports whether o is the broker's word that it has no connection con, in answer to a change that narrows it
// (06 Change proposals, Deleted on the host). No other refusal says that, whatever its reason.
func (o ChangeOutcome) NoConnection(con string) bool {
	return o.GetStatus() == brokerlocal.OutcomeRefused && o.GetCode() == brokerlocal.CodeConnectionUnknown &&
		o.GetKind() == brokerv1.ChangeProposal_NARROW && o.GetId() == con && o.Place() != RecordPlace{}
}

// RecordPlace is a place in the order of a broker's connection records: the broker's run and the revision of its record
// store (StateReport.record_revision). The zero place is that of a broker that reports none.
type RecordPlace struct{ Run, Revision int64 }

// PlaceOf is the place of a revision reported in a run, the zero place if either is missing.
func PlaceOf(run, revision int64) RecordPlace {
	if run <= 0 || revision <= 0 {
		return RecordPlace{}
	}
	return RecordPlace{run, revision}
}

// ErrRecordRefused marks a record that the gateway can't store however often the broker sends it.
var ErrRecordRefused = errors.New("core: the broker's record can't be stored")

// RecordFollowUp is what is left to do at a broker after its report, or the record it answered with, was stored.
type RecordFollowUp struct {
	// Unknown are the reported digests of connection records the gateway doesn't have: it asks for them.
	Unknown []*brokerv1.ObjectDigest
	// Disable are the connections the gateway disabled while it couldn't tell the broker, which still has them active: it is
	// sent their disabling (State.Disabling).
	Disable []string
}

// Disabled is a disabling of the gateway's that a broker made (State.BrokerDisabled).
type Disabled struct {
	Stop   int64       // which of the gateway's disablings, 0 if that was recorded already
	Object []byte      // the record the broker has since, as it was proposed; nil if a caller stores it
	Place  RecordPlace // of that change
	Entry  bool        // no caller's own entry says so
	// Deleted: the broker made nothing, because it has no such connection, as of Place. Nothing else but Place is set then.
	Deleted bool
}

// SignInStart is a sign-in, or a credential that somebody sets, before its broker has answered.
type SignInStart struct {
	ID      string // names it among those under way
	Ordered int64  // how many times its slot was ordered destroyed by then
}

// ExecRequest is one tunnel execution.
type ExecRequest struct {
	Workspace       WorkspaceID
	Broker          BrokerID
	Exec            *brokerv1.ExecRequest // exec_id, grant, action
	Body            []byte
	Slots           []string // of an MCP action: the predicted credential slots, preferred first
	ConnectionSlots []string // all slots the connection can have, including those not currently selected
}

// ExecResult is the broker's answer.
type ExecResult struct {
	Result *brokerv1.ExecResult
	Body   []byte
	// Manifests are the connector manifest versions (id → version) the executing broker announced in its Hello;
	// nil when unknown. A route_mismatch on a declared read is version skew only when the broker's version of the
	// connector is older than the gateway's.
	Manifests map[string]string
	// Run is the number of the broker's run that answered (brokers.runs), higher for a later one; 0 when it isn't known.
	Run int64
}

// ---------------------------------------------------------------------------------------------------------------
// Catalog and op runtime (gateway/internal/{catalog,opruntime})
// ---------------------------------------------------------------------------------------------------------------

// Catalog resolves connections and ops visible to a principal (02 step 2).
type Catalog interface {
	// Ops lists every op the principal can call on at least one visible connection.
	Ops(ctx context.Context, p Principal) ([]OpDef, error)
	// Resolve returns one op on one connection, or not_found (unknown and invisible are indistinguishable),
	// connection_pending or broker_upgrade_needed.
	Resolve(ctx context.Context, p Principal, con string, opID string, version int) (OpDef, kit.AnyOp, error)
	// Connection returns a visible connection by id or label.
	Connection(ctx context.Context, p Principal, con string) (ConnectionRef, error)
}

// OpRuntime runs op code (connectors/kit) with a Ctx whose Do signs grants and executes through BrokerRouter (02 step
// 7). Implemented by gateway/internal/opruntime.
type OpRuntime interface {
	// Describe validates input and builds the descriptor parts the op provides (summary, targets, args).
	Describe(ctx context.Context, p Principal, def OpDef, op kit.AnyOp, input json.RawMessage) (Descriptor, string, error)
	// Run executes an allowed (or approved) call and returns the projected output.
	Run(ctx context.Context, call RunRequest) (RunResult, error)
}

// RunRequest is one execution of an op.
type RunRequest struct {
	// Until, if set, is when the run's requests are over: no grant is signed after it or lasts longer. A machine that was
	// suspended in between then sends nothing when it wakes.
	Until      time.Time
	Call       CallID
	Descriptor Descriptor
	Decision   Decision
	Def        OpDef
	Op         kit.AnyOp
	Input      json.RawMessage
	DH         [32]byte
	Approval   ApprovalID // set when executing an approved call
	// NoWrite runs a write whose plan sent nothing (its declared reads found every value already in place) without
	// an approval: op code's declared reads go out, and any request of its own is refused with conflict before it
	// is sent, so a call that would write now (the item changed since the plan) is never run unapproved.
	NoWrite bool
	Broker  BrokerID // set when an approval statement named the broker
	// Read is the approval the pages of this call's long read are covered by: the cursor for the next one names it.
	Read ApprovalID
	// ReadUntil is the fixed end signed by the approver; zero for a reader without a fixed end.
	ReadUntil time.Time
	// Raw is the request of a raw call (tiers http and graphql): the op runtime sends it as one request under a grant
	// for Raw.GrantOp instead of running op code. Op is nil then.
	Raw *RawRequest
	// MCP is the call of a vendor MCP tool (tier mcp, 2r): the op runtime sends it as one mcp action. Op is nil.
	MCP *MCPCall
	// Tentative commits op code's tentative keep record (kit.Tentative) in its own transaction, before the op asks
	// the service to make the item; Retract drops it (kit.Retract: the service refused). nil: nothing is recorded,
	// and both succeed.
	Tentative func(fields json.RawMessage) error
	Retract   func() error
	// Started commits that the request under grant gid may run at broker brk (callstart), before each request of the
	// run's own leaves. An error means that it must not leave. nil: nothing is recorded, as for a file fetched by its handle.
	Started func(ctx context.Context, brk BrokerID, gid []byte) error
}

// RunResult is the projected output and what the audit entry needs.
type RunResult struct {
	ServiceQuestion *ServiceQuestion // private interrupted call; not an agent output
	Output          json.RawMessage
	// NothingSent says for certain that no request of the run reached the service: each grant signed was refused by
	// the router before sending, or by the broker with a proved refusal that sends nothing. False when that isn't
	// certain. The op's declared reads don't count.
	NothingSent bool
	Grants      [][]byte       // gids, one per request
	Receipts    [][]byte       // receipt hashes, one per grant in Grants' order: nil for a request whose receipt never came
	Openings    []tlog.Opening // what the commitments of Receipts stand for (12 The receipt)
	Consumer    string         // for whom the grants were signed (GrantCaller)
	Way         string         // the way the last request took, manifest.WayAPI or WayTool; "" when none did, and for mail
	// KeptWay is the way that counts for what kelso keeps of the answer: WayAPI as soon as one request of the run or one of its declared
	// reads may have reached the API, whichever came last. "" when it isn't known, which counts as the API too.
	KeptWay string
	Broker  BrokerID
	Status  int // last upstream status
	// Answered says the server answered the last mail verb sent (the broker executed it; Status is its SMTP code,
	// 0 for IMAP): a call that fails after it is logged as answered, so reconciliation compares it with the verb's
	// receipt as an executed request (tlog CallEntry.Calls). HTTP answers say so by their Status.
	Answered bool
	// Last is the outcome of the last mail verb's grant when the server didn't answer it ("refused", "failed" or
	// "unknown"; "" when it did, and for every other op): the entry's claim about its last grant, which op code may
	// have gone past (a send whose sent copy the broker refused succeeds: the mail is sent). Never "ok".
	Last string
	// File is the call entry's file object for a download op (audit.File with deliver, the name's digest, types, class,
	// size, binding, and for inline content its sha256, sha256_source and hosts); nil for every other op. A file step's
	// grant and receipt are never in Grants and Receipts: its file.fetched entry carries them, so each grant is logged
	// on exactly one entry.
	File any
	// UploadHosts are the hosts of an upload op's upload steps, one per step sent, in order (netguard.Target
	// ReceiptHost: the host each step's receipt v3 names). The call entry's upload file object lists them as hosts,
	// so reconcile compares every upload step's receipt with the entry (25 Uploads, Audit).
	UploadHosts []string
	// Unscreened are output paths (screen path syntax) whose content no screening reads: a raw response's binary
	// body. The screening lists them as unscreened, which taints the read high (10 Levels per field).
	Unscreened []string
	// BrokenOff says that kelso, not the service, failed the run of a write after the service had answered a request
	// that may have made its change (a second request that couldn't be signed, or that the broker refused): the
	// error's code tells of the step that failed, not of the write.
	BrokenOff bool
}

// Signer is what grant signing needs from KeyWrapper: a per-workspace grant key (keywrap.PurposeGrantSign).
type Signer interface {
	Sign(ctx context.Context, message []byte) ([]byte, error)
	Public() crypto.PublicKey
	KeyID() string
}

// DefaultLock is a never_pass lock a connector suggests for a new connection (manifest defaults.locks), which
// EnsureConnection writes into the policy document for it.
type DefaultLock struct {
	Scope     map[string]string
	NeverPass []string
}
