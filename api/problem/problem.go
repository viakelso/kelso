// Package problem is the registry of stable error codes of the public API (13 Errors): each code's HTTP status,
// title and CLI exit code. Responses are RFC 9457 problem details with a "code" member. The OpenAPI enum of
// api/openapi/kelso.v1.yaml must list exactly these codes (a test checks it).
//
// Public contract (docs/design/36-contracts.md, How a contract may change). Adding a code is additive;
// changing a status or removing a code is a breaking API change.
package problem

import "net/http"

// Code is a stable, machine-readable error code.
type Code string

// Codes of 13 Errors, plus the later additions listed after them.
const (
	InvalidInput           Code = "invalid_input"
	Unauthenticated        Code = "unauthenticated"
	InvalidDPoP            Code = "invalid_dpop"
	InsufficientScope      Code = "insufficient_scope"
	LevelRequired          Code = "level_required"
	PolicyDenied           Code = "policy_denied"
	FloorDenied            Code = "floor_denied"
	TaintDenied            Code = "taint_denied"
	UseNotPermitted        Code = "use_not_permitted" // 403: the connection's credential may not be used for this, or not by this caller; reason says why (40)
	ProviderRule           Code = "provider_rule"     // 403: a rule of the service itself keeps such callers off this way to it; no setting of kelso changes that (09)
	SourceForbidden        Code = "source_forbidden"
	NotFound               Code = "not_found"
	DefinitionChanged      Code = "definition_changed"
	Unclassified           Code = "unclassified"
	Conflict               Code = "conflict"
	CursorInvalid          Code = "cursor_invalid"
	MaskingRequired        Code = "masking_required"
	TooManyPending         Code = "too_many_pending"
	RateLimited            Code = "rate_limited"
	BrokerUnavailable      Code = "broker_unavailable"
	BrokerStoreUnavailable Code = "broker_store_unavailable"
	BrokerRefused          Code = "broker_refused"
	UnknownOutcome         Code = "unknown_outcome"
	UpstreamError          Code = "upstream_error"
	Transient              Code = "transient"

	// Codes named in 06, 07, 08 and 10.
	StepUpRequired         Code = "step_up_required"         // 401: a fresh passkey assertion bound to this request is needed
	ConnectionPending      Code = "connection_pending"       // 409: a broker-local connection not adopted yet (06)
	BrokerUpgradeNeeded    Code = "broker_upgrade_needed"    // 409: the connection's broker group lacks this op (06)
	OAuthStateUnknown      Code = "oauth_state_unknown"      // 400: callback for an unknown or expired state (06)
	TargetUnresolved       Code = "target_unresolved"        // 400: a target could not be canonicalised (07)
	WithheldByFilter       Code = "withheld_by_filter"       // 403: raw/attachment access to a filtered item (10)
	UnknownPseudonym       Code = "unknown_pseudonym"        // 400: label not issued to this session (10)
	NoEligibleApprover     Code = "no_eligible_approver"     // 403: approver sets intersect to nobody (08)
	ApprovalExpired        Code = "approval_expired"         // 410: decided or executed too late (08)
	ApprovalClosed         Code = "approval_closed"          // 409: already decided, cancelled or executed (08)
	SessionInheritRequired Code = "session_inherit_required" // 400: an agent asked for a new work session (05)
	// TLSBindingMissing: no unexpired TLS binding signed by the gateway identity key covers the TLS key in use
	// (06 Gateway identity and TLS, ADR-0025). Clients (CLI, broker) raise it locally and fail closed; the gateway
	// returns it when it has no binding to serve. The fix is `kelso-gateway tls bind --cert <file>`.
	TLSBindingMissing Code = "tls_binding_missing" // 503
	Internal          Code = "internal"            // 500: a bug; the response carries no detail

	// Watches, subscriptions and registered app clients (23 Events from services, ADR-0031).
	WatchNotAllowed    Code = "watch_not_allowed"    // 403: policy doesn't allow the watch's read op, or the principal can't own watches (detail says which)
	WatchKindUnknown   Code = "watch_kind_unknown"   // 404: the connection's manifest has no such watch kind
	LimitExceeded      Code = "limit_exceeded"       // 429: a watch, source, subscription, queue or stream limit; detail names it (Limit*)
	SubscriptionGone   Code = "subscription_gone"    // 410: the subscription was deleted (revocation, expiry); create a new one
	InvalidClient      Code = "invalid_client"       // 401: an app's client authentication failed (private_key_jwt)
	ConsentRequired    Code = "consent_required"     // 403: the user hasn't consented to the app, or to this connection
	WithheldExpired    Code = "withheld_expired"     // 410: a withheld value is past its TTL and gone
	TaintSourceUnknown Code = "taint_source_unknown" // 400: kelso_taint_from names an event or item this chain wasn't given within 7 days
)

// Files (docs/design/25-files.md). secret_in_file, redirect_refused, redirect_limit and stalled
// reach the caller as broker_refused with the broker's code.
const (
	FileTypeRefused    Code = "file_type_refused"      // 415: the file's type is outside the allowlist; names the class, never the name
	FileTooLarge       Code = "file_too_large"         // 413: over the policy's or the broker's cap
	FileHandleGone     Code = "file_handle_gone"       // 410: the handle is used up, expired, or past its approval's exp
	FileExternal       Code = "file_external"          // 422: the file is hosted outside the service (an external link)
	FileTooLargeForMCP Code = "file_too_large_for_mcp" // 413: over the remote MCP blob limit; carries no URL
	FilePolicyChanged  Code = "file_policy_changed"    // 409: the decision at fetch differs from the call's; detail names the outcome
	FileChanged        Code = "file_changed"           // 409: the file's fingerprint, route parameters or size changed since the decision
	FileNotInTarget    Code = "file_not_in_target"     // 403: the file doesn't belong to the decided target; detail names the target field
	UploadUnsupported  Code = "upload_unsupported"     // 501: the service version can't serve this file (gitlab before 17.4)
	DigestMissing      Code = "digest_missing"         // CLI only: the Repr-Digest trailer is missing (a proxy dropped it); fails closed
	FileRefused        Code = "file_refused"           // CLI only: a local path outside the write roots, a symlink, an existing file, or the platform
)

// The agent interface (docs/design/24-agent-interface.md). The codes
// marked CLI-side are raised by the CLI alone; their status is what the CLI reports in its problem output.
const (
	ProfileAmbiguous  Code = "profile_ambiguous"   // CLI-side: several profiles apply and nothing chose one; choices and next list them
	ProfileNotAllowed Code = "profile_not_allowed" // CLI-side: the chosen profile isn't in the folder entry's profiles
	FolderAmbiguous   Code = "folder_ambiguous"    // CLI-side: $PWD and the resolved working directory select different folder entries
	AccountAmbiguous  Code = "account_ambiguous"   // 409: several accounts of the service can run the op and nothing chose one; choices lists them
	AccountUnknown    Code = "account_unknown"     // 404: an explicit account or a configured default names no usable account; never falls back
	OutsideFocus      Code = "outside_focus"       // 403: the op or account is outside the view's focus
	ReauthRequired    Code = "reauth_required"     // 401: the profile's login has ended; next is the login command
	SessionRequired   Code = "session_required"    // CLI-side: a child profile has no work session and no terminal can start one
	SessionEnded      Code = "session_ended"       // 409: the work session named in the token exchange ended (in the caller's lineage only)
)

// Chat actors (09 Manifest): an op that only some account kinds can run.
const (
	ActorMismatch Code = "actor_mismatch" // 403: the named account's kind (person or bot) can't run the op; choices list those that can
	// PersonTokenShared (403) refuses a shared connection whose account is a person (a user token) while the
	// workspace doesn't allow shared person accounts: calls, watch deliveries and adoption as shared.
	PersonTokenShared Code = "person_token_shared"
)

// AC additions (docs/design/30-agent-permissions.md, Approving in bulk).
const (
	NotGroupable Code = "not_groupable" // 409: a request of a group statement must be approved alone; detail names it and why
	// ChangeSetStale (409): the active policy is no longer the change set's base (someone changed it); propose again.
	ChangeSetStale Code = "change_set_stale"
	// ChangeSetNotAllowed (403): an item of a change set, or a request in setup mode, is off the allowlist or on the
	// never-in-setup list (30 Never in setup); the detail names the item and why.
	ChangeSetNotAllowed Code = "change_set_not_allowed"
)

// Confirmation codes (docs/design/05-identity-and-tokens.md, Confirmations).
const (
	StepUpDenied Code = "step_up_denied" // 403: the user denied the step-up handed off to the browser
)

// The end of an access (docs/design/05-identity-and-tokens.md, The clock). Only a new authorization by the person helps.
const (
	AuthorizationInactive Code = "authorization_inactive" // 401: nobody used the access for the gateway's limit
	AuthorizationExpired  Code = "authorization_expired"  // 401: the access has reached the end chosen for it
)

// TokenRefused says whether c is about the access token of the request: it is no longer accepted.
func TokenRefused(c Code) bool {
	return c == Unauthenticated || c == AuthorizationInactive || c == AuthorizationExpired
}

// Identity, confirmations without passkeys (ADR-0027) and teams (14), and the
// account model's codes (29 API changes).
const (
	ConfirmationMethodMismatch Code = "confirmation_method_mismatch" // 409: a passkey assertion in upstream mode, or an upstream confirmation in passkey mode
	UpstreamUnavailable        Code = "upstream_unavailable"         // 503: the workspace's provider can't be reached; nothing falls back
	UpstreamAuthFailed         Code = "upstream_auth_failed"         // 401: the provider's answer failed a check (state, nonce, token, link)
	ConfirmationStale          Code = "confirmation_stale"           // 401: the provider's auth_time is missing, too old or in the future
	InviteInvalid              Code = "invite_invalid"               // 410: the invite is unknown, used, revoked or expired (one answer for all)
	LastOwner                  Code = "last_owner"                   // 409: the change would leave the workspace without an active owner
	FloorPasskeyRequired       Code = "floor_passkey_required"       // 403: a floor action under floor_passkey needs the passkey half too
	PasswordOnlyProvider       Code = "password_only_provider"       // 401: the provider vouched with a password only, which the workspace refuses
	NotAMember                 Code = "not_a_member"                 // 403: the user isn't a member of what the request names (a connection)
	PersonalConnection         Code = "personal_connection"          // 403: an admin tried to widen, read or decide on another member's personal connection
	UpstreamHostsChanged       Code = "upstream_hosts_changed"       // 409: the provider's discovery names hosts that weren't pinned; an admin accepts them
	HostOnly                   Code = "host_only"                    // 403: the change needs the host command (ADR-0027 §4)
	ProviderSecretMissing      Code = "provider_secret_missing"      // 409: the provider's client secret isn't set yet; an admin sets it
	WorkspaceMismatch          Code = "workspace_mismatch"           // 403: Kelso-Workspace names another workspace than the token's
	WorkspaceUnknown           Code = "workspace_unknown"            // 404: no workspace of the caller has this id or slug (also when another has)
	MembershipInconsistent     Code = "membership_inconsistent"      // 403: the membership index and the workspace disagree; logged
	UserDisabled               Code = "user_disabled"                // 403: the token's user is disabled; the token works again once they are enabled
	// Client approvals (35): a registered app's signed decision on a held call.
	ClientApprovalDisabled Code = "client_approval_disabled" // 403: the app's signed_approval_decisions is off, or the app is disabled
	ClientDecisionInvalid  Code = "client_decision_invalid"  // 401: the signed decision fails a check; detail names it (signature, claims, expired, step_up_stale, replayed)
	ClientApprovalRefused  Code = "client_approval_refused"  // 403: policy asks more of a client's approval; detail: kelso_page or step_up
	// NotImplemented is a route this gateway doesn't implement. It is stable: a client shows the feature as not
	// available yet.
	NotImplemented Code = "not_implemented" // 501: this gateway doesn't offer the route yet
	// Managed workspaces (37 Refusals): why a managing app was refused, the same at the token endpoint and
	// on every request. Only WorkspaceDeleted and UserUnknown end an access.
	AssertionInvalid   Code = "assertion_invalid"    // 400, token endpoint only: the user assertion is wrong, expired or used; detail names the claim
	KeysDiffer         Code = "keys_differ"          // 400, token endpoint only: client authentication and assertion are signed with two act keys
	AppStopped         Code = "app_stopped"          // 403: the operator stopped the app
	WorkspaceCreating  Code = "workspace_creating"   // 403: not ready yet
	WorkspaceSuspended Code = "workspace_suspended"  // 403: detail by_app or by_operator
	WorkspaceDeleting  Code = "workspace_deleting"   // 403: detail by_app or by_operator
	WorkspaceDeleted   Code = "workspace_deleted"    // 403: gone for good
	UserUnknown        Code = "user_unknown"         // 403: the workspace has no such user, or removed them
	CeilingDenied      Code = "ceiling_denied"       // 403: outside the app's ceiling, or not offered; detail names the scope, connector, operation or permission
	AppLimitReached    Code = "app_limit_reached"    // 429: an hourly limit; detail users or destructions
	CheckUnavailable   Code = "check_unavailable"    // 503: the live check can't read what it needs
	ConnectCodeInvalid Code = "connect_code_invalid" // 403: a connect session's code can't be used so; nothing changed
)

// Limits named in the detail of limit_exceeded (23 Watches, The queue). Watches and subscriptions are counted against
// workspace settings (watches_per_principal and the like, defaults in the comments), which the problem's setting
// field names; the others are the gateway's own.
const (
	LimitWatches          = "watches"            // per workspace (setting, 5 000) and per principal (setting, 500)
	LimitSources          = "sources"            // per connection (50)
	LimitWatchesPerSource = "watches_per_source" // 32
	LimitPollBudget       = "poll_budget"        // the rate group's poll share at the sources' caps
	LimitPollBudgetShared = "poll_budget_shared" // the same, of a service app several connections share (23 Admission)
	LimitSubscriptions    = "subscriptions"      // per principal (setting, 20) and per workspace (setting, 500)
	LimitQueueStorage     = "queue_storage"      // per workspace (2 GB)
	LimitLongPolls        = "long_polls"         // concurrent, per principal (20) and per workspace (1 000)
	LimitStreams          = "streams"            // SSE streams per principal (10)
)

// Info describes one code.
type Info struct {
	Status   int    // HTTP status
	Title    string // short human title
	ExitCode int    // kelso CLI exit code: 2 invalid input, 3 not found, 4 denied, 5 approval pending, 6 unknown outcome, 7 retry later, 1 other
}

var registry = map[Code]Info{
	InvalidInput:           {http.StatusBadRequest, "Invalid input", 2},
	Unauthenticated:        {http.StatusUnauthorized, "Not authenticated", 4},
	InvalidDPoP:            {http.StatusUnauthorized, "Invalid DPoP proof", 4},
	InsufficientScope:      {http.StatusForbidden, "Insufficient scope", 4},
	LevelRequired:          {http.StatusForbidden, "Higher access level required", 4},
	PolicyDenied:           {http.StatusForbidden, "Denied by policy", 4},
	FloorDenied:            {http.StatusForbidden, "Denied by the floor", 4},
	TaintDenied:            {http.StatusForbidden, "Denied in a tainted session", 4},
	UseNotPermitted:        {http.StatusForbidden, "Use not permitted", 4},
	ProviderRule:           {http.StatusForbidden, "Not allowed by the service's own rule", 4},
	SourceForbidden:        {http.StatusForbidden, "The service refused", 4},
	NotFound:               {http.StatusNotFound, "Not found", 3},
	DefinitionChanged:      {http.StatusConflict, "Tool definition changed", 4},
	Unclassified:           {http.StatusConflict, "Tool not classified", 4},
	Conflict:               {http.StatusConflict, "Conflict", 1},
	CursorInvalid:          {http.StatusGone, "Cursor no longer valid", 2},
	MaskingRequired:        {http.StatusPreconditionFailed, "Masking profile required", 4},
	TooManyPending:         {http.StatusTooManyRequests, "Too many pending approvals", 7},
	RateLimited:            {http.StatusTooManyRequests, "Rate limited", 7},
	BrokerUnavailable:      {http.StatusServiceUnavailable, "Broker unavailable", 7},
	BrokerStoreUnavailable: {http.StatusServiceUnavailable, "Broker store unavailable", 7},
	BrokerRefused:          {http.StatusBadGateway, "Refused by the broker", 4},
	UnknownOutcome:         {http.StatusBadGateway, "Outcome unknown", 6},
	UpstreamError:          {http.StatusBadGateway, "Service error", 1},
	Transient:              {http.StatusServiceUnavailable, "Temporary service error", 7},
	StepUpRequired:         {http.StatusUnauthorized, "Passkey confirmation required", 4},
	ConnectionPending:      {http.StatusConflict, "Connection not adopted yet", 4},
	BrokerUpgradeNeeded:    {http.StatusConflict, "Broker upgrade needed", 4},
	OAuthStateUnknown:      {http.StatusBadRequest, "Unknown OAuth state", 2},
	TargetUnresolved:       {http.StatusBadRequest, "Target could not be resolved", 2},
	WithheldByFilter:       {http.StatusForbidden, "Withheld by a content filter", 4},
	UnknownPseudonym:       {http.StatusBadRequest, "Unknown pseudonym", 2},
	NoEligibleApprover:     {http.StatusForbidden, "No eligible approver", 4},
	ApprovalExpired:        {http.StatusGone, "Approval expired", 4},
	ApprovalClosed:         {http.StatusConflict, "Approval already closed", 4},
	SessionInheritRequired: {http.StatusBadRequest, "Work session must be inherited", 2},
	TLSBindingMissing:      {http.StatusServiceUnavailable, "TLS key not bound to the gateway identity", 4},
	Internal:               {http.StatusInternalServerError, "Internal error", 1},
	WatchNotAllowed:        {http.StatusForbidden, "Watch not allowed", 4},
	WatchKindUnknown:       {http.StatusNotFound, "Unknown watch kind", 3},
	LimitExceeded:          {http.StatusTooManyRequests, "Limit exceeded", 7},
	SubscriptionGone:       {http.StatusGone, "Subscription gone", 3},
	InvalidClient:          {http.StatusUnauthorized, "Client authentication failed", 4},
	ConsentRequired:        {http.StatusForbidden, "Consent required", 4},
	WithheldExpired:        {http.StatusGone, "Withheld value expired", 4},
	TaintSourceUnknown:     {http.StatusBadRequest, "Unknown taint source", 2},
	FileTypeRefused:        {http.StatusUnsupportedMediaType, "File type refused", 4},
	FileTooLarge:           {http.StatusRequestEntityTooLarge, "File too large", 4},
	FileHandleGone:         {http.StatusGone, "File handle gone", 3},
	FileExternal:           {http.StatusUnprocessableEntity, "File hosted outside the service", 4},
	FileTooLargeForMCP:     {http.StatusRequestEntityTooLarge, "File too large for MCP", 4},
	FilePolicyChanged:      {http.StatusConflict, "Policy changed since the call", 4},
	FileChanged:            {http.StatusConflict, "File changed since the call", 1},
	FileNotInTarget:        {http.StatusForbidden, "File not in the target", 4},
	UploadUnsupported:      {http.StatusNotImplemented, "Not supported by this service version", 1},
	DigestMissing:          {http.StatusBadGateway, "Transfer digest missing", 7},
	FileRefused:            {http.StatusForbidden, "Local file path refused", 2},
	ProfileAmbiguous:       {http.StatusConflict, "More than one profile applies", 2},
	ProfileNotAllowed:      {http.StatusForbidden, "Profile not allowed in this folder", 2},
	FolderAmbiguous:        {http.StatusConflict, "More than one folder entry applies", 2},
	AccountAmbiguous:       {http.StatusConflict, "More than one account can run this op", 2},
	AccountUnknown:         {http.StatusNotFound, "Unknown account", 3},
	OutsideFocus:           {http.StatusForbidden, "Outside this folder's focus", 2},
	ReauthRequired:         {http.StatusUnauthorized, "Sign-in required", 4},
	SessionRequired:        {http.StatusConflict, "Work session required", 4},
	SessionEnded:           {http.StatusConflict, "Work session ended", 4},
	NotGroupable:           {http.StatusConflict, "Approved one at a time", 4},
	ChangeSetStale:         {http.StatusConflict, "The policy changed since the set was proposed", 1},
	ChangeSetNotAllowed:    {http.StatusForbidden, "Not allowed in a change set or setup mode", 4},
	ActorMismatch:          {http.StatusForbidden, "This account can't run this op", 2},
	PersonTokenShared:      {http.StatusForbidden, "A person's account can't be shared", 4},
	StepUpDenied:           {http.StatusForbidden, "Step-up denied", 4},
	AuthorizationInactive:  {http.StatusUnauthorized, "Access ended for lack of use", 4},
	AuthorizationExpired:   {http.StatusUnauthorized, "Access ended", 4},

	ConfirmationMethodMismatch: {http.StatusConflict, "Confirmation in the wrong method", 4},
	UpstreamUnavailable:        {http.StatusServiceUnavailable, "Identity provider unavailable", 7},
	UpstreamAuthFailed:         {http.StatusUnauthorized, "Identity provider sign-in failed", 4},
	ConfirmationStale:          {http.StatusUnauthorized, "Sign-in at the provider not fresh", 4},
	InviteInvalid:              {http.StatusGone, "Invite not valid", 4},
	LastOwner:                  {http.StatusConflict, "Last owner", 4},
	FloorPasskeyRequired:       {http.StatusForbidden, "Passkey required as well", 4},
	PasswordOnlyProvider:       {http.StatusUnauthorized, "Password-only sign-in refused", 4},
	NotAMember:                 {http.StatusForbidden, "Not a member", 4},
	PersonalConnection:         {http.StatusForbidden, "Another member's personal connection", 4},
	UpstreamHostsChanged:       {http.StatusConflict, "Identity provider hosts changed", 4},
	HostOnly:                   {http.StatusForbidden, "Host command required", 4},
	ProviderSecretMissing:      {http.StatusConflict, "Identity provider secret not set", 4},
	WorkspaceMismatch:          {http.StatusForbidden, "Workspace mismatch", 4},
	WorkspaceUnknown:           {http.StatusNotFound, "Unknown workspace", 3},
	NotImplemented:             {http.StatusNotImplemented, "Not available yet", 1},
	MembershipInconsistent:     {http.StatusForbidden, "Membership inconsistent", 4},
	UserDisabled:               {http.StatusForbidden, "User disabled", 4},
	AssertionInvalid:           {http.StatusBadRequest, "User assertion refused", 4},
	KeysDiffer:                 {http.StatusBadRequest, "Signed with two keys", 4},
	AppStopped:                 {http.StatusForbidden, "App stopped", 4},
	WorkspaceCreating:          {http.StatusForbidden, "Workspace not ready yet", 7},
	WorkspaceSuspended:         {http.StatusForbidden, "Workspace suspended", 4},
	WorkspaceDeleting:          {http.StatusForbidden, "Workspace in deletion", 4},
	WorkspaceDeleted:           {http.StatusForbidden, "Workspace deleted", 4},
	UserUnknown:                {http.StatusForbidden, "Unknown user", 4},
	CeilingDenied:              {http.StatusForbidden, "Outside the app's ceiling", 4},
	AppLimitReached:            {http.StatusTooManyRequests, "Hourly limit reached", 7},
	CheckUnavailable:           {http.StatusServiceUnavailable, "Check not possible now", 7},
	ConnectCodeInvalid:         {http.StatusForbidden, "Connect code refused", 4},
	ClientApprovalDisabled:     {http.StatusForbidden, "Client approvals not enabled for this app", 4},
	ClientDecisionInvalid:      {http.StatusUnauthorized, "Signed decision refused", 4},
	ClientApprovalRefused:      {http.StatusForbidden, "Approve this on kelso's approval page", 4},
}

// Lookup returns the registry entry for a code.
func Lookup(c Code) (Info, bool) {
	i, ok := registry[c]
	return i, ok
}

// Codes returns every registered code.
func Codes() []Code {
	out := make([]Code, 0, len(registry))
	for c := range registry {
		out = append(out, c)
	}
	return out
}

// CanPass says whether a request refused with c may succeed later as it is, nil for a code that doesn't say.
func CanPass(c Code) *bool {
	switch c {
	case UserDisabled, AppStopped, WorkspaceCreating, WorkspaceSuspended, CeilingDenied, AppLimitReached, CheckUnavailable:
		can := true
		return &can
	case InvalidClient, AssertionInvalid, KeysDiffer, ConnectCodeInvalid, WorkspaceUnknown, WorkspaceDeleted, UserUnknown, AuthorizationInactive, AuthorizationExpired:
		can := false
		return &can
	}
	return nil
}

// ExitApprovalPending is the CLI exit code for a call held for approval (202, not an error).
const ExitApprovalPending = 5

// TypeBase is the prefix of the problem "type" URI; the code is appended ("…/errors/policy_denied").
const TypeBase = "https://viakelso.com/errors/"
