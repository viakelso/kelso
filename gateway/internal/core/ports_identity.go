package core

import (
	"context"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/evidence"
)

// This file holds the identity and team ports: upstream identity (ADR-0026), confirmations by either method (ADR-0027),
// the account's passkeys (29 Passkey provenance), teams and memberships, the activation gate and the approver resolver.
// Each port has an in-memory fake in core/fakes; a hook that calls one keeps its default behaviour while the port is
// nil. Contracts like ports.go (docs/design/36-contracts.md, How a contract may change).

// Typed ids (re-exported from ids).
type (
	AccountID          = ids.AccountID
	InviteID           = ids.InviteID
	ConfirmChallengeID = ids.ConfirmChallengeID
	IdentityProviderID = ids.IdentityProviderID
)

// ---------------------------------------------------------------------------------------------------------------
// Upstream identity (gateway/internal/upstream)
// ---------------------------------------------------------------------------------------------------------------

// UpstreamPurpose is why an upstream sign-in is started (POST /v1/auth/upstream/begin).
type UpstreamPurpose string

// Upstream purposes.
const (
	UpstreamSignIn  UpstreamPurpose = "sign_in"
	UpstreamLink    UpstreamPurpose = "link"
	UpstreamConfirm UpstreamPurpose = "confirm"
)

// UpstreamBegin is the start of an upstream sign-in.
type UpstreamBegin struct {
	Workspace WorkspaceID
	Purpose   UpstreamPurpose
	// Challenge is the confirmation challenge a confirm purpose completes; empty otherwise.
	Challenge ConfirmChallengeID
	// IdP names the provider; empty while a workspace has at most one.
	IdP IdentityProviderID
	// Binder is the browser's binder cookie value (__Host-kelso-upstream); Begin sets a new one only when empty.
	Binder string
}

// UpstreamRedirect is what Begin returns: the provider URL (response_mode=query) and the binder cookie to set when
// the browser had none.
type UpstreamRedirect struct {
	URL       string
	SetBinder string
	ExpiresAt time.Time
}

// UpstreamClaims are the verified claims of an ID token the callback accepted.
type UpstreamClaims struct {
	IdP      IdentityProviderID
	Issuer   string
	Subject  string
	AuthTime time.Time
	ACR      string
	AMR      []string
	Email    string // display only: a verified address never makes a link
	Name     string
	// IDToken is the compact token as received, for upstream evidence (pkg/evidence.UpstreamEvidence.IDT).
	IDToken string
	// Purpose and Challenge are the state the flow was begun with.
	Purpose   UpstreamPurpose
	Challenge ConfirmChallengeID
}

// RecheckResult is the backstop's answer for a linked user (ADR-0026 §6). Its error says what to do: none passes,
// upstream_auth_failed needs a fresh upstream sign-in, upstream_unavailable (Unavailable) changes nothing and is
// retried. No answer of the provider disables the membership.
type RecheckResult struct {
	Unavailable bool
}

// UpstreamIdentity is a workspace's upstream OpenID relying party. Implemented by gateway/internal/upstream.
type UpstreamIdentity interface {
	// Begin starts a sign-in at the workspace's provider: state (naming the provider), nonce, PKCE S256.
	Begin(ctx context.Context, b UpstreamBegin) (UpstreamRedirect, error)
	// Complete exchanges the code of a callback (query parameters as received) and returns the verified claims.
	// It runs outside any database transaction. binder is the browser's binder cookie.
	Complete(ctx context.Context, query map[string]string, binder string) (UpstreamClaims, error)
	// Recheck asks the provider about a linked user, at most once per the provider's recheck interval.
	Recheck(ctx context.Context, wsp WorkspaceID, user UserID) (RecheckResult, error)
}

// ---------------------------------------------------------------------------------------------------------------
// Confirmations (gateway/internal/confirm)
// ---------------------------------------------------------------------------------------------------------------

// ConfirmMethod is a confirmation method: a challenge's (passkey or upstream), a person's, or the workspace's setting,
// which may also be per_person.
type ConfirmMethod string

// Confirmation methods; a challenge records the one it was created under (passkey or upstream).
const (
	ConfirmPasskey  ConfirmMethod = "passkey"
	ConfirmUpstream ConfirmMethod = "upstream"
	// ConfirmPerPerson is a workspace setting only (ADR-0027 §1): each person confirms at the provider when their
	// latest accepted ID token there proves acr_any/amr_any, and otherwise with their passkey; a passkey is accepted
	// from anyone who has one. Without a provider, or with neither acr_any nor amr_any set, it is passkey.
	ConfirmPerPerson ConfirmMethod = "per_person"
)

type confirmMethodKey struct{}

// WithConfirmMethod asks, for the confirmation challenge made under ctx, for method m rather than the person's own
// (the per_person setting accepts either of a person's methods; the others refuse another one).
func WithConfirmMethod(ctx context.Context, m ConfirmMethod) context.Context {
	return context.WithValue(ctx, confirmMethodKey{}, m)
}

// RequestedConfirmMethod is the method WithConfirmMethod asked for, or "".
func RequestedConfirmMethod(ctx context.Context) ConfirmMethod {
	m, _ := ctx.Value(confirmMethodKey{}).(ConfirmMethod)
	return m
}

// ConfirmPurpose is what a confirmation confirms (confirm_challenges.purpose). Sign-in and passkey registration
// are not confirmations.
type ConfirmPurpose string

// Confirmation purposes.
const (
	ConfirmStepUp     ConfirmPurpose = "step_up"
	ConfirmApproval   ConfirmPurpose = "approval"
	ConfirmConnection ConfirmPurpose = "connection"
	ConfirmLink       ConfirmPurpose = "link"
)

// Confirmation statuses (GET /v1/confirm/{challenge}).
const (
	ConfirmStatusPending    = "pending"
	ConfirmStatusUpstreamOK = "upstream_ok"
	ConfirmStatusConfirmed  = "confirmed"
	ConfirmStatusDenied     = "denied"
	ConfirmStatusExpired    = "expired"
)

// ConfirmChallenge is a created confirmation challenge.
type ConfirmChallenge struct {
	ID        ConfirmChallengeID
	Purpose   ConfirmPurpose
	Reference string // what is confirmed: a request hash's hex, an approval or statement id, a link target
	Method    ConfirmMethod
	// Bound is the value bound into the challenge: the statement's challenge or the request hash.
	Bound []byte
	// Options are WebAuthn request options (passkey) whose challenge is Bound; nil for upstream.
	Options *WebAuthnOptions
	// Begin carries the parameters of POST /v1/auth/upstream/begin (upstream); nil for passkey.
	Begin *UpstreamBegin
	// Floor: a floor action under floor_passkey (ADR-0027 §7). The upstream confirmation comes first, then a passkey
	// assertion over Bound (Options) on the same challenge.
	Floor     bool
	ExpiresAt time.Time
}

// ConfirmEvidence is one spent evidence of a challenge, by kind (evidence.EvidenceItem's shape, as verified).
type ConfirmEvidence struct {
	Kind evidence.Kind
	// User is the confirming user; Credential the passkey (WebAuthn); Issuer and Subject the link (upstream).
	User       UserID
	Credential []byte
	Issuer     string
	Subject    string
	At         time.Time
}

// Confirmer creates and spends confirmation challenges for both methods. Its default implementation is the passkey
// path; every challenge, passkey or upstream, lives in confirm_challenges. Authenticator.VerifyStepUp delegates to it.
// Implemented by gateway/internal/confirm.
type Confirmer interface {
	// Create makes a challenge for purpose over reference, binding bound, that expires at expires: the caller's
	// own deadline (an approval statement's exp), so the challenge never outlives what it confirms.
	Create(ctx context.Context, p Principal, purpose ConfirmPurpose, reference string, bound []byte, expires time.Time) (ConfirmChallenge, error)
	// Prepare asks what Spend can't ask inside the caller's transaction (the identity side) and returns the context to
	// call Spend with. Spending a step-up without it is refused where the answer matters.
	Prepare(ctx context.Context, p Principal, id ConfirmChallengeID, purpose ConfirmPurpose) context.Context
	// Spend consumes a challenge inside the caller's transaction (used_at IS NULL, unexpired, same purpose and
	// bound value) and returns its evidence.
	Spend(ctx context.Context, q *store.Queries, p Principal, id ConfirmChallengeID, purpose ConfirmPurpose, bound []byte) ([]ConfirmEvidence, error)
	// Method returns the workspace's current method setting (passkey, upstream or per_person).
	Method(ctx context.Context, wsp WorkspaceID) (ConfirmMethod, error)
	// MethodFor returns how user confirms by default (passkey or upstream): the workspace's method, or under
	// per_person the person's own.
	MethodFor(ctx context.Context, wsp WorkspaceID, user UserID) (ConfirmMethod, error)
	// Accepts returns nil when user may confirm in method m (passkey or upstream), else confirmation_method_mismatch.
	Accepts(ctx context.Context, wsp WorkspaceID, user UserID, m ConfirmMethod) error
	// Required returns the evidence kinds an action needs: both kinds for a floor action under floor_passkey.
	Required(ctx context.Context, p Principal, purpose ConfirmPurpose, reference string) ([]evidence.Kind, error)
	// Eligible says whether user can confirm purpose for reference at all, and if not, a pending_reason.
	Eligible(ctx context.Context, wsp WorkspaceID, user UserID, purpose ConfirmPurpose, reference string) (bool, PendingReason, error)
}

// RegistrationGate is asked by passkey registration before it starts (floor_passkey enrolment, ADR-0027 §7). The
// default allows every registration. Implemented by gateway/internal/confirm.
type RegistrationGate interface {
	// Allow returns nil, or a held approval of kelso.passkey.enrol@1 (passkey.enrol_held), or an error.
	Allow(ctx context.Context, p Principal) (held *Approval, err error)
	// Consume is asked again when the registration finishes, right before the passkey is stored: what Allow let
	// start may no longer hold (the settings changed since), and an approved first passkey's allowance is used here,
	// once. stepUp is the registration's own step-up, spent already. A refusal stores nothing.
	Consume(ctx context.Context, p Principal, stepUp ConfirmChallengeID) error
}

// ---------------------------------------------------------------------------------------------------------------
// Account passkeys (gateway/internal/authn/passkeydir.go)
// ---------------------------------------------------------------------------------------------------------------

// PasskeyProvenance says how far a passkey admits (29 Passkey provenance).
type PasskeyProvenance string

// Provenances.
const (
	// ProvenanceAccount admits to every workspace the account is an active member of.
	ProvenanceAccount PasskeyProvenance = "account"
	// ProvenanceIdP admits only to the workspace whose provider admitted the registering session.
	ProvenanceIdP PasskeyProvenance = "idp"
)

// PasskeyRecord is a passkey as the directory returns it for one workspace.
type PasskeyRecord struct {
	PasskeyKey
	Account    AccountID // empty for a workspace passkey without an account
	Provenance PasskeyProvenance
	// IdPWorkspace is the one workspace an idp passkey reaches.
	IdPWorkspace WorkspaceID
	CredentialID []byte
}

// PasskeyDirectory is the only way step-up, approval decisions and the owner passkeys read passkeys. A record is
// returned only when its provenance reaches wsp and the account's membership there is active (not_found otherwise). The
// default reads the workspace's passkeys table; authn's directory reads the identity side.
type PasskeyDirectory interface {
	Credential(ctx context.Context, wsp WorkspaceID, credentialID []byte) (PasskeyRecord, error)
	ForUser(ctx context.Context, wsp WorkspaceID, user UserID) ([]PasskeyRecord, error)
}

// ---------------------------------------------------------------------------------------------------------------
// Teams (gateway/internal/team)
// ---------------------------------------------------------------------------------------------------------------

// User statuses (users.status).
const (
	UserActive   = "active"
	UserDisabled = "disabled"
	UserLeft     = "left"
)

// TeamUser is a workspace user as the admin API shows it.
type TeamUser struct {
	ID          UserID     `json:"id"`
	Account     AccountID  `json:"account,omitempty"`
	DisplayName string     `json:"display_name"`
	Status      string     `json:"status"`
	Roles       []string   `json:"roles"`
	CreatedAt   time.Time  `json:"created_at"`
	LeftAt      *time.Time `json:"left_at,omitempty"`
}

// ExternalUser is a user of a managed workspace as its managing app sees them (37 API).
type ExternalUser struct {
	ID         UserID
	ExternalID string // the app's own name for them
	Created    time.Time
	Disabled   bool
	Removed    *time.Time
}

// The states of a ManagedConnection (37 Destroying a credential).
const (
	ManagedActive             = "active"
	ManagedDisabled           = "disabled" // it has ended, and its credential isn't ordered destroyed yet, or still deletes its drafts
	ManagedDestructionPending = "destruction_pending"
	ManagedDestroyed          = "destroyed"
)

// ManagedConnection is an account of a managed workspace's user as the managing app sees it.
type ManagedConnection struct {
	ID              ConnectionID
	User            string // the app's own name for them
	Connector       string
	State           string
	Health          string // in ManagedActive: an OpenAPI ConnectionState
	AccountID       string
	AccountIDSteady *bool
	AccountHost     string
	AccountLabel    string
	SignIn          string // the connector's authorization variant that its credential was made with; empty: none, or not known
	SignInReported  bool   // the pool has said what its credential is: an empty SignIn then stays so, as for a pasted token
	// AgentsNeedSignIn: a rule of the service shuts agents out, or will, until its person connects it again.
	AgentsNeedSignIn bool
	Limited          bool // the pool's host limits it further
	Created          time.Time
	Destroyed        *time.Time // in ManagedDestroyed: when the pool first confirmed the last of it
	Confirmed        bool       // the pool has confirmed the newest order, at its present connection
	Ordered          bool       // its destruction is ordered
	Beyond           bool       // it has ended, and its credential was in a store that the workspace has no more: nobody can order it destroyed
	Scheduled        ScheduledLeft
	ServiceAccess    *ManagedServiceAccess
}

// ManagedServiceAccess is what an individual disconnect did to end access at the service.
type ManagedServiceAccess struct {
	State        string
	Reason       string
	Page         string
	Instructions string
}

// ServiceAccess is the deletion's count of accesses not ended at one service, without account identities.
type ServiceAccess struct {
	Ended        int64  `json:"ended"`
	NotKnown     int64  `json:"not_known"`
	Service      string `json:"service"`
	NotEnded     int64  `json:"not_ended"`
	Page         string `json:"page"`
	Instructions string `json:"instructions"`
}

// ScheduledLeft is what kelso couldn't delete at a service before the credential went, and which the service acts on by itself.
type ScheduledLeft struct {
	Count int
	Items []ScheduledItem // the first MaxScheduledLeft, the first to act first
}

// ScheduledItem is one of them: its connection and time, and nothing of what it is.
type ScheduledItem struct {
	Connection ConnectionID `json:"connection"`
	ActsAt     *time.Time   `json:"acts_at,omitempty"` // nil: not known
}

// MaxScheduledLeft bounds the items that are named.
const MaxScheduledLeft = 100

// ManagedConnectionFilter chooses among them. The zero value is all.
type ManagedConnectionFilter struct {
	User  string // the app's own name
	After ConnectionID
	Limit int
}

// Invite is an invitation as the admin API shows it; the token is shown once, at creation.
type Invite struct {
	ID         InviteID   `json:"id"`
	Role       string     `json:"role"`
	CreatedBy  UserID     `json:"created_by"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	AcceptedAt *time.Time `json:"accepted_at,omitempty"`
	AcceptedBy UserID     `json:"accepted_by,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	Token      string     `json:"token,omitempty"`
}

// TeamService manages a workspace's users, invites, roles and connection members. Implemented by gateway/internal/team.
type TeamService interface {
	Users(ctx context.Context, p Principal) ([]TeamUser, error)
	User(ctx context.Context, p Principal, id UserID) (TeamUser, error)
	// Remove runs the leave procedure for another member (last_owner when it would leave no owner).
	Remove(ctx context.Context, p Principal, id UserID) error
	// Leave runs the leave procedure for the caller's own membership.
	Leave(ctx context.Context, p Principal) error
	SetRole(ctx context.Context, p Principal, id UserID, role string, on bool) error
	Invite(ctx context.Context, p Principal, role string, ttl time.Duration) (Invite, error)
	Invites(ctx context.Context, p Principal) ([]Invite, error)
	RevokeInvite(ctx context.Context, p Principal, id InviteID) error
	ConnectionMembers(ctx context.Context, p Principal, con ConnectionID) ([]UserID, error)
	SetConnectionMembers(ctx context.Context, p Principal, con ConnectionID, users []UserID) error
}

// Membership answers who may see a connection (catalog visibility, pipeline step 2). Implemented by
// gateway/internal/team; the default lets everyone see every connection.
type Membership interface {
	Visible(ctx context.Context, p Principal, con ConnectionID) (bool, error)
	// Personal reports a personal connection's owner.
	Personal(ctx context.Context, wsp WorkspaceID, con ConnectionID) (owner UserID, ok bool, err error)
}

// ---------------------------------------------------------------------------------------------------------------
// Two-person activation and approvers
// ---------------------------------------------------------------------------------------------------------------

// PolicyChangeClass is the classification of a policy change: whether it widens, and why (reasons name rules,
// sections and paths, never values). policy.Change is this type; it lives here so ActivationGate can name it.
type PolicyChangeClass struct {
	Widening bool     `json:"widening"`
	Reasons  []string `json:"reasons,omitempty"`
	// PersonalWidening names the personal connections whose owner's entry the change widens.
	PersonalWidening []ConnectionID `json:"personal_widening,omitempty"`
	// OwnerWidening names the personal connections an activation widens with their own owner's confirmation: the
	// owner activates it, with their step-up (policy.Store's activation checks). Those aren't in PersonalWidening.
	OwnerWidening []ConnectionID `json:"owner_widening,omitempty"`
	// Version and ActiveETag name an activation for ActivationGate: the version being activated and the ETag of the
	// active version it replaces (empty when there is none), so a held activation runs against it.
	Version    int    `json:"-"`
	ActiveETag string `json:"-"`
}

// NoActiveVersion, as PolicyStore.Activate's ifMatch, requires that the workspace has no active version: a held first
// activation runs only while there is still none. An ETag is a hex hash, never this word.
const NoActiveVersion = "none"

// ActivationGate is asked at every policy activation, a version stored and activated in one step (permission
// settings, a new connection) included. Check decides inside the activation's transaction, under the workspace's
// policy lock, on q: false goes ahead, true holds the activation, which then doesn't happen. It opens no
// transaction of its own. Hold is called once that transaction has ended, for an activation Check held, and returns
// the approval of kelso.policy.activate@1 a second owner or admin decides (the caller answers core.HeldError).
// Implemented by gateway/internal/approvals; without a gate every activation goes ahead.
type ActivationGate interface {
	Check(ctx context.Context, q *store.Queries, p Principal, wsp WorkspaceID, change PolicyChangeClass) (hold bool, err error)
	Hold(ctx context.Context, p Principal, wsp WorkspaceID, change PolicyChangeClass) (Approval, error)
}

type approvedKey struct{}

// WithApproved returns ctx carrying the approval whose execution makes a change: the audit entries the change writes
// name it. Only the gateway's own code that executes an approved change puts it in a context.
func WithApproved(ctx context.Context, id ApprovalID) context.Context {
	return context.WithValue(ctx, approvedKey{}, id)
}

// ApprovedFrom returns the approval of ctx (WithApproved), if any.
func ApprovedFrom(ctx context.Context) (ApprovalID, bool) {
	id, ok := ctx.Value(approvedKey{}).(ApprovalID)
	return id, ok && id != ""
}

type ownerConfirmedKey struct{}

// WithOwnerConfirmed returns ctx, the run of an approved policy activation (WithApproved), carrying the personal
// connections whose owner confirmed widening them when the activation was held (PolicyChangeClass.OwnerWidening,
// bound into the approval). The run widens no other personal connection on that approval. Only the gateway's own
// code that executes an approved activation puts it in a context.
func WithOwnerConfirmed(ctx context.Context, cons []ConnectionID) context.Context {
	return context.WithValue(ctx, ownerConfirmedKey{}, cons)
}

// OwnerConfirmedFrom returns the connections of ctx (WithOwnerConfirmed), if any.
func OwnerConfirmedFrom(ctx context.Context) []ConnectionID {
	v, _ := ctx.Value(ownerConfirmedKey{}).([]ConnectionID)
	return v
}

type ownerTouchKey struct{}

// ownerTouch is what a person's touch over more than one request covers on their own personal connections: the lines it
// showed, or whatever the request loosens.
type ownerTouch struct {
	all   bool
	shown []string
}

// WithOwnerTouch returns ctx, a request the gateway runs with a person's touch over a change set or a setup mode, with
// the lines that touch, or the mode's log, showed for it. An activation loosens the person's own personal connection
// only when all of its lines are among them. Only the gateway's own code puts it in a context.
func WithOwnerTouch(ctx context.Context, shown []string) context.Context {
	return context.WithValue(ctx, ownerTouchKey{}, ownerTouch{shown: shown})
}

// WithOwnerUndo returns ctx, the undo of a change set by a person with their touch: what the undo brings back holds for
// their own personal connections too.
func WithOwnerUndo(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownerTouchKey{}, ownerTouch{all: true})
}

// OwnerTouchCovers reports whether ctx carries a touch that covers all of lines.
func OwnerTouchCovers(ctx context.Context, lines []string) bool {
	t, ok := ctx.Value(ownerTouchKey{}).(ownerTouch)
	return ok && (t.all || !slices.ContainsFunc(lines, func(l string) bool { return !slices.Contains(t.shown, l) }))
}

// PolicyExpected is the active policy version that a change of several steps builds on: its ETag ("" while none is active)
// and, when the change records it, its number. A step that makes a version active over it moves it to that version, as the
// policy store knows from the step's own transaction: reading the active version after a step instead would take one that
// somebody else activated meanwhile for the step's own.
type PolicyExpected struct {
	ETag    string
	Version int
}

type policyExpectedKey struct{}

// WithPolicyExpected returns ctx, whose policy writes move e. An activation that names no version is refused when one became
// active while e expects none.
func WithPolicyExpected(ctx context.Context, e *PolicyExpected) context.Context {
	return context.WithValue(ctx, policyExpectedKey{}, e)
}

// PolicyExpectedFrom returns the PolicyExpected of ctx, nil when it has none.
func PolicyExpectedFrom(ctx context.Context) *PolicyExpected {
	e, _ := ctx.Value(policyExpectedKey{}).(*PolicyExpected)
	return e
}

// PolicyWritten moves the PolicyExpected of ctx to v, which a policy write made active over the version from (its ETag, ""
// for none). Over another version than the expected one it stays, so the change's next step finds that it moved.
func PolicyWritten(ctx context.Context, from string, v PolicyVersion) {
	if e := PolicyExpectedFrom(ctx); e != nil && e.ETag == from {
		e.ETag, e.Version = v.ETag, v.Version
	}
}

type stepUpKey struct{}

// WithStepUp returns ctx marking its request as made with a fresh step-up (05 Step-up): a passkey assertion, or the
// upstream confirmation in an idp workspace, verified for exactly this request within its core.StepUpLifetime. Only the
// gateway's own code puts it in a context: the API once it verified the request's Kelso-Step-Up, and the run of an
// approved change, whose approver's touch over that exact change is its step-up. The team service asks for it on every
// change to an owner's role.
func WithStepUp(ctx context.Context) context.Context {
	return context.WithValue(ctx, stepUpKey{}, true)
}

// SteppedUp reports whether ctx carries a fresh step-up (WithStepUp).
func SteppedUp(ctx context.Context) bool { v, _ := ctx.Value(stepUpKey{}).(bool); return v }

// HeldError is a change held for a second owner or admin: the approval to wait for. The API answers it with 202 and the
// approval.
type HeldError struct{ Approval Approval }

func (e *HeldError) Error() string { return "held for approval " + string(e.Approval.ID) }

// ApproverResolver resolves an approver spec to users. For a personal connection it returns the owner only, whatever
// the spec says. Implemented by gateway/internal/approvals.
type ApproverResolver interface {
	Resolve(ctx context.Context, wsp WorkspaceID, con ConnectionID, spec ApproverSpec) ([]UserID, error)
}

// ApprovalReassigner moves the pending approvals a leaving user could decide (ApprovalService.ReassignFor). It is a
// separate interface so ApprovalService doesn't change; the approval service implements it.
type ApprovalReassigner interface {
	ReassignFor(ctx context.Context, wsp WorkspaceID, user UserID) error
	// WithdrawAll cancels those of the approvals ids that still wait: the requests of the leaving user.
	WithdrawAll(ctx context.Context, wsp WorkspaceID, ids []string, by, reason string) error
}

// PendingReason says why a pending approval can't be decided yet (Approval.PendingReason).
type PendingReason string

// Pending reasons.
const (
	PendingFloorPasskeyRequired PendingReason = "floor_passkey_required"
	// PendingPasskeyRequired: under per_person the person confirms with a passkey and has none yet.
	PendingPasskeyRequired      PendingReason = "passkey_required"
	PendingQuorumIncomplete     PendingReason = "quorum_incomplete"
	PendingSecondPersonRequired PendingReason = "second_person_required"
)

// Internal ops of settings and teams (InternalOps keys).
const (
	OpPolicyActivate        = "kelso.policy.activate@1"
	OpSettingsTeam          = "kelso.settings.team@1"
	OpTeamMember            = "kelso.team.member@1"
	OpSettingsConfirmations = "kelso.settings.confirmations@1"
	OpPasskeyEnrol          = "kelso.passkey.enrol@1" //nolint:gosec // G101: an op name, not a credential
	OpSettingsIdP           = "kelso.settings.idp@1"
	// OpSettingsLimits is a raise of the workspace's approval limits held under the two-person rule (LimitWidens).
	OpSettingsLimits = "kelso.settings.limits@1"
	// OpSettingsAccess is a longer time for the workspace's accesses held under the two-person rule.
	OpSettingsAccess = "kelso.settings.access@1"
)

// EvidenceVerifier verifies a decision's evidence set inside gateway/internal/approvals: each evidence by kind, and the
// set against Confirmer.Required. The passkey verifier is its default.
type EvidenceVerifier interface {
	Verify(ctx context.Context, p Principal, st []byte, challenge []byte, set evidence.DecisionEvidence) ([]ConfirmEvidence, error)
}
