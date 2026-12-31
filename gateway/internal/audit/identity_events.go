package audit

// Audit events of upstream sign-in and confirmations (ADR-0026, ADR-0027), teams (14) and account events
// (29 Account events in workspace logs). The names never change: offline verification and the member-scoped views read
// them.
//
// Account events are metadata only and never name another workspace, its providers, or an address the member
// doesn't show in this workspace (29 Account events in workspace logs): they say what kind of change happened and
// when, and are appended to the log of every workspace the account is an active member of.
const (
	// Upstream identity.
	EventUpstreamLinked       = "upstream.linked"        // a link (iss, sub) of a membership to a provider: user, idp, iss, sub, via, other_links
	EventUpstreamUnlinked     = "upstream.unlinked"      // a link removed: user, idp, iss, sub
	EventUpstreamKeySeen      = "upstream.key_seen"      // a provider key first signed an accepted token: idp, iss, kid, jwk, thumbprint (RFC 7638), jwks_uri
	EventUpstreamSignedIn     = "upstream.signed_in"     // a sign-in through the provider: user, idp
	EventUpstreamHostsChanged = "upstream.hosts_changed" // discovery named hosts that weren't pinned (refused), or an admin accepted them
	// The provider's definitive answer at a recheck (invalid_grant, subject_changed): the link needs a fresh upstream
	// sign-in; user, idp, link, reason. The membership stays active (ADR-0026 §6).
	EventUpstreamReauthRequired = "upstream.reauth_required"
	// The provider said a person is gone (a signed deprovisioning event), or the host offboarded them (ADR-0027 §8):
	// the link needs a fresh sign-in, its sessions and the person's token families ended; user, idp, link, iss, sub,
	// via (event or host), and for an event body_sha256. The membership stays active.
	EventUpstreamDeprovisioned = "upstream.deprovisioned"
	// A web session's grant ended because the provider no longer vouches for it (its link removed, or needing a fresh
	// sign-in since the session began): user, session, admitted_by (idp, or idp_passkey).
	EventUpstreamSessionEnded = "upstream.session_ended"
	// Settings.
	EventSettingsIdPChanged           = "settings.idp_changed"           // an identity provider added, changed or removed
	EventSettingsConfirmationsChanged = "settings.confirmations_changed" // method, floor_passkey, allow_password_only
	EventSettingsTeamChanged          = "settings.team_changed"          // two_person
	EventSettingsAccessLimitsChanged  = "settings.access_limits_changed" // from, to, ended (how many accesses), via
	// Confirmations.
	EventConfirmFailed    = "confirm.failed"     // a refused confirmation, with reason (ConfirmFailed*)
	EventPasskeyEnrolHeld = "passkey.enrol_held" //nolint:gosec // G101: an event name, not a credential. A first passkey held under floor_passkey (kelso.passkey.enrol@1)
	// Team.
	EventUserInvited     = "user.invited"
	EventInviteRevoked   = "invite.revoked"
	EventUserJoined      = "user.joined"
	EventUserRoleChanged = "user.role_changed"
	// An admin gave themselves a role below owner (approver or auditor): actor and target are the same user, and the
	// event is its own so owners see it apart from the role changes one member makes to another.
	EventUserRoleSelfGranted        = "user.role_self_granted"
	EventUserDisabled               = "user.disabled" // with reason
	EventUserLeft                   = "user.left"     // left or removed: the leave procedure ran for the membership
	EventConnectionMembersChanged   = "connection.members_changed"
	EventConnectionPolicyChanged    = "connection.policy_changed"
	EventConnectionSettingsKept     = "connection.settings_kept"
	EventConnectionFollowsWorkspace = "connection.follows_workspace"
	EventConnectionPolicyRefused    = "connection.policy_refused" // a refused change of a personal connection's entry
	// Account events (29), metadata only.
	EventAccountPasskeyAdded   = "account.passkey_added"
	EventAccountPasskeyRemoved = "account.passkey_removed"
	EventAccountRecovered      = "account.recovered"
	EventAccountEmailVerified  = "account.email_verified"
	EventAccountLinked         = "account.linked"
)

// Reasons of confirm.failed (ADR-0027 §2.4, §5): the field "reason" holds one of these.
const (
	ConfirmFailedNonce        = "nonce"
	ConfirmFailedAuthTime     = "auth_time"
	ConfirmFailedReplay       = "replay"
	ConfirmFailedBinder       = "binder"
	ConfirmFailedACRAMR       = "acr_amr"
	ConfirmFailedPasswordOnly = "password_only"
	ConfirmFailedLink         = "link"
	ConfirmFailedToken        = "token"
	ConfirmFailedMethod       = "method"
	ConfirmFailedExpired      = "expired"
	ConfirmFailedSession      = "session"  // the web session that started an approval's confirmation has ended
	ConfirmFailedApproval     = "approval" // the approval service refused the decision (may not decide, expired, closed)
	// Reasons of a confirmed upstream step-up the repeated request couldn't spend: presented with another request's
	// hash or by another caller, denied in the browser, or not confirmed at the provider yet. A used one is replay, an
	// expired or unknown one expired.
	ConfirmFailedRequest     = "request"
	ConfirmFailedDenied      = "denied"
	ConfirmFailedUnconfirmed = "unconfirmed"
	// A floor action under floor_passkey offered one factor where it needs both, or a passkey half that doesn't
	// complete its challenge's upstream one.
	ConfirmFailedFloor = "floor"
)

// IdentityEvents lists the events above, for the readers that check names (the offline verifier, the member-scoped
// views).
var IdentityEvents = []string{
	EventUpstreamLinked, EventUpstreamUnlinked, EventUpstreamKeySeen, EventUpstreamSignedIn, EventUpstreamHostsChanged,
	EventUpstreamSessionEnded,
	EventUpstreamReauthRequired, EventUpstreamDeprovisioned,
	EventSettingsIdPChanged, EventSettingsConfirmationsChanged, EventSettingsTeamChanged,
	EventConfirmFailed, EventPasskeyEnrolHeld,
	EventUserInvited, EventInviteRevoked, EventUserJoined, EventUserRoleChanged, EventUserRoleSelfGranted, EventUserDisabled, EventUserLeft,
	EventConnectionMembersChanged, EventConnectionPolicyChanged, EventConnectionPolicyRefused,
	EventConnectionSettingsKept, EventConnectionFollowsWorkspace,
	EventAccountPasskeyAdded, EventAccountPasskeyRemoved, EventAccountRecovered, EventAccountEmailVerified,
	EventAccountLinked,
}
