// Package grant encodes, signs and verifies grants and receipts (06 Grant format, 06 Receipts).
//
// This file is a public contract (docs/design/36-contracts.md, How a contract may change). The CBOR
// shape of api/cddl/grant.cddl and api/cddl/receipt.cddl. It holds types only; encoding, signing and verification are
// in the package's other files.
//
// pkg/grant must never import pkg/evidence: the broker imports pkg/grant and must not link a WebAuthn parser
// (17 Module boundaries). Approval evidence therefore travels as raw CBOR in Grant.Appr: each item is an evidence
// map inline (not wrapped in a byte string), exactly as api/cddl/grant.cddl and design 06 say.
//
// Encoding note: fields the CDDL requires but Go may leave nil (maps, slices such as Class.Eff) must encode
// as empty containers, never CBOR null, or hashes and signatures differ between Go and TypeScript. The dCBOR
// EncOptions therefore set NilContainers: cbor.NilContainerAsEmpty (with core deterministic sorting).
package grant

import "github.com/fxamacker/cbor/v2"

// Version is the grant format version (the v field).
const Version = 1

// ContentType is the media type of an encoded grant.
const ContentType = "application/kelso-grant+cbor"

// COSE algorithm identifiers. Gateways emit AlgEd25519; brokers also accept AlgEdDSA.
const (
	AlgEd25519 = -19 // RFC 9864, fully specified Ed25519
	AlgEdDSA   = -8  // deprecated polymorphic EdDSA, accepted from older gateways
)

// Limits on grant lifetimes and request hashing (06 Grant format, 06 Verification order).
const (
	MaxLifetimeSeconds = 60 // exp - iat
	ClockSkewSeconds   = 30
	RequestHashTag     = "kelso-req-v1"
	MailHashTag        = "kelso-mail-v1"
	DescriptorHashTag  = "kelso-op-v1"
)

// Action kinds (the k field).
const (
	ActionHTTP       = "http"
	ActionMCP        = "mcp"
	ActionCredential = "credential"
	ActionStream     = "stream"
	// ActionMail (ADR-0060) is one IMAP or SMTP verb of pkg/mailwire: Op, Slot, Verb, RH (MailRequestHash), DH.
	ActionMail = "mail"
)

// Effect is an op effect as classified by the gateway.
type Effect string

// Effects (07 Request descriptor).
const (
	EffectOutward      Effect = "outward"
	EffectMoney        Effect = "money"
	EffectCost         Effect = "cost"
	EffectDestructive  Effect = "destructive"
	EffectSecurity     Effect = "security"
	EffectIrreversible Effect = "irreversible"
)

// Grant is the signed payload of a COSE_Sign1 grant.
type Grant struct {
	V     uint     `cbor:"v"`
	Kid   string   `cbor:"kid"`
	Iss   string   `cbor:"iss"`
	Aud   string   `cbor:"aud"` // broker id "brk_…"
	Wsp   string   `cbor:"ten"`
	Gid   []byte   `cbor:"gid"` // 16 random bytes; single use
	Iat   uint64   `cbor:"iat"`
	Exp   uint64   `cbor:"exp"`
	Call  string   `cbor:"call"`
	Con   string   `cbor:"con"`
	Act   Action   `cbor:"act"`
	Cls   Class    `cbor:"cls"`
	Chain Chain    `cbor:"chain"`
	Dec   Decision `cbor:"dec"`
	// Appr is reserved for approval evidence the broker verifies (later). Each item is an evidence map of
	// api/cddl/approval.cddl, kept raw so pkg/grant never imports pkg/evidence. A v1 broker refuses a grant that
	// carries it (evidence_unsupported).
	Appr []cbor.RawMessage `cbor:"appr,omitempty"`
	Lim  *Limits           `cbor:"lim,omitempty"`
}

// Action is the union http-action / mcp-action / credential-action / stream-action / mail-action, discriminated by
// K. Only the fields of the selected kind are set; encoders omit the others.
type Action struct {
	K string `cbor:"k"`

	// http: Op, Slot, RH, DH. credential: Op ("put", "rotate", "delete", "disable", "check", "oauth.begin",
	// "oauth.complete", "destroy"), Slot, Change, SH, Gen. stream: Op ("start", "stop"), Kind.
	Op   string `cbor:"op,omitempty"`
	Slot string `cbor:"slot,omitempty"`
	RH   []byte `cbor:"rh,omitempty"` // 32 bytes
	DH   []byte `cbor:"dh,omitempty"` // 32 bytes
	// Xfer marks an http action as a file step (xfer.go): XferBody or XferJSONBase64. Sent only to brokers
	// whose Hello.file_protocol is 1; absent on every other action.
	Xfer string `cbor:"xfer,omitempty"`
	// Up is the upload step's spec (upload.go): set exactly when Xfer is XferUpload. Sent only to brokers whose
	// Hello.file_protocol is UploadProtocol.
	Up *Upload `cbor:"up,omitempty"`

	// mcp.
	Srv    string `cbor:"srv,omitempty"`
	Tool   string `cbor:"tool,omitempty"`
	TDH    []byte `cbor:"tdh,omitempty"` // 32 bytes
	AH     []byte `cbor:"ah,omitempty"`  // 32 bytes
	Egress string `cbor:"egress,omitempty"`
	// Reply binds the exact service-confirmation answer or result lookup (mcpwire.Reply); absent on ordinary calls.
	Reply []byte `cbor:"reply,omitempty"`

	// credential.
	Change      string `cbor:"change,omitempty"`
	Gen         uint64 `cbor:"gen,omitempty"`          // destroy: every sign-in up to this number; staging: the exact generation
	StagingHash []byte `cbor:"staging_hash,omitempty"` // staging_v1: complete request binding
	SH          []byte `cbor:"sh,omitempty"`           // SHA-256 of the OAuth state (oauth.complete, staging.stage)

	// stream.
	Kind string `cbor:"kind,omitempty"`

	// mail (ADR-0060): the verb, with Op, Slot, RH and DH.
	Verb string `cbor:"verb,omitempty"`

	// Consumer, on every kind, is who uses the connection or begins the sign-in: ConsumerKelso, ConsumerPrograms or an app's
	// id, "" when the gateway can't tell. Sent only to brokers whose Hello.consumer_protocol is ConsumerProtocol.
	Consumer string `cbor:"csm,omitempty"`
	// Use, on every kind, is what the call is for as far as the gateway knows: UseAgent or UseWithoutAgent; "", from a gateway
	// that says nothing of it, counts as an agent's. Sent only to brokers whose Hello.consumer_protocol is UseProtocol.
	Use string `cbor:"use,omitempty"`
}

// Uses of a call (05 The use of a caller).
const (
	UseAgent        = "agent"
	UseWithoutAgent = "without_agent"
)

// UseProtocol is the Hello.consumer_protocol of a broker that takes Action.Use too.
const UseProtocol = 3

// SourceUseProtocol is the Hello.consumer_protocol of a broker that takes the use of a source too (brokerlocal.SourceRecord).
const SourceUseProtocol = 4

// ConsumerProtocol is the Hello.consumer_protocol of a broker that takes Action.Consumer.
const ConsumerProtocol = 2 // and above

// Consumers that are no app (40 The consumer).
const (
	ConsumerKelso    = "kelso"    // a person in kelso's own pages
	ConsumerPrograms = "programs" // a person's programs and agents: nobody can tell which one holds the token
)

// Class is the classification the gateway decided.
type Class struct {
	Kind string   `cbor:"kind"` // "read" | "write"
	Eff  []Effect `cbor:"eff"`
	Crit bool     `cbor:"crit"`
}

// Chain is the delegation chain the grant acts for.
type Chain struct {
	Root string `cbor:"root"`
	Leaf string `cbor:"leaf"`
	H    []byte `cbor:"h"` // SHA-256(dCBOR([ids…])), root first
}

// Decision records which policy decided.
type Decision struct {
	Out   string   `cbor:"out"` // "allow" | "ask" | "ask_judge"
	PV    []byte   `cbor:"pv"`  // policy version hash, 32 bytes
	Rules []string `cbor:"rules"`
}

// Limits are per-grant execution limits.
type Limits struct {
	Tmo   *uint64 `cbor:"tmo,omitempty"`   // timeout ms (default 30 000, max 120 000)
	MaxB  *uint64 `cbor:"maxb,omitempty"`  // max response bytes
	Redir *uint64 `cbor:"redir,omitempty"` // same-host redirects (default 0)
}

// Keyset is the gateway grant keyset, signed as COSE_Sign1 by a previously pinned key.
type Keyset struct {
	V    uint        `cbor:"v"`
	Wsp  string      `cbor:"ten"`
	Seq  uint64      `cbor:"seq"`
	Iat  uint64      `cbor:"iat"`
	Keys []KeysetKey `cbor:"keys"`
}

// KeysetKey is one Ed25519 grant key.
type KeysetKey struct {
	Kid string  `cbor:"kid"`
	Alg int     `cbor:"alg"`
	Pub []byte  `cbor:"pub"` // 32 bytes
	Nbf uint64  `cbor:"nbf"`
	Exp *uint64 `cbor:"exp,omitempty"`
}

// TrustBundle is what a broker pins at join; its SHA-256 is carried in the join token.
type TrustBundle struct {
	V        uint   `cbor:"v"`
	Wsp      string `cbor:"ten"`
	Keyset   []byte `cbor:"keyset"`    // COSE_Sign1(Keyset)
	BrokerCA []byte `cbor:"broker_ca"` // DER
	// GatewayIdentity is the gateway identity hash gid = SHA-256 of the gateway identity public key (ADR-0025;
	// pkg/gatewayid), not a TLS key, so certificate renewals don't change the bundle or its hash.
	GatewayIdentity []byte `cbor:"gateway_identity"`
}

// Receipt is the broker-signed record of one execution (api/cddl/receipt.cddl). Version 1 has no Op, Con or Src;
// version 2 binds the op and the connection, and names the source of a poll. The fields are omitempty, so a
// v1 receipt encodes exactly as before.
type Receipt struct {
	V     uint   `cbor:"v"`
	Brk   string `cbor:"brk"`
	Gid   []byte `cbor:"gid"`
	Call  string `cbor:"call"`
	RH    []byte `cbor:"rh,omitempty"` // every version before 4 has it, and respd (ValidateReceipt)
	St    uint   `cbor:"st"`           // upstream HTTP status, 0 if none
	Out   string `cbor:"out"`          // "ok" | "refused" | "failed" | "unknown"
	Ref   string `cbor:"ref,omitempty"`
	Aid   string `cbor:"aid,omitempty"`
	Acct  string `cbor:"acct,omitempty"`
	RespD []byte `cbor:"respd,omitempty"` // SHA-256 of the response body as returned to the gateway
	T0    uint64 `cbor:"t0"`
	T1    uint64 `cbor:"t1"`
	Scrub uint   `cbor:"scrub"`
	// Op is the grant's op ("github.issue.get@1", or the tier "http" / "graphql"), or a poll's read op. v2 only.
	Op string `cbor:"op,omitempty"`
	// Con is the grant's connection, or the polled source's. v2 only.
	Con string `cbor:"con,omitempty"`
	// Src is the polled source ("src_…"); only on a v2 receipt of a poll, whose Call is ReceiptCallPoll.
	Src string `cbor:"src,omitempty"`
	// Hosts lists the host of every hop of a file step, in order (receipt_v3.go). v3 only.
	Hosts []string `cbor:"hosts,omitempty"`
	// C is the commitment that stands for RH, RespD, Acct and Hosts (receipt_v4.go). v4 only, on every receipt but a poll's.
	C []byte `cbor:"c,omitempty"`
	// File says that the receipt is a file step's. v4 only.
	File bool `cbor:"file,omitempty"`
	// Empty says that a poll returned no pages. v4 only, on a poll's receipt.
	Empty bool `cbor:"empty,omitempty"`
	// Consumer is the grant's (Action.Consumer), "" when it names none. v4 only, never on a poll's receipt.
	Consumer string `cbor:"csm,omitempty"`
}

// Receipt versions, and the Call value of a poll's receipt (api/cddl/receipt.cddl).
const (
	ReceiptV1       = 1
	ReceiptV2       = 2
	ReceiptCallPoll = "poll"
)

// Refusal codes the broker returns in ExecResult.refusal (06 Verification order). They are part of the API: a
// refusal reaches the caller as broker_refused with the code.
//
// For many of them the gateway also tells the caller that nothing was sent to the service (06 Which refusals sent nothing).
// The broker may give such a code only before a call's first request.
const (
	RefusalGrantInvalid                      = "grant_invalid"
	RefusalUnknownKid                        = "unknown_kid"
	RefusalWrongAudience                     = "wrong_audience"
	RefusalGrantExpired                      = "grant_expired"
	RefusalGrantReplayed                     = "grant_replayed"
	RefusalConnectionUnknown                 = "connection_unknown"
	RefusalStoreUnavailable                  = "store_unavailable"
	RefusalCeilingDenied                     = "ceiling_denied"
	RefusalRateLimited                       = "rate_limited"
	RefusalRequestMismatch                   = "request_mismatch"
	RefusalChangeRequired                    = "change_required"
	RefusalStateMismatch                     = "state_mismatch"
	RefusalRouteMismatch                     = "route_mismatch"
	RefusalEvidenceUnsupported               = "evidence_unsupported"
	RefusalFenceViolation                    = "fence_violation"
	RefusalSSRFBlocked                       = "ssrf_blocked"
	RefusalUpstreamError                     = "upstream_error"
	RefusalResponseTooLarge                  = "response_too_large"
	RefusalServiceQuestionUnsupported        = "service_question_unsupported"
	RefusalServiceQuestionClosed             = "service_question_closed"
	RefusalServiceQuestionExpired            = "service_question_expired"
	RefusalServiceQuestionLimit              = "service_question_limit"
	RefusalServiceQuestionResultUnavailable  = "service_question_result_unavailable"
	RefusalServiceQuestionContainsCredential = "service_question_contains_credential"
	RefusalAccountMismatch                   = "account_mismatch"
	RefusalBindingMismatch                   = "binding_mismatch"
	RefusalStagingUnsupported                = "staging_unsupported"
	// RefusalAccountRenamed: the credential is the pinned account's, but the id the service's answers use for it, which
	// rules may name (Google's address), is another one now. A new sign-in takes it.
	RefusalAccountRenamed = "account_renamed"
	// Not in the verification table, used by OAuth and credential actions (06 OAuth apps, 06 Who can change it).
	RefusalOAuthStateUnknown      = "oauth_state_unknown"
	RefusalAccountPinnedElsewhere = "account_pinned_elsewhere"
	RefusalAccountProbeFailed     = "account_probe_failed"
	// RefusalEndpointUnreachable: the broker couldn't reach the connection's server (no address, connection
	// refused, or no answer within the connect timeout), for an identity probe or a mail verb, whose connect fails
	// before any byte of it leaves; the result's refusal_detail names the endpoint and how
	// ("submission://smtp.example.com:465: connect timeout"). It is the network, not the credential.
	RefusalEndpointUnreachable = "endpoint_unreachable"
	RefusalLocalOnly           = "local_only"
	RefusalSealMismatch        = "seal_mismatch"
	// The service's token endpoint refused an OAuth code exchange (oauth.complete), by its error code (06 OAuth
	// apps: Errors the setup wizard explains): the app's client id or secret (invalid_client and the services'
	// own names for it), the redirect URI the code was issued for, or the code itself (expired, used, or its PKCE
	// verifier). Any other refusal of the exchange stays upstream_error.
	RefusalOAuthClientRejected   = "oauth_client_rejected"
	RefusalOAuthRedirectMismatch = "oauth_redirect_mismatch"
	RefusalOAuthCodeRejected     = "oauth_code_rejected"
	// RefusalOAuthRefreshRejected: the service's token endpoint refused to renew a stored OAuth credential (its
	// refresh token expired or was revoked: Google's invalid_grant after 7 days while the app's publishing status
	// is Testing). Only a new sign-in fixes it; the broker doesn't post that refresh token again.
	RefusalOAuthRefreshRejected = "oauth_refresh_rejected"
	// RefusalConflict refuses, before sending, a call on a long-poll stream's connect route while
	// the broker holds that stream for the bot (a bot's updates have one consumer: its watch).
	RefusalConflict = "conflict"
	// RefusalDefinitionChanged (tier 2r) refuses, before the call is sent, a tool call whose tool the remote MCP
	// server now defines otherwise than the definition hash the grant pinned (tdh).
	RefusalDefinitionChanged = "definition_changed"
	// RefusalCredentialMissing refuses, before anything is sent, a call whose credential slot is empty (a connection
	// whose MCP server takes its own credential that no one has put in yet). Only an admin filling the slot fixes
	// it; retrying is pointless.
	RefusalCredentialMissing = "credential_missing" //nolint:gosec // a refusal code, not a credential
	// RefusalCredentialMoved refuses, before anything is sent, the use of a pasted token or an OAuth app's secret whose
	// connection now goes to a server it wasn't entered for; the result's refusal_detail names the servers. Only entering
	// the credential again, or the connection going back, fixes it.
	RefusalCredentialMoved = "credential_moved" //nolint:gosec // a refusal code, not a credential
	// RefusalGenerationRetired refuses, in a broker pool's store, a sign-in whose number was destroyed or replaced
	// before it ended (37 Staged credentials). It never succeeds later: the person starts another one.
	RefusalGenerationRetired = "generation_retired"
	// RefusalEntryUsed refuses a sealed credential that came before, with another change or before the slot got a newer one.
	// Entering it again seals it anew.
	RefusalEntryUsed = "entry_used"
	// RefusalEntryEnded refuses a sealed credential whose broker number has ended: it took too long, or the connection changed
	// meanwhile. Entering it again seals it with a new one.
	RefusalEntryEnded = "entry_ended"
	// RefusalUseNotPermitted refuses, before anything is sent, a use of a connection that whoever it is for may not make of its
	// credential (docs/design/40). Its detail is the reason (pkg/appuse).
	RefusalUseNotPermitted = "use_not_permitted"
	// RefusalProviderRule refuses, before anything is sent, a call that the service's own rule keeps off the way it takes
	// (manifest.ProviderRule).
	RefusalProviderRule = "provider_rule"
)

// DetailSignInRefused is the refusal_detail of an MCP action that failed with RefusalUpstreamError because the server answered 401 or
// 403: it doesn't take the sign-in, so trying again doesn't help.
const DetailSignInRefused = "sign_in_refused"

// MaxRefusalDetail is the longest refusal_detail a gateway shows.
const MaxRefusalDetail = 300

// RefusalDetail is the detail of an endpoint_unreachable refusal (the endpoint and how the connect failed, which the
// broker builds from the connection's config and its own dial), a credential_moved one (the servers, from its own
// records), a ceiling_denied one (the setting that never lets the request run), a rate_limited one (for how long no
// background read has got through), a definition_changed one (what an op's tool lacks, in the manifest's words) or a
// provider_rule one (whose rule it is and where it stands, from the broker's manifest) when it
// is short printable ASCII; "" for any other refusal or detail.
func RefusalDetail(refusal, detail string) string {
	switch refusal {
	case RefusalEndpointUnreachable, RefusalCredentialMoved, RefusalCeilingDenied, RefusalUseNotPermitted, RefusalRateLimited,
		RefusalDefinitionChanged, RefusalProviderRule, RefusalServiceQuestionLimit, RefusalServiceQuestionUnsupported:
	default:
		return ""
	}
	if len(detail) > MaxRefusalDetail {
		return ""
	}
	for _, c := range detail {
		if c < 0x20 || c > 0x7e {
			return ""
		}
	}
	return detail
}
