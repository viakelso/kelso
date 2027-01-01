// Package brokerlocal holds broker-local objects and their narrowing rules (06 Broker-local state and the trust
// boundary, 06 Object formats).
//
// This file is a public contract (docs/design/36-contracts.md, How a contract may change). The CBOR
// shape of api/cddl/broker-local.cddl. Types only; IsNarrowing, Clip and the digests are in the package's other files.
//
// Narrowing, decided per field (06 Object formats). A proposal is narrowing only if every field is narrower or
// equal:
//
//   - Access: read ≤ read_write.
//   - Ops: every new pattern is covered by some old pattern ("a.b.*" covers "a.b.c" and "a.b.x.*"; "*" covers all).
//     Patterns match whole dot-separated segments: "github.issue.*" does not cover "github.issues.list".
//   - Raw, MCP: deny ≤ read ≤ allow.
//   - RootPrincipals: new set ⊆ old set; absent means any root, so adding the field narrows.
//   - Rate: each component ≤ old.
//   - Fence: each new entry equals an old entry, or has the same scheme, host and port and a path_prefix that
//     extends the old one at a "/" boundary (old "/repos/" → new "/repos/acme/"; old "/repos" → new
//     "/repos/acme", never "/reposX").
//   - Config: changes only if the resulting fence narrows.
//   - Status: disabled ≤ active.
//   - Slots, Connector, Major, Scope, Owner, Account, AllowSharedAccount: must not change over the tunnel.
//
// BrokerSettings: CreationCap follows the Ceiling rules; MaxInflight must be ≤ the old value.
//
// Clipping a creation to the cap takes the field-wise minimum. For Ops it is the pairwise intersection: for each
// pair of a proposal pattern and a cap pattern where one covers the other, keep the narrower one, then drop
// duplicates and patterns covered by another kept pattern. Proposal ["*"] with cap ["github.issue.*"] gives
// ["github.issue.*"]; proposal ["github.issue.get"] with cap ["*"] gives ["github.issue.get"]; disjoint patterns
// give nothing.
//
// Derived fields: for a connection created over the tunnel the broker computes Fence and Slots itself from its
// manifest and the config, and refuses a proposal whose values differ (invalid_object).
//
// Account pin: a CREATE proposal never sets Account or AllowSharedAccount. The broker refuses a CREATE that carries
// either field (invalid_object); Account is set only by the broker from the identity probe of the first credential,
// and AllowSharedAccount only by the local operator. A NARROW proposal must not change them either (see above).
package brokerlocal

// Version is the object format version (the v field).
const Version = 1

// Access levels.
const (
	AccessRead      = "read"
	AccessReadWrite = "read_write"
)

// Tier levels for raw and MCP.
const (
	TierDeny  = "deny"
	TierRead  = "read"
	TierAllow = "allow"
)

// Connection status.
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// Connection scope.
const (
	ScopeShared   = "shared"
	ScopePersonal = "personal"
)

// Well-known slots.
const (
	SlotDefault = "default"
	SlotOAuth   = "oauth"
	SlotApp     = "app"
	// SlotMCP holds the sign-in to a service's MCP servers, where they can have one beside the connection's own.
	// SlotMCPApp holds the OAuth client of that sign-in, where it has one of its own (manifest MCP.Client "own").
	SlotMCP    = "mcp"
	SlotMCPApp = "mcp_app"
	// SlotStream holds an app-level token for a push stream, and SlotWebhook a webhook verification secret (23 Near real
	// time, Webhook ingress). The ceiling and the fence treat them like any other slot.
	SlotStream  = "stream"
	SlotWebhook = "webhook"
)

// IsAppSlot reports whether slot holds an OAuth client's id and secret, and so never a credential of an account.
func IsAppSlot(slot string) bool { return slot == SlotApp || slot == SlotMCPApp }

// ConnectionRecord is a connection as the broker stores and enforces it.
type ConnectionRecord struct {
	V         uint                    `cbor:"v"`
	ID        string                  `cbor:"id"` // "con_…"
	Connector string                  `cbor:"connector"`
	Major     uint                    `cbor:"major"`
	Config    map[string]string       `cbor:"config"` // fence-shaping values only; never secrets
	Fence     map[string][]FenceEntry `cbor:"fence"`  // resolved, per slot
	Slots     []string                `cbor:"slots"`
	Scope     string                  `cbor:"scope"`
	Owner     string                  `cbor:"owner,omitempty"`
	Account   string                  `cbor:"account,omitempty"` // set by the broker only
	// AccountActsAs is the pinned account's id in the service's own answers where rules name it too (manifest
	// Account.ActsAsFixed): only a new sign-in changes it. Set by the broker only.
	AccountActsAs      string  `cbor:"account_acts_as,omitempty"`
	AllowSharedAccount *bool   `cbor:"allow_shared_account,omitempty"` // local operator only
	Ceiling            Ceiling `cbor:"ceiling"`
	Status             string  `cbor:"status"`
}

// FenceEntry is one resolved fence entry. Host is exact and lower case.
type FenceEntry struct {
	Scheme     string  `cbor:"scheme"` // "https"
	Host       string  `cbor:"host"`
	Port       *uint16 `cbor:"port,omitempty"`
	PathPrefix string  `cbor:"path_prefix"`
}

// Ceiling bounds every grant for a connection, whoever signed it.
type Ceiling struct {
	Access         string   `cbor:"access"`
	Ops            []string `cbor:"ops"` // op ids, "prefix.*" patterns or "*"
	Raw            string   `cbor:"raw"`
	MCP            string   `cbor:"mcp"`
	RootPrincipals []string `cbor:"root_principals,omitempty"`
	Rate           Rate     `cbor:"rate"`
	// files.go: downloads. Absent on records written before file support, so they encode and hash as before.
	Files        string       `cbor:"files,omitempty"`          // tier level; absent = read (DefaultFilesLevel)
	MaxFileBytes *uint64      `cbor:"max_file_bytes,omitempty"` // decoded; absent = the manifest's max_bytes
	FileHosts    []FenceEntry `cbor:"file_hosts,omitempty"`     // extra cred: none redirect targets, local only
}

// Rate is the per-connection rate ceiling.
type Rate struct {
	RPS         uint `cbor:"rps"`
	Burst       uint `cbor:"burst"`
	Concurrency uint `cbor:"concurrency"`
}

// BrokerSettings holds broker-wide settings.
type BrokerSettings struct {
	V           uint    `cbor:"v"`
	CreationCap Ceiling `cbor:"creation_cap"`
	MaxInflight uint    `cbor:"max_inflight"`
}

// DefaultCreationCap is the cap `kelso-broker join` writes (06 Account pin and the account index).
func DefaultCreationCap() Ceiling {
	return Ceiling{
		Access: AccessRead,
		Ops:    []string{"*"},
		Raw:    TierDeny,
		MCP:    TierDeny,
		Rate:   Rate{RPS: 5, Burst: 20, Concurrency: 4},
	}
}

// Change outcomes (ChangeOutcome.status).
const (
	OutcomeApplied        = "applied"
	OutcomeClipped        = "clipped"
	OutcomeRefused        = "refused"
	OutcomeAppliedLocally = "applied_locally"
)

// Change refusal codes (ChangeOutcome.code).
const (
	CodeWideningRequiresLocal  = "widening_requires_local"
	CodeConnectionExists       = "connection_exists"
	CodeManifestUnknown        = "manifest_unknown"
	CodeFenceRequiresLocal     = "fence_requires_local"
	CodeAccountMismatch        = "account_mismatch"
	CodeAccountRenamed         = "account_renamed" // the pinned account, under another name than a rule may name it by
	CodeAccountPinnedElsewhere = "account_pinned_elsewhere"
	CodeAccountProbeFailed     = "account_probe_failed"
	CodeEndpointUnreachable    = "endpoint_unreachable" // the probe couldn't reach the server; the reason names it
	CodeAppSecretLocalOnly     = "app_secret_local_only"
	CodeInvalidObject          = "invalid_object"
	CodeSealMismatch           = "seal_mismatch"
	CodeEntryUsed              = "entry_used"         // the same sealed credential came before
	CodeEntryEnded             = "entry_ended"        // the number it is sealed with is no longer good
	CodeChangesMissing         = "changes_missing"    // of a pool's host list: changes between the two digests aren't in this log
	CodeConnectionUnknown      = "connection_unknown" // the broker has no such connection; for NARROW nothing else
)

// ChangeLogEntry is one entry of the broker's hash-chained change log.
type ChangeLogEntry struct {
	Seq        uint64 `cbor:"seq"`
	At         uint64 `cbor:"at"`     // ms
	Source     string `cbor:"source"` // "tunnel" | "local"
	ChangeID   string `cbor:"change_id,omitempty"`
	Kind       string `cbor:"kind"` // "connection" | "settings" | "credential"
	ID         string `cbor:"id"`
	Op         string `cbor:"op,omitempty"`         // "destroy" | "withdraw", else absent
	Generation uint64 `cbor:"generation,omitempty"` // every sign-in (destroy) or consent (withdraw) up to this number
	PrevDigest []byte `cbor:"prev_digest"`
	NewDigest  []byte `cbor:"new_digest"`
	Outcome    string `cbor:"outcome"`
	Code       string `cbor:"code,omitempty"`
	Prev       []byte `cbor:"prev"` // hash of the previous entry
}
