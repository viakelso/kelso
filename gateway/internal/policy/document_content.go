package policy

// The shapes of the content sections of the policy document (10 Data rules, Source trust and Modes), a contract
// (docs/design/36-contracts.md, How a contract may change). Types only: masking.go parses and validates masking.rules
// and masking.locks and compiles them for core.FilterConfig; the taint package gives trust and modes their meaning.
// Field names are the YAML and JSON names of 10 Data rules, Source trust and Modes.

import "viakelso.com/kelso/gateway/internal/core"

// Masking is the masking section (10 Content pipeline). Profiles and Assign are stored, not interpreted.
type Masking struct {
	Rules    []DataRule     `yaml:"rules" json:"rules,omitempty"`
	Locks    []Lock         `yaml:"locks" json:"locks,omitempty"`
	Profiles map[string]any `yaml:"profiles" json:"profiles,omitempty"`
	Assign   []any          `yaml:"assign" json:"assign,omitempty"`
}

// DataRule is one data rule (10 Data rules). Workspace-wide in masking.rules, or per connection with
// Match.Connection set.
type DataRule struct {
	Name       string        `yaml:"name" json:"name"`
	Match      DataRuleMatch `yaml:"match" json:"match"`
	Action     DataAction    `yaml:"action" json:"action"`
	Unit       string        `yaml:"unit" json:"unit,omitempty"`     // span | field | item; default by match kind
	Marker     string        `yaml:"marker" json:"marker,omitempty"` // full | kind
	Sinks      List          `yaml:"sinks" json:"sinks,omitempty"`   // response, log; default both
	Detokenize string        `yaml:"detokenize" json:"detokenize,omitempty"`
	TTL        Duration      `yaml:"ttl" json:"ttl,omitempty"` // withheld items; default 30 days
}

// DataRuleMatch is a data rule's match. Present fields AND together.
type DataRuleMatch struct {
	Connection string              `yaml:"connection" json:"connection,omitempty"` // an id; empty = every connection
	Op         List                `yaml:"op" json:"op,omitempty"`                 // globs
	Path       string              `yaml:"path" json:"path,omitempty"`             // output path; empty = every free-text field
	Scope      map[string]string   `yaml:"scope" json:"scope,omitempty"`           // partitions: mailbox, project, channel, …
	From       List                `yaml:"from" json:"from,omitempty"`             // author or sender globs
	Value      *ValueMatch         `yaml:"value" json:"value,omitempty"`
	Item       string              `yaml:"item" json:"item,omitempty"`         // auth_mail, …
	Detector   *DetectorMatch      `yaml:"detector" json:"detector,omitempty"` // a detector name or {regex, name}
	MinScore   *float64            `yaml:"min_score" json:"min_score,omitempty"`
	Principal  *DataPrincipalMatch `yaml:"principal" json:"principal,omitempty"`
}

// ValueMatch matches a field's value: exactly one of Equals, Glob and Regex (RE2).
type ValueMatch struct {
	Equals *string `yaml:"equals" json:"equals,omitempty"`
	Glob   string  `yaml:"glob" json:"glob,omitempty"`
	Regex  string  `yaml:"regex" json:"regex,omitempty"`
}

// DetectorMatch names a detector, or defines a regex one. In YAML it is either a string (Name) or {regex, name}.
type DetectorMatch struct {
	Name  string `yaml:"name" json:"name"`
	Regex string `yaml:"regex" json:"regex,omitempty"`
}

// DataPrincipalMatch restricts a data rule to some principals.
type DataPrincipalMatch struct {
	Kinds List `yaml:"kinds" json:"kinds,omitempty"`
	Roles List `yaml:"roles" json:"roles,omitempty"`
	Apps  List `yaml:"apps" json:"apps,omitempty"`
	Of    List `yaml:"of" json:"of,omitempty"`
}

// DataAction is a data rule's action. Resolution per finding: the most restrictive wins, in the order of
// DataActions; keep applies only from a rule with a narrower match.
type DataAction string

// Data actions. Hash and pseudonymize are parsed but refused.
const (
	ActionDrop         DataAction = "drop"
	ActionWithhold     DataAction = "withhold"
	ActionHash         DataAction = "hash"
	ActionPseudonymize DataAction = "pseudonymize"
	ActionMask         DataAction = "mask"
	ActionFlag         DataAction = "flag"
	ActionKeep         DataAction = "keep"
)

// DataActions lists the actions from most to least restrictive (keep last).
var DataActions = []DataAction{ActionDrop, ActionWithhold, ActionHash, ActionPseudonymize, ActionMask, ActionFlag,
	ActionKeep}

// Lock marks partitions of a connection where OTPs, auth links and auth mail never pass (10 Never-pass-OTP locks).
type Lock struct {
	Connection string            `yaml:"connection" json:"connection"`
	Scope      map[string]string `yaml:"scope" json:"scope,omitempty"`
	NeverPass  List              `yaml:"never_pass" json:"never_pass"` // otp, auth_link, auth_mail
}

// Trust is the trust section (10 Source trust): what "trusted author" means, per connector or connection.
type Trust struct {
	Connectors  map[string]TrustSpec `yaml:"connectors" json:"connectors,omitempty"`
	Connections map[string]TrustSpec `yaml:"connections" json:"connections,omitempty"`
}

// TrustSpec says which authors are trusted. Adding to any list is a widening.
type TrustSpec struct {
	Domains       List `yaml:"domains" json:"domains,omitempty"`             // mail domains
	Authors       List `yaml:"authors" json:"authors,omitempty"`             // author ids or globs
	Orgs          List `yaml:"orgs" json:"orgs,omitempty"`                   // members of these orgs or workspaces
	Collaborators bool `yaml:"collaborators" json:"collaborators,omitempty"` // collaborators with push access, on repositories of owners Orgs lists
	OwnChats      bool `yaml:"own_chats" json:"own_chats,omitempty"`         // the user's own chats and channels
	// Shared, under trust.connectors only: who else is trusted on the connector's shared connections, those made later
	// included. It never reaches a personal connection, whose owner alone may trust more there.
	Shared *TrustSpec `yaml:"shared" json:"shared,omitempty"`
}

// Modes is the modes section (10 Modes): per connection and per scope.
type Modes struct {
	Default     Mode                `yaml:"default" json:"default,omitempty"` // unset: enforce for the data filter, audit for injection screening
	Connections map[string]ModeSpec `yaml:"connections" json:"connections,omitempty"`
}

// ModeSpec is one connection's mode, with per-scope overrides and the taint switch.
type ModeSpec struct {
	Mode   Mode            `yaml:"mode" json:"mode"`
	Scopes map[string]Mode `yaml:"scopes" json:"scopes,omitempty"` // "project:acme/api" → mode
	Taint  *bool           `yaml:"taint" json:"taint,omitempty"`   // default on
}

// Mode is a screening mode. Moving from enforce towards audit or permissive is a widening.
type Mode string

// Modes.
const (
	ModeEnforce    Mode = "enforce"
	ModeAudit      Mode = "audit"
	ModePermissive Mode = "permissive"
)

// Change is the classification of a policy change: whether it widens, and why (reasons name rules, sections and paths,
// never values), and which personal connections it widens. Activating a widening change needs step-up. It is
// core.PolicyChangeClass, so that core.ActivationGate can name it.
type Change = core.PolicyChangeClass
