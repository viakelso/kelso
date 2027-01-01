// Package screen is the content filter library: field maps, data rules, locks, detectors, item classes, markers and
// the screening block (10 Content pipeline). It runs inside the gateway process and
// behind the screening service protocol. It never imports gateway or broker code (separate module).
//
// types.go is a public contract (docs/design/36-contracts.md, How a contract may change). The rest of screen/ is not.
package screen

import (
	"time"

	"viakelso.com/kelso/pkg/manifest"
)

// FieldMap is the connector-declared map of an op's projected output: free-text fields with their author fields,
// structured PII paths, the confidentiality mapping and the item grouping used by item classes. It is the content
// block of the op in the manifest.
//
// Path grammar (used by FieldMap and DataRule.Match.Path): dot-separated keys, "[*]" for every array element,
// "[n]" for one element and "[key=value]" to select the element of an array of objects whose key equals value
// ("payload.headers[name=From].value"). Concrete paths in the screening block use indexes ("items[3].body").
type FieldMap = manifest.ContentMap

// Action is what a rule does to a match.
type Action string

// Actions, most restrictive first for resolution: drop > withhold > hash > pseudonymize > mask > flag. keep applies
// only from a rule with a narrower match. hash and pseudonymize are not available yet.
const (
	ActionDrop         Action = "drop"
	ActionWithhold     Action = "withhold"
	ActionHash         Action = "hash"
	ActionPseudonymize Action = "pseudonymize"
	ActionMask         Action = "mask"
	ActionFlag         Action = "flag"
	ActionKeep         Action = "keep"
)

// Unit is how much a match removes.
type Unit string

// Units. Defaults: span for detectors, field for paths, item for item classes.
const (
	UnitSpan  Unit = "span"
	UnitField Unit = "field"
	UnitItem  Unit = "item"
)

// Detector and finding kinds (10 Detectors).
const (
	KindSecret     = "secret"
	KindOTP        = "otp"
	KindAuthLink   = "auth_link"
	KindEmail      = "email"
	KindPhone      = "phone"
	KindCard       = "card"
	KindIBAN       = "iban"
	KindNationalID = "national_id"
	KindIP         = "ip"
	KindURLToken   = "url_token"
	KindKelsoToken = "kelso_token" // kelso's own tokens: always removed, whatever the rules say
	KindPerson     = "person"      // NER, later
	KindAddress    = "address"     // NER, later
	KindOrg        = "org"         // NER, later
)

// Item classes.
const (
	ItemAuthMail = "auth_mail"
)

// DataRule is one filter rule (10 Data rules).
type DataRule struct {
	Name       string   `json:"name" yaml:"name"`
	Match      Match    `json:"match" yaml:"match"`
	Action     Action   `json:"action" yaml:"action"`
	Unit       Unit     `json:"unit,omitempty" yaml:"unit,omitempty"`
	Marker     string   `json:"marker,omitempty" yaml:"marker,omitempty"` // "full" (default) | "kind"
	Sinks      []string `json:"sinks,omitempty" yaml:"sinks,omitempty"`   // "response", "log"; default both
	Detokenize string   `json:"detokenize,omitempty" yaml:"detokenize,omitempty"`
	TTL        string   `json:"ttl,omitempty" yaml:"ttl,omitempty"` // Go duration; default 720h
	AdminOnly  bool     `json:"-" yaml:"-"`                         // set by the loader: written by an admin, not a preset
}

// Match selects what a rule applies to. All set fields AND together.
type Match struct {
	Op        []string          `json:"op,omitempty" yaml:"op,omitempty"`       // op id globs
	Path      string            `json:"path,omitempty" yaml:"path,omitempty"`   // absent: every free-text field
	Scope     map[string]string `json:"scope,omitempty" yaml:"scope,omitempty"` // partition => glob (mailbox, project, channel, space, repo, labels)
	From      []string          `json:"from,omitempty" yaml:"from,omitempty"`   // author/sender globs
	Value     *ValueMatch       `json:"value,omitempty" yaml:"value,omitempty"`
	Item      string            `json:"item,omitempty" yaml:"item,omitempty"` // ItemAuthMail, …
	Detector  *DetectorMatch    `json:"detector,omitempty" yaml:"detector,omitempty"`
	MinScore  float64           `json:"min_score,omitempty" yaml:"min_score,omitempty"`
	Principal *PrincipalMatch   `json:"principal,omitempty" yaml:"principal,omitempty"`
}

// ValueMatch matches a field's value. Exactly one of the fields is set. Regex is RE2.
type ValueMatch struct {
	Equals string `json:"equals,omitempty" yaml:"equals,omitempty"`
	Glob   string `json:"glob,omitempty" yaml:"glob,omitempty"`
	Regex  string `json:"regex,omitempty" yaml:"regex,omitempty"`
}

// DetectorMatch names a built-in detector kind, or a custom RE2 regex with a name.
type DetectorMatch struct {
	Kind  string `json:"kind,omitempty" yaml:"kind,omitempty"`
	Regex string `json:"regex,omitempty" yaml:"regex,omitempty"`
	Name  string `json:"name,omitempty" yaml:"name,omitempty"`
}

// PrincipalMatch limits a rule to some callers.
type PrincipalMatch struct {
	Kinds []string `json:"kinds,omitempty" yaml:"kinds,omitempty"`
	Roles []string `json:"roles,omitempty" yaml:"roles,omitempty"`
	Apps  []string `json:"apps,omitempty" yaml:"apps,omitempty"`
	Of    []string `json:"of,omitempty" yaml:"of,omitempty"` // OfPerson, OfWorkspace
}

// Lock is a never-pass rule for partitions of a connection: inside the scope no keep, flag or mask rule applies to
// the listed classes; OTPs and auth links are dropped and auth mail is dropped as a whole item.
type Lock struct {
	Connection string            `json:"connection" yaml:"connection"` // connection label or id
	Scope      map[string]string `json:"scope" yaml:"scope"`           // partition => glob, e.g. {mailbox: "*"}
	NeverPass  []string          `json:"never_pass" yaml:"never_pass"` // KindOTP, KindAuthLink, ItemAuthMail
}

// Finding is one detector or rule hit. Offsets are byte offsets into the original text; a Finding never carries the
// matched value.
type Finding struct {
	Path            string  `json:"path"`
	Start           uint32  `json:"start"`
	End             uint32  `json:"end"`
	Kind            string  `json:"kind"`
	Score           float32 `json:"score"`
	Detector        string  `json:"detector"`
	DetectorVersion string  `json:"detector_version"`
	Rule            string  `json:"rule,omitempty"` // value rules: the rule name
}

// Marker is an inline marker inserted in place of removed content (10 Markers). Text is what the agent sees, e.g.
// "[kelso:removed otp]" or "[kelso:withheld reset-link w_3m1a]".
type Marker struct {
	Path   string `json:"path"`
	Text   string `json:"text"`
	Kind   string `json:"kind"`
	Action Action `json:"action"`
	ID     string `json:"id,omitempty"` // withheld id "w_…"
}

// Marker grammar (10 Markers). Before markers are inserted, any substring of the original text matching
// MarkerPattern or LabelPattern gets its "[" replaced by EscapeBracket.
const (
	MarkerPattern = `\[kelso:[^\]]*\]`
	LabelPattern  = `\[[A-Z][A-Z_]*_\d+\]`
	EscapeBracket = "［" // FULLWIDTH LEFT SQUARE BRACKET
	MarkerPrefix  = "[kelso:"
)

// Screening is the machine-readable block returned next to the data (10 The screening block).
type Screening struct {
	Pipeline       string           `json:"pipeline"`
	Session        *SessionState    `json:"session,omitempty"`
	Fields         []FieldScreening `json:"fields"`
	Unscreened     []string         `json:"unscreened"`
	EscapedMarkers int              `json:"escaped_markers"`
	Note           string           `json:"note,omitempty"`
	// Items carries one item reference per item of the result, for kelso_taint_from. It is
	// omitted when empty, so results without items keep their bytes.
	Items []ItemRef `json:"items,omitempty"`
}

// ItemRef is an item's reference in a result: "itm_…" (pkg/eventref.ItemRef) at a JSON pointer.
type ItemRef struct {
	Path string `json:"path"`
	Ref  string `json:"ref"`
	// Version is the item's version as the service gives it (a time in RFC 3339 form), when the op declares where (manifest.ItemIdentity.
	// Version) and the screened output still shows it: opaque, compared as 23 Item versions says for the item type.
	Version string `json:"version,omitempty"`
}

// SessionState is the work session's state after the response.
type SessionState struct {
	ID      string `json:"id"`
	Taint   string `json:"taint"`              // "none" | "base" | "high"
	ConfMax string `json:"conf_max,omitempty"` // "public" < "org" < "private" < "restricted"
}

// FieldScreening reports what happened to one field or item. Counts are always present.
type FieldScreening struct {
	Path      string         `json:"path"`
	Actions   []ActionReport `json:"actions,omitempty"`
	Item      string         `json:"item,omitempty"`   // item class, e.g. "auth_mail"
	Action    Action         `json:"action,omitempty"` // whole-field or whole-item action
	Kept      []string       `json:"kept,omitempty"`   // item fields kept (from, date, labels)
	Injection *Injection     `json:"injection,omitempty"`
	ID        string         `json:"id,omitempty"`      // withheld id
	Release   string         `json:"release,omitempty"` // "kelso content release w_…"
}

// ActionReport is one action applied within a field.
type ActionReport struct {
	Kind   string   `json:"kind"`
	Action Action   `json:"action"`
	Count  int      `json:"count"`
	Rule   string   `json:"rule,omitempty"`
	Labels []string `json:"labels,omitempty"`
}

// Injection is the injection verdict for a field (the type is fixed now).
type Injection struct {
	Level   string   `json:"level"` // "none" | "base" | "high" | "blocked"
	Reasons []string `json:"reasons"`
}

// Connection is the filter configuration of one connection for one call.
type Connection struct {
	ID        string            `json:"id"`
	Label     string            `json:"label"`
	Connector string            `json:"connector"`
	Shared    bool              `json:"shared,omitempty"` // a shared connection; false also when it isn't known
	Mode      string            `json:"mode"`             // "audit" | "enforce" | "permissive"
	Rules     []DataRule        `json:"rules"`
	Locks     []Lock            `json:"locks"`
	Senders   []string          `json:"auth_senders,omitempty"` // configured auth-mail senders
	Partition map[string]string `json:"partition,omitempty"`    // partition values of this call (mailbox, repo)
	// Sensitive is SensitiveMark where secrets, sign-in codes, sign-in links and sign-in mail stay in the response, marked;
	// empty where they are taken out.
	Sensitive string `json:"sensitive,omitempty"`
	// Issuer is the gateway's own, which tells its access tokens from other JWTs. Empty: every access token is taken for kelso's.
	Issuer string `json:"issuer,omitempty"`
}

// SensitiveMark is Connection.Sensitive's value for letting recognised sensitive text through, marked.
const SensitiveMark = "mark"

// Op identifies the op whose output is filtered, and the caller for principal-scoped rules.
type Op struct {
	ID            string   `json:"id"`
	Version       int      `json:"version"`
	PrincipalKind string   `json:"principal_kind"`
	Roles         []string `json:"roles,omitempty"`
	App           string   `json:"app,omitempty"`
	Of            string   `json:"of,omitempty"` // whose the caller is
}

// Values of Op.Of and PrincipalMatch.Of.
const (
	OfPerson    = "person"
	OfWorkspace = "workspace" // it has no role: a rule that names roles holds for it, and one that keeps doesn't
)

// FilteredOutput is the transformed output and the values withheld from it.
type FilteredOutput struct {
	JSON     []byte          `json:"-"` // the transformed op output
	Withheld []WithheldValue `json:"-"` // values for sealed storage (withheld_items); never returned to the agent
	Markers  []Marker        `json:"-"`
}

// WithheldValue is one withheld value. The gateway seals Value under the workspace key and stores it as a withheld
// item; the agent sees only the marker with ID.
type WithheldValue struct {
	ID     string
	Path   string
	Reason string
	Value  []byte
	// TTL is the ttl of the data rule that withheld the value, so the store keeps it exactly as
	// long as the rule that decided says, whether the rule matched a path, a value or a detector; zero when that
	// rule sets none (the store's default). A ttl the filter can't parse is the shortest: time.Nanosecond.
	TTL time.Duration
	// Span is set when Value is the raw text of a withheld span; otherwise Value is the JSON
	// encoding of a withheld field or item.
	Span bool
	// Context is where the value was read, so a release screens it again in place:
	// rules scoped by path, op, scope or author apply as they did. Nil when the screener didn't record one; a
	// value without a context is never released.
	Context *WithheldContext
}

// WithheldContext is the reading context of a withheld value. Doc is the op output pruned to the value:
// along the value's path every other array element is null, other lists of objects are empty, scalars and
// objects stay (authors, senders, scope fields); a span's field holds only the span's text. Doc holds original
// content: the store seals it with the value.
type WithheldContext struct {
	Op        Op                `json:"op"` // id and version; the principal is the reader's at release
	FieldMap  FieldMap          `json:"field_map"`
	Partition map[string]string `json:"partition,omitempty"` // the call's partitions and the value's scope
	Doc       []byte            `json:"doc"`
}
