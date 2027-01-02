// Package manifest holds connector manifest types and the route and fence matchers (09 Manifest,
// 06 Identity probe, 06 Manifest versions).
//
// This file is a public contract (docs/design/36-contracts.md, How a contract may change). The manifest
// schema as Go types. Logic (route matching, fence templates, lint, compatibility) is in the package's other files.
//
// Manifests are authored as YAML in api/manifests/<id>/v<major>.yaml. `make generate` converts each to canonical
// JSON next to it (v<major>.json); the broker and the gateway embed and decode only the JSON with encoding/json, so
// no YAML parser enters the broker. The digest of a manifest (ManifestRef.digest) is SHA-256 of the JSON bytes.
// JSON field names are the YAML keys. The JSON Schema is api/manifests/manifest.schema.json.
package manifest

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
)

// ContractVersion is the manifest schema version this package describes (the contract field).
const ContractVersion = 1

// Manifest describes one connector major version.
type Manifest struct {
	ID       string `json:"id"`       // connector id, e.g. "github"
	Version  string `json:"version"`  // semver, e.g. "1.4.0"; any op change bumps it
	Contract int    `json:"contract"` // manifest schema version (ContractVersion)
	Title    string `json:"title,omitempty"`

	EndAccess *EndAccess `json:"end_access,omitempty"`

	Auth    Auth     `json:"auth"`
	Account *Account `json:"account,omitempty"` // identity probe; required for OAuth and token connectors

	// Fence holds templates per slot ("default", "oauth"). "{config.<name>}" placeholders are filled from the
	// connection's config when a connection is created; an entry without a trailing "/" is an exact URL.
	Fence  map[string][]string `json:"fence"`
	Config []ConfigField       `json:"config,omitempty"` // fence-shaping config values; empty for v1 connectors

	// Surfaces (surfaces.go) are the products one sign-in serves; ops name theirs in their ids.
	Surfaces []Surface `json:"surfaces,omitempty"`

	Partitions *Partitions `json:"partitions,omitempty"`
	Raw        *Raw        `json:"raw,omitempty"`
	// Classify and Patterns (patterns.go) classify raw requests no op route matches.
	Classify *Classify `json:"classify,omitempty"`
	Patterns []Pattern `json:"patterns,omitempty"`
	GraphQL  *GraphQL  `json:"graphql,omitempty"`
	// MCP are the vendor's remote MCP servers (tier 2r; mcp.go).
	MCP        MCPServers           `json:"mcp,omitempty"`
	Webhooks   *Webhooks            `json:"webhooks,omitempty"`
	Streams    []Stream             `json:"streams,omitempty"`
	RateGroups map[string]RateGroup `json:"rate_groups,omitempty"`
	// RateShare (rategroups.go) says which connections share the service's limits; absent: each has its own.
	RateShare *RateShare `json:"rate_share,omitempty"`
	// ProviderRules (provider_rules.go) are the service's own rules about which callers may take which way.
	ProviderRules []ProviderRule `json:"provider_rules,omitempty"`
	// TiedUses (tied_uses.go) are the uses that the service ties to the app behind the connection.
	TiedUses []string `json:"tied_uses,omitempty"`
	Headers  *Headers `json:"headers,omitempty"`
	Limits   *Limits  `json:"limits,omitempty"`
	Files    *Files   `json:"files,omitempty"` // file hosts and download limits (files.go)
	// Defaults are what a new connection of this connector starts with in the workspace's policy (defaults.go).
	Defaults *Defaults `json:"defaults,omitempty"`
	Ops      []Op      `json:"ops"`
	// Browsers marks a service that runs browsers for the gateway (browsers.go).
	Browsers bool `json:"browsers,omitempty"`
	// Watches are the connector's watch kinds by name ("gitlab.issue.changed"): declarative poll specs the broker
	// runs (09 Watch specs, 23 Poll specs). See watch.go.
	Watches    map[string]WatchSpec       `json:"watches,omitempty"`
	Extensions map[string]json.RawMessage `json:"x,omitempty"` // reserved for later minor contract additions
}

// Auth lists the credential variants a connector accepts.
type Auth struct {
	Variants []AuthVariant `json:"variants"`
}

// Auth kinds.
const (
	AuthOAuth2 = "oauth2"
	AuthBearer = "bearer"
	AuthHeader = "header"
	AuthQuery  = "query"
	AuthBasic  = "basic"
	// AuthPath puts the secret into the URL path: a service that takes its token nowhere
	// else (the Telegram Bot API: /bot<token>/getMe). See PathAuth.
	AuthPath = "path"
	// AuthPassword (ADR-0060) is a mail connection's password (an account, app or Bridge password): the broker's
	// mail transport signs in with it (SASL PLAIN or LOGIN) and never puts it in an HTTP request. Mail manifests only.
	AuthPassword = "password"
)

// AuthVariant is one way to authenticate: how the broker injects the secret.
type AuthVariant struct {
	ID     string      `json:"id"`
	Kind   string      `json:"kind"` // AuthOAuth2, AuthBearer, AuthHeader, AuthQuery, AuthBasic, AuthPath
	OAuth  *OAuth      `json:"oauth,omitempty"`
	Header *HeaderAuth `json:"header,omitempty"`
	Query  *QueryAuth  `json:"query,omitempty"`
	Path   *PathAuth   `json:"path,omitempty"` // AuthPath only
}

// OAuth configures an OAuth 2 authorization code flow run at the broker.
type OAuth struct {
	AuthorizeURL string   `json:"authorize_url"`
	TokenURL     string   `json:"token_url"`
	UserinfoURL  string   `json:"userinfo_url,omitempty"` // OIDC userinfo, for alternative probes
	ClientAuth   string   `json:"client_auth"`            // "post" | "basic"
	PKCE         string   `json:"pkce"`                   // "S256"; the broker always uses PKCE
	Scopes       []string `json:"scopes"`
	// Refresh: the server always issues refresh tokens. Informational: the broker stores and uses a refresh token
	// whenever a token answer carries one (GitHub issues them only when the OAuth app has expiring tokens on). Some
	// servers rotate them on each refresh; others (Google) send no new refresh token in a refresh response, and the
	// broker keeps the one it has.
	Refresh bool `json:"refresh,omitempty"`
	// AuthorizeParams are extra query parameters of the authorization request, limited to the keys and values in
	// AuthorizeParamsAllowed (Google issues a refresh token only with access_type=offline, and again on a repeated
	// consent only with prompt=consent). The broker adds them after its own parameters and never lets them
	// replace one (client_id, redirect_uri, scope, state, code_challenge, …).
	AuthorizeParams map[string]string `json:"authorize_params,omitempty"`
	// ScopeParam is the authorization request parameter the scopes go in: "scope" (the
	// default), "user_scope", for a service that grants a user token for scopes named there (Slack's v2 flow), or
	// "none", for a service without scopes (Notion): nothing is sent and Scopes is empty.
	ScopeParam string `json:"scope_param,omitempty"`
	// TokenAt is where the code exchange's answer holds the token the variant keeps: ""
	// (the top level) or "/authed_user" (Slack's user token, next to any bot token at the top level, which is then
	// neither stored nor logged). Refresh answers are read at the top level.
	TokenAt string `json:"token_at,omitempty"`
	// TokenBody is how a token request carries its parameters: TokenBodyForm (the default, RFC 6749) or TokenBodyJSON,
	// one JSON object of strings (Notion).
	TokenBody string `json:"token_body,omitempty"`
	// RefreshRedirectURI: a renewal names the authorization request's redirect_uri again, which RFC 6749 leaves out
	// and GitLab documents.
	RefreshRedirectURI bool `json:"refresh_redirect_uri,omitempty"`
	// ScopePrefix is the address of the API under which a service names its scopes in a token answer, where Scopes has
	// the short names (Microsoft: "https://graph.microsoft.com/", answered in lower case). See Granted.
	ScopePrefix string `json:"scope_prefix,omitempty"`
}

// OAuth scope parameters and token locations (OAuth.ScopeParam, OAuth.TokenAt).
const (
	ScopeParamScope = "scope"
	ScopeParamUser  = "user_scope"
	ScopeParamNone  = "none"
	TokenAtUser     = "/authed_user"
)

// Token request bodies (OAuth.TokenBody).
const (
	TokenBodyForm = "form"
	TokenBodyJSON = "json"
)

// AuthorizeParamsAllowed lists the extra authorization request parameters a manifest may set, with their allowed
// values. Nothing else may be added, so a manifest can't widen scopes or redirect the flow through them.
var AuthorizeParamsAllowed = map[string][]string{
	"access_type": {"offline", "online"},
	"owner":       {"user"}, // Notion requires it
	"prompt":      {"consent", "select_account", "login", "none"},
}

// HeaderAuth injects the secret into a request header ("Authorization: Bearer <secret>").
type HeaderAuth struct {
	Name   string `json:"name"`
	Scheme string `json:"scheme,omitempty"` // "Bearer", "token", or empty for the raw value
}

// QueryAuth injects the secret into a query parameter.
type QueryAuth struct {
	Name string `json:"name"`
}

// PathAuth injects the secret as the first segment of the URL path, after Prefix: a route "/getMe" is sent as
// "/<prefix><secret>/getMe". Routes, fences, grants and request hashes all name the path without it, so the
// gateway never sees the secret; the broker inserts it after steps 8 and 10 ran (06 Outbound). Because the URL then
// holds the secret, the broker never follows a redirect of such a request and never reports its URL anywhere. Every
// fence entry of a manifest with a path variant is a host root ("https://api.telegram.org/"), so the inserted
// segment is always the path's first. The secret must be made of URL-safe characters ([A-Za-z0-9:_-]); any other
// is refused, never escaped.
type PathAuth struct {
	Prefix string `json:"prefix,omitempty"` // literal text before the secret in its segment ("bot"); [A-Za-z0-9_-]{0,16}
}

// Account declares the identity probe the broker runs before it stores a credential (06 Identity probe).
type Account struct {
	Probe Probe      `json:"probe"`
	OK    *Predicate `json:"ok,omitempty"` // success predicate in addition to a 2xx status
	ID    Pointers   `json:"id"`           // JSON pointer(s); joined with ":" when several
	// StableID is a better id than ID, for a service whose ID can change while the account stays the same: the pin where
	// the answer has all of these pointers, ID where it doesn't. A pin made with ID moves to it once (06 Identity probe).
	StableID Pointers `json:"stable_id,omitempty"`
	// ActsAs is a JSON pointer to the id the service's own answers use for the account, where the account id is another
	// one: Notion names an integration's bot as the author of its writes.
	ActsAs string `json:"acts_as,omitempty"`
	// ActsAsFixed says that rules and op input name the account by ActsAs too, a mail address that can be given to somebody
	// else (Google's). The broker then keeps it in the record, and a check that finds another one is refused
	// (account_renamed) until somebody signs in again. ID is an address too then, and StableID never is.
	ActsAsFixed bool `json:"acts_as_fixed,omitempty"`
	// Steady says when the account id belongs to the account itself, so that it stays the same whichever integration signs in
	// and when a name or an address changes (one of SteadyRules; IsSteady). Every connector says it.
	Steady string    `json:"steady,omitempty"`
	Label  string    `json:"label,omitempty"`
	Alt    *AltProbe `json:"alt,omitempty"`   // second probe, e.g. Gmail send-only via OIDC userinfo
	Lower  bool      `json:"lower,omitempty"` // lower-case the account id (Gmail addresses)
	// PerServer says whether two servers of the service can give the same id to different accounts, so that it takes the
	// server to tell them apart (AccountHost). A connector whose fence takes config, for a service people host themselves,
	// says true or false; false when the id names the server already.
	PerServer *bool `json:"per_server,omitempty"`
	// Kind says whether the account is a person or a bot (06 Identity probe); absent: the kind is unknown.
	Kind *AccountKind `json:"kind,omitempty"`
	// Context is a JSON pointer to where the account is, for display (Slack's workspace name).
	Context string `json:"context,omitempty"`
	// Admin says how to tell that the account administers the service (a Mattermost system admin): its token reads
	// and changes everything the service holds, so kelso warns about it (06 Identity probe). Display
	// only: it never loosens or refuses anything.
	Admin *AccountAdmin `json:"admin,omitempty"`
}

// When an account id is steady (Account.Steady).
const (
	SteadyAlways   = "always"    // the service's own number for the account
	SteadyNever    = "never"     // it holds an address or a name
	SteadyPerson   = "person"    // a person's is; a bot's belongs to the integration (Account.Kind tells them apart)
	SteadyStableID = "stable_id" // once the connection is pinned with Account.StableID
	// SteadySignIn: an account that signed in with OAuth is a person's. A pasted token can be of a person or of an
	// integration's own user, and the service doesn't say which.
	SteadySignIn = "sign_in"
)

// SteadyRules are the values of Account.Steady.
var SteadyRules = []string{SteadyAlways, SteadyNever, SteadyPerson, SteadyStableID, SteadySignIn}

// IsSteady is what the API says about an account id (account_id_steady); nil when it can't be told. kind is the account's
// kind, "" when unknown. said is the word of the broker, which alone knows how the connection is pinned and signed in.
func (a *Account) IsSteady(kind string, said *bool) *bool {
	if a == nil {
		return nil
	}
	var steady bool
	switch a.Steady {
	case SteadyAlways:
		steady = true
	case SteadyNever:
	case SteadyPerson:
		if kind == "" {
			return nil
		}
		steady = kind == ActorPerson
	case SteadyStableID, SteadySignIn:
		return said
	default:
		return nil
	}
	return &steady
}

// AccountAdmin marks an administrator's account: the value at Pointer is a string whose space-separated words
// include Word (Mattermost's /roles, "system_user system_admin"). Anything else, a missing or malformed field
// included, is not an administrator.
type AccountAdmin struct {
	Pointer string `json:"pointer"`
	Word    string `json:"word"`
}

// IsAdmin reports whether a probe's answer marks an administrator; lookup reads a JSON pointer in it.
func (a *AccountAdmin) IsAdmin(lookup func(ptr string) (any, bool)) bool {
	if a == nil {
		return false
	}
	v, ok := lookup(a.Pointer)
	if !ok {
		return false
	}
	s, ok := v.(string)
	return ok && slices.Contains(strings.Fields(s), a.Word)
}

// AccountKind derives the account's kind from the probe's answer: a bot when the value at BotWhen is true or a
// non-empty string, a person otherwise. Only an explicit bot signal makes a bot: a person gets the stricter
// defaults, so a missing or malformed field never loosens anything.
//
// Constant (chat actors follow-up) is the kind of every account of a connector whose tokens are all of one kind
// (Telegram's Bot API: a bot token, always): ActorBot or ActorPerson, in place of BotWhen. Exactly one of the two is
// set. The kind is then known without a probe, so a connection probed before the manifest declared it is that kind
// too (the gateway reads it from the manifest, not from the stored probe).
type AccountKind struct {
	BotWhen  string `json:"bot_when,omitempty"`
	Constant string `json:"constant,omitempty"`
}

// Fixed returns the kind every account has (Constant), or "" when the probe's answer decides it.
func (k *AccountKind) Fixed() string {
	if k == nil {
		return ""
	}
	return k.Constant
}

// Account kinds (Account.Kind, an op's Actors).
const (
	ActorPerson = "person"
	ActorBot    = "bot"
)

// RunsAs reports whether an account of kind (ActorPerson, ActorBot, or "" when unknown, which counts as a person)
// may run op.
func (o Op) RunsAs(kind string) bool {
	if len(o.Actors) == 0 {
		return true
	}
	if kind != ActorBot {
		kind = ActorPerson
	}
	for _, a := range o.Actors {
		if a == kind {
			return true
		}
	}
	return false
}

// Probe is a request inside the fence, sent with the new credential. Probes are broker-internal: no grant, not
// subject to the ceiling's access level.
type Probe struct {
	Method string `json:"method"`
	Path   string `json:"path,omitempty"` // relative to the default slot's fence
	URL    string `json:"url,omitempty"`  // absolute, inside a fence (e.g. OIDC userinfo)
	// Mail (ADR-0060, additive) is the mail connector's probe: authentication to the IMAP server (and to the
	// submission server when the connection has one), with no method, path or url. The account id is
	// lower(login)@imap_host.
	Mail bool `json:"mail,omitempty"`
	// Body is a JSON object a POST probe sends as application/json (a GraphQL API's fixed viewer query).
	Body json.RawMessage `json:"body,omitempty"`
}

// Predicate checks a JSON value in the probe response.
type Predicate struct {
	Pointer string          `json:"pointer"`
	Equals  json.RawMessage `json:"equals"`
}

// AltProbe is used instead of the main probe when the credential's scopes lack all of WhenScopesLack.
type AltProbe struct {
	Probe          Probe      `json:"probe"`
	OK             *Predicate `json:"ok,omitempty"`
	ID             Pointers   `json:"id"`
	Label          string     `json:"label,omitempty"`
	WhenScopesLack []string   `json:"when_scopes_lack"`
}

// Pointers is one or several JSON pointers. In YAML and JSON it may be a single string or a list.
type Pointers []string

// UnmarshalJSON accepts a string or an array of strings.
func (p *Pointers) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*p = Pointers{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return errors.New("manifest: pointers must be a string or a list of strings")
	}
	*p = many
	return nil
}

// ConfigField is a fence-shaping config value (self-hosted base URLs). Connectors with config can be created only
// by the broker's local operator (06 Who can change it).
type ConfigField struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
	Pattern     string `json:"pattern,omitempty"` // RE2 the value must match, e.g. a host name
	// WellKnown lists host patterns run by the service's provider itself ("*.atlassian.net", "gitlab.com"): a
	// connection whose fence config matches them may be created over the tunnel without an owner confirmation
	// (26 Well-known hosts). "*." stands for exactly one DNS label.
	WellKnown []string `json:"well_known,omitempty"`
	// Optional (ADR-0060, additive) leaves a fence entry out when the field has no value (a mail connection without
	// a submission server). Default is the value a connection without one uses (a port, a TLS mode).
	Optional bool   `json:"optional,omitempty"`
	Default  string `json:"default,omitempty"`
}

// Partitions names the input field that partitions a connection (repo owner, mailbox, channel).
type Partitions struct {
	Field string `json:"field"`
}

// Raw configures the raw HTTP tier.
type Raw struct {
	Base     string   `json:"base"`
	Prefixes []string `json:"prefixes"`
	// RateGroup (rategroups.go) is the rate group a raw request draws from when it matches
	// no op route that names one; PrefixRateGroups overrides it for requests under one of Prefixes (the longest
	// wins). With neither, the manifest's only rate group, if it has one.
	RateGroup        string            `json:"rate_group,omitempty"`
	PrefixRateGroups map[string]string `json:"prefix_rate_groups,omitempty"`
	// RateCost is what such a request takes from RateGroup, for a service that counts some requests as more than one
	// (Op.RateCost): that of the dearest request no op route names, since kelso can't tell which one it is. A request under
	// PrefixRateGroups takes one.
	RateCost int `json:"rate_cost,omitempty"`
	// Bases (raw.go) are further raw bases with their own prefixes, for a service whose API roots
	// lie on several hosts or under several fence entries (Gmail and Calendar; Jira and Confluence on one site).
	// A raw request's path picks its base by the prefix that holds it; prefixes of different bases don't overlap.
	Bases []RawBase `json:"bases,omitempty"`
	// Encoded (rawcontent.go) are the response fields a service sends encoded (Gmail's base64url
	// message parts, raw messages and attachments): the content filter decodes and screens them, and withholds one
	// it can't decode where a never_pass lock applies.
	Encoded []RawEncoded `json:"encoded,omitempty"`
	// Content (rawcontent.go) are field maps for raw responses of some requests, so item classes
	// (auth_mail) and authors apply to them as to typed ops. Paths are relative to the response body. Every string
	// of a raw response is free text whether or not an entry matches.
	Content []RawContent `json:"content,omitempty"`
}

// RawEncoded is one encoded response field: every string under Key, at any depth, of the response to a raw
// request whose path starts with Prefix.
type RawEncoded struct {
	Prefix   string `json:"prefix"`
	Key      string `json:"key"`
	Encoding string `json:"encoding"` // EncodingBase64URL or EncodingBase64
}

// RawContent is the field map of the responses to raw requests the match selects (the first entry that matches,
// with the loose spelling of MatchHTTPLoose).
type RawContent struct {
	Match   HTTPMatch  `json:"match"`
	Content ContentMap `json:"content"`
}

// RawBase is one raw base and the path prefixes raw requests may use under it. Base may be any https URL template
// (a host root too) as long as every base+prefix lies inside a prefix entry of the default fence.
type RawBase struct {
	Base     string   `json:"base"`
	Prefixes []string `json:"prefixes"`
}

// GraphQL configures the GraphQL tier.
type GraphQL struct {
	Path string `json:"path"`
	// SensitiveRoots are field names that make a query a write: selected at the root or nested at any depth
	// (gateway/internal/reach selectsAny), as GitLab's project { ciVariables }.
	SensitiveRoots []string `json:"sensitive_roots"`
	// Base (Bound.GraphQLURL) is the URL template Path is relative to: Base+Path is an entry of the
	// default fence or lies inside a prefix entry. Empty means the slot's first prefix entry (GitLab's /api/graphql
	// lies beside its REST root /api/v4/).
	Base string `json:"base,omitempty"`
	// RateGroup (rategroups.go) is the rate group a raw GraphQL request draws from; empty
	// means the manifest's only rate group, if it has one.
	RateGroup string `json:"rate_group,omitempty"`
	// Queries (patterns.go) are the pinned query documents a raw GraphQL request may carry as a read.
	Queries []PinnedQuery `json:"queries,omitempty"`
}

// Webhooks names the inbound verification scheme. Webhook ingress is designed, not built (23 Webhook ingress): the
// manifest names only the scheme, and the secret lives in the broker's "webhook" slot (brokerlocal.SlotWebhook).
type Webhooks struct {
	Scheme string `json:"scheme"`
}

// Stream is a push stream the broker holds (Slack Socket Mode, WebSocket, a long-poll endpoint). An entry
// with only Kind and Slot feeds no watch kind (23 Near real time; watch.go has the field rules).
type Stream struct {
	Kind string `json:"kind"`           // the stream's name, referenced by WatchSpec.Stream: "slack.socket_mode"
	Slot string `json:"slot,omitempty"` // credential slot; "stream" for an app-level token (brokerlocal.SlotStream)
	// Mechanism is StreamWebSocket, StreamSocketMode or StreamLongPoll.
	Mechanism string `json:"mechanism,omitempty"`
	// Connect is how the broker opens the stream: for a WebSocket a request whose response names the socket URL
	// (URLPointer) or, without URLPointer, the socket URL itself; for a long-poll the held request.
	Connect *StreamConnect `json:"connect,omitempty"`
	// ReconcileS is the poll interval of the stream's watch kinds while the stream works; while it is missing or
	// down they are polled at their cap.
	ReconcileS int `json:"reconcile_s,omitempty"`
	// TimeoutS is how long a long-poll request is held (≤ 60 s).
	TimeoutS int `json:"timeout_s,omitempty"`
	// Targets are JSON pointers into a message to its target, by target name (the canonical argument a source on
	// the stream filters by): {"channel": "/payload/event/channel"}. The broker passes a message on only if every
	// named target matches a source's canonical arguments and the ceiling's target rules.
	Targets map[string]string `json:"targets,omitempty"`
	// Ack is a JSON pointer to the envelope id the broker must acknowledge on the socket (socket mode), if any.
	Ack string `json:"ack,omitempty"`
	// Resume is a JSON pointer to a resume token or sequence in a message, where the service offers one.
	Resume string `json:"resume,omitempty"`
	// Events, where set, passes on only the messages whose event type is one the stream's watch kinds use; the
	// others (typing, presence, the service's own hellos) are no change and are skipped before the target filter,
	// uncounted.
	Events *StreamEvents `json:"events,omitempty"`
}

// StreamEvents is a stream's event-type filter: the string at Pointer must be one of Types.
type StreamEvents struct {
	Pointer string   `json:"pointer"`
	Types   []string `json:"types"`
}

// StreamConnect is the request that opens a stream. Path is relative to the slot's fence, like a route.
type StreamConnect struct {
	Method     string            `json:"method"`
	Path       string            `json:"path"`
	Query      map[string]string `json:"query,omitempty"`
	URLPointer string            `json:"url_pointer,omitempty"` // JSON pointer to the wss:// URL in the response
}

// Stream mechanisms.
const (
	StreamWebSocket  = "websocket"
	StreamSocketMode = "socket_mode"
	StreamLongPoll   = "long_poll"
)

// RateGroup is a per-connection rate group. Polls draw from the same groups as calls, which are served first
// (23 Cadence, budgets and backoff). The fields besides RPS make admission checkable: the gateway admits a source
// only while Σ latency.PollRate (requests_per_poll ÷ (cap_s − 5 − 0.5 × requests_per_poll)) over the group's sources
// stays within PollShare × RPS.
type RateGroup struct {
	RPS float64 `json:"rps"`
	// Assumption states the documented limit RPS rests on, for the app type a self-hoster registers.
	Assumption string `json:"assumption,omitempty"`
	// PollShare is the share of RPS polls may use, in (0, 1]; 0 means the default, DefaultPollShare.
	PollShare float64 `json:"poll_share,omitempty"`
	// SourcesAtCap is how many sources of the group's watch kinds fit the poll share at their caps; the conformance
	// kit checks the arithmetic.
	SourcesAtCap int `json:"sources_at_cap,omitempty"`
	// Burst (rategroups.go) is how many requests the service allows at once after a quiet
	// spell: the size of the bucket calls and polls of the group share at the broker. 0 means GroupWindow seconds of
	// RPS (at least one). A service whose quota is hourly or per minute allows bursts far above that, and an op
	// that sends one request per item (Slack's DM list) needs them.
	Burst float64 `json:"burst,omitempty"`
	// CeilingRate (ADR-0060; rategroups.go) says the service publishes no rate (an IMAP server):
	// the group runs at each connection's ceiling rate (its rps and burst, which the owner sets per connection and
	// which only an owner-confirmed change raises), not at a rate of the manifest's. RPS and Burst stay the
	// assumption lint's arithmetic and the gateway's admission use where no connection is at hand: the ceiling's
	// default.
	CeilingRate bool `json:"ceiling_rate,omitempty"`
}

// DefaultPollShare is the share of a rate group polls may use when the manifest doesn't say.
const DefaultPollShare = 0.5

// Headers lists request headers that may pass to the service (all others are dropped) and response headers kept.
type Headers struct {
	Request  []string `json:"request,omitempty"`
	Response []string `json:"response,omitempty"`
	// Fixed are header values the broker sets on every request it sends for the connector
	// (the account probe and op calls; polls once they send through the same client), replacing any value the gateway sent under the same
	// name: an API version a service requires on every request ({"Notion-Version": "2022-06-28"}). They are part of
	// the manifest and so of its digest. Lint (header_fixed_forbidden) refuses names FixedHeaderNameOK refuses
	// (credential, cookie, host, proxy, content, hop-by-hop, user-agent and path-rewriting names), names fixed twice
	// in different cases, the auth variant's header, and values that are not printable ASCII of at most
	// MaxFixedHeaderValue bytes. The broker re-checks names and values (FixedHeaderList).
	Fixed map[string]string `json:"fixed,omitempty"`
}

// MaxFixedHeaderValue bounds a fixed header's value in bytes.
const MaxFixedHeaderValue = 128

// Limits are connector-level caps; they can only be configured down.
type Limits struct {
	MaxRequestBytes  int64 `json:"max_request_bytes,omitempty"`
	MaxResponseBytes int64 `json:"max_response_bytes,omitempty"`
	Decompress       bool  `json:"decompress,omitempty"` // the broker may decompress (and then leak-scan) responses
}

// Op kinds, wire modes and idempotency classes.
const (
	KindRead  = "read"
	KindWrite = "write"

	WireSingle = "single"
	WireMulti  = "multi"

	IdempotencyKey        = "key"
	IdempotencyNatural    = "natural"
	IdempotencyAtMostOnce = "at_most_once"
)

// Effects (07 Request descriptor).
const (
	EffectOutward      = "outward"
	EffectMoney        = "money"
	EffectCost         = "cost"
	EffectDestructive  = "destructive"
	EffectSecurity     = "security"
	EffectIrreversible = "irreversible"
)

// CriticalEffects are the effects that trigger the floor (07 Floor).
var CriticalEffects = []string{EffectMoney, EffectDestructive, EffectSecurity, EffectIrreversible}

// Flow roles (07 Request descriptor).
const (
	FlowUntrustedContent = "untrusted_content"
	FlowPrivateData      = "private_data"
	FlowPublicSink       = "public_sink"
)

// Op is one operation's wire contract: what the broker checks and what the content pipeline needs.
type Op struct {
	ID          string   `json:"id"` // "<connector>.<noun>[.<sub-noun>].<verb>"
	Version     int      `json:"version"`
	Kind        string   `json:"kind"` // KindRead | KindWrite
	Risk        int      `json:"risk"` // 1..4
	Effects     []string `json:"effects"`
	Flow        []string `json:"flow,omitempty"`
	Wire        string   `json:"wire,omitempty"` // WireSingle | WireMulti (default multi for reads)
	Idempotency string   `json:"idempotency,omitempty"`
	Routes      []Route  `json:"routes"`
	Bind        []string `json:"bind,omitempty"`   // target fields signed into approval statements
	Covers      []string `json:"covers,omitempty"` // other op ids this op also reaches
	// CoversWhen are the ops it reaches only when a call uses a part of its input.
	CoversWhen []CoversWhen `json:"covers_when,omitempty"`
	// AnswersWith marks a write whose answer shows an item a read op shows.
	AnswersWith *AnswersWith `json:"answers_with,omitempty"`
	// RawAnswersWith is a read op whose item the service's own answer on the op's routes can show, while the op's output
	// doesn't. It holds for raw requests on those routes: their caller sees only the status unless the read is allowed.
	RawAnswersWith string `json:"raw_answers_with,omitempty"`
	TypedOnly      bool   `json:"typed_only,omitempty"`
	// Explicit keeps the op out of every preset: a connection's preset rules never match it,
	// so only a rule the admin writes allows (or asks for) it. For an op that reaches past the targets a preset
	// author thinks in (GitHub's issue search across every repository the account can read). The floor still applies.
	Explicit bool `json:"explicit,omitempty"`
	// Actors are the account kinds that can run the op (09 Manifest): ["person"] for an op only a
	// person's token may call (Slack's search). Absent: every kind. The gateway hides the op on an account of
	// another kind, leaves that account out of the account choice, and refuses a call naming it (actor_mismatch).
	// An account of unknown kind counts as a person.
	Actors []string `json:"actors,omitempty"`
	// Scopes (scopes.go) are the service's scopes the op needs, each entry one alternative: scope names separated by
	// spaces, all of them needed. The gateway treats an op outside a sign-in's granted scopes as it treats one for
	// the other kind of account. Absent: not declared, the service alone decides.
	Scopes  []string    `json:"scopes,omitempty"`
	Content *ContentMap `json:"content,omitempty"`
	// Identity locates the items of a read op's output and their ids (23 Taint): every read op that returns
	// service items declares it, and a read op a watch kind reuses must. Writes have none.
	Identity *ItemIdentity `json:"identity,omitempty"`
	CacheTTL int           `json:"cache_ttl,omitempty"` // seconds, ≤ 60, reads only
	// Reads (reads.go) names the read ops of this manifest whose requests op code may send as
	// declared reads (kit.Read): lookups that canonicalise targets, the current state a preview shows, a check
	// before a write. Each runs as its own audited read of that op, outside the call's execution plan.
	Reads []string `json:"reads,omitempty"`
	// Locks (google 1.6.0; locks.go) keep writes to one service resource apart while one of them is approved and
	// not yet run: an approved or executing call of an op holding a lock refuses calls of the ops waiting on it,
	// for the same target value.
	Locks []Lock `json:"locks,omitempty"`
	// Keep and Unkeep (slack 1.23.0; keep.go): the gateway keeps what a successful call made alive through a renew
	// op, and drops it again after a call of an op that ends it.
	Keep   *Keep  `json:"keep,omitempty"`
	Unkeep string `json:"unkeep,omitempty"`
	// Transfer (files.go) marks a read op as a download op ({download: body | json_base64, pointer}); File binds
	// its file to its target and points into the metadata step's answer. A download op's Reads are its metadata
	// step; its Bind lists every path parameter of its file: true route that Resolve doesn't name.
	// Resolve (files.go) names path parameters of a download op's file route that the op code
	// resolves afresh from the metadata step on every run, from values the op binds (an attachment id the service
	// hands out anew on each read, resolved from a bound part id). They are left out of Bind, so an approval doesn't
	// sign a value the next read changes; lint requires Bind to hold a field that is not a path parameter of the
	// file route, the stable value they are resolved from.
	Resolve    []string  `json:"resolve,omitempty"`
	Transfer   *Transfer `json:"transfer,omitempty"`
	File       *FileMap  `json:"file,omitempty"`
	Deprecated string    `json:"deprecated,omitempty"`
	ReplacedBy string    `json:"replaced_by,omitempty"`
	// RateGroup (rategroups.go) names the rate group of rate_groups the op's calls draw from, the
	// budget polls of the same group share (23 Cadence, budgets and backoff). A route may name its own; an op of a
	// manifest with a single rate group draws from that one unless it says otherwise.
	RateGroup string `json:"rate_group,omitempty"`
	// RateCost is how much one request takes from the rate group, for a service that weighs its requests (Gmail's quota
	// units); 0 means 1. The group's rps and burst count in the same measure. A route may state its own.
	RateCost int `json:"rate_cost,omitempty"`
	// Background marks a read whose calls are background work (39 Budget): at the broker they take at most half of their
	// rate group and of the connection's own rate, and never the part reserved for calls.
	Background bool `json:"background,omitempty"`
	// LongRead marks a read of everything written in a place since a time, page by page (39): where it needs an approval,
	// one holds for all its pages.
	LongRead bool `json:"long_read,omitempty"`
}

// Route is one HTTP request shape an op may send.
type Route struct {
	Method string `json:"method"`
	Path   string `json:"path"` // template with {name} segments, relative to the slot's fence base
	Slot   string `json:"slot,omitempty"`
	// Base is the fence prefix entry of the route's slot that Path is relative to, written exactly
	// as in the manifest's fence ("https://www.googleapis.com/calendar/v3/"); empty means the slot's first prefix
	// entry. It lets one credential reach two API roots (mail and calendar of one account). Once any
	// route of a slot names a base, every route of that slot matches only under its own base (Bound.MatchOp).
	Base     string `json:"base,omitempty"`
	ReadPost bool   `json:"read_post,omitempty"` // a POST that only reads (allowed for read ops when listed)
	Account  string `json:"account,omitempty"`   // JSON pointer to the account id in the response, checked against the pin
	// DeleteBody lets a write op's DELETE route carry a JSON body (for a service whose DELETE names what to
	// remove in the body, such as GitHub's issue assignees). Every other GET, HEAD and DELETE route carries none;
	// see BodyAllowed.
	DeleteBody bool `json:"delete_body,omitempty"`
	// Documents pins the GraphQL documents a POST route may carry (DocumentHash of each; CheckDocument). A route of a
	// single-URL GraphQL API declares them, so the broker refuses any other document on it (documents.go).
	Documents []string `json:"documents,omitempty"`
	// File support (files.go, route_host.go): File marks the file step's route (streamed, may redirect to files.hosts);
	// Host names a files.hosts id on which the path is matched instead of under the fence; Query "signed" carries the
	// service's query unchanged. Host and Query only on file routes.
	File  bool   `json:"file,omitempty"`
	Host  string `json:"host,omitempty"`
	Query string `json:"query,omitempty"`
	// Upload (upload.go) marks the upload step's route of an upload op: its body carries the staged file. It
	// may name a file host (Host) and take a signed query; it follows no redirect.
	Upload bool `json:"upload,omitempty"`
	// RateGroup (rategroups.go) overrides the op's rate group for requests on this route: a service
	// whose limits are per method (Slack's tiers) binds each route of a multi-route op to the method's group.
	RateGroup string `json:"rate_group,omitempty"`
	// RateCost overrides the op's rate cost for requests on this route. RawRateCost is what a raw request on it takes, where
	// one can ask for more than the op does (Gmail's threads.get with whole messages); 0 means the same as the op.
	RateCost    int `json:"rate_cost,omitempty"`
	RawRateCost int `json:"raw_rate_cost,omitempty"`
	// RawReads names, on each route of a long read, the reads whose content a request there returns. A raw request on it
	// counts as all of those (Router.rawRefs), not as the long read, which returns more. A route of another read has it when a raw
	// request there can return more than the op does (Drive's alt=media beside a file's details); it names the op too. It may leave the
	// op out where the named reads have the same route: the op asks there only on its way. So may a write that looks at something first under
	// its own grant; its GET route then takes no part in what a raw request is.
	RawReads []string `json:"raw_reads,omitempty"`
	// Find (find.go): the broker answers with the one item that the request's body names, and with nothing else.
	Find *Find `json:"find,omitempty"`
	// Verb (ADR-0060, additive) makes the route a mail verb of pkg/mailwire instead of an HTTP request: a route has
	// either a verb or a method and a path. A manifest's routes are all verbs or none.
	Verb string `json:"verb,omitempty"`
	// Tool (tool_route.go) makes the route a tool of one of the connector's MCP servers instead of an HTTP request.
	Tool *ToolRoute `json:"tool,omitempty"`
}

// ContentMap is the field map of an op's projected output for the content pipeline (10 Field maps). Paths use the
// output path grammar of screen ("items[*].body", "payload.headers[name=From].value").
type ContentMap struct {
	FreeText []string          `json:"free_text,omitempty"`
	Authors  map[string]string `json:"authors,omitempty"` // free-text path => author path
	PII      map[string]string `json:"pii,omitempty"`     // structured path => kind (email, phone, person, …)
	Conf     *ConfMap          `json:"conf,omitempty"`
	Item     *ItemMap          `json:"item,omitempty"`
	Scope    map[string]string `json:"scope,omitempty"` // partition name (mailbox, repo, channel) => path
	// Encoded are the keys whose string values are encoded text: the filter screens the decoded
	// text and gives the result back encoded the same way. The pipeline fills it for raw responses (Raw.Encoded).
	Encoded []EncodedField `json:"encoded,omitempty"`
	// AllStrings runs every detector the rules need on every string of the output, whatever its
	// length, without making it free text (so ids keep their bytes and the injection layer and its delimiters see
	// what they saw). The pipeline sets it for raw responses, which no op projected; a manifest can't.
	AllStrings bool `json:"-"`
}

// EncodedField is a key, at any depth of an output, whose string values are encoded.
type EncodedField struct {
	Key      string `json:"key"`
	Encoding string `json:"encoding"`
	// When (set by the pipeline; a manifest can't) limits the field to the objects that hold a member When.Key whose
	// value is one of When.Values (any value when Values is empty): an MCP image block's data is encoded, an
	// ordinary "data" string elsewhere in the same answer isn't.
	When *EncodedWhen `json:"-"`
	// Plain (set by the pipeline; a manifest can't) says a value that can't be the encoding at all (NotEncoding) is
	// ordinary text, screened as any other string, rather than an unreadable value.
	Plain bool `json:"-"`
}

// EncodedWhen is the condition of an EncodedField on the object that holds it.
type EncodedWhen struct {
	Key    string
	Values []string
}

// EncodingAt returns the encoding of the string under key in obj when one of fields declares it (its condition, if
// any, holding on obj).
func EncodingAt(fields []EncodedField, obj map[string]any, key string) (string, bool) {
	f, ok := FieldAt(fields, obj, key)
	return f.Encoding, ok
}

// FieldAt returns the first of fields that declares the string under key in obj encoded (its condition, if any,
// holding on obj).
func FieldAt(fields []EncodedField, obj map[string]any, key string) (EncodedField, bool) {
	for _, f := range fields {
		if f.Key != key {
			continue
		}
		if w := f.When; w != nil {
			v, ok := obj[w.Key]
			if !ok {
				continue
			}
			if len(w.Values) > 0 {
				s, _ := v.(string)
				if !slices.Contains(w.Values, s) {
					continue
				}
			}
		}
		return f, true
	}
	return EncodedField{}, false
}

// NotEncoding reports whether s can't be the encoding at all: a character outside the base64 and base64url alphabets,
// padding and line breaks (base64 wrapped in lines stays the encoding; a space never is). Such a value of a Plain
// field is ordinary text.
func NotEncoding(s string) bool {
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
		case strings.ContainsRune("+/-_=\r\n", r):
		default:
			return true
		}
	}
	return false
}

// Encodings of EncodedField and RawEncoded. Both accept values with or without padding.
const (
	EncodingBase64URL = "base64url"
	EncodingBase64    = "base64"
)

// ConfMap derives a confidentiality label from an output field.
type ConfMap struct {
	FromField string            `json:"from_field,omitempty"`
	Fixed     string            `json:"fixed,omitempty"`
	Map       map[string]string `json:"map,omitempty"`
}

// ItemMap groups fields of one message so item classes (auth_mail) can act on the whole item.
type ItemMap struct {
	Path    string `json:"path"`              // the item root, e.g. "messages[*]" or "" for the whole output
	Sender  string `json:"sender,omitempty"`  // relative path of the sender address
	Subject string `json:"subject,omitempty"` // relative path of the subject
	Headers string `json:"headers,omitempty"` // relative path of a [{name, value}] header list
	// NoHeaders is the relative path of a boolean that is false when the message was read with its headers. With anything
	// else there a message with a code or a password reset counts as an automated one.
	NoHeaders string            `json:"no_headers,omitempty"`
	Keep      []string          `json:"keep,omitempty"`   // relative paths kept when the item is dropped (from, date, labels)
	Fields    map[string]string `json:"fields,omitempty"` // other named relative paths (snippet, body, links)
}

// AnswersWith says that a write's answer shows the item the read op Op shows. The write isn't decided as that read. When
// the policy doesn't allow the read, the gateway leaves out of the answer every field that Keep doesn't name.
type AnswersWith struct {
	Op string `json:"op"`
	// Keep are the paths of the fields that say what was changed and that it was, without the item's content: its ids,
	// state, times and link. Names are joined by dots (issue.id); a path keeps all that lies below it, and one through a list
	// holds for each of its objects (messages.message_id).
	Keep []string `json:"keep"`
}

// CoversWhen names an op of the same connector that an op covers only for the calls that use the input field Input: a
// field update covers closing the item only when it sets the state. Several entries may name the same op; any of them
// is enough.
type CoversWhen struct {
	Op string `json:"op"`
	// Input is the path of one input field, its names joined by dots (fields.state). A call uses it when the field is
	// there, whatever it holds: null and an empty list clear what was there.
	Input string `json:"input"`
	// Not lists the texts with which the field doesn't reach the op. Any other value does.
	Not []string `json:"not,omitempty"`
}
