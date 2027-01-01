// Package kit is the only package connectors may import (besides the standard library and api). It defines how an
// operation is written (09 Operation definition): typed input and output, a summary template, target
// canonicalisation, a preview, and Run, which builds requests and sends them with Ctx.Do. Op code never sees a
// credential and has no HTTP client of its own.
//
// types.go is a public contract (docs/design/36-contracts.md, How a contract may change).
package kit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"viakelso.com/kelso/api/problem"
)

// Op is one typed operation. In and Out are Go structs; their JSON Schemas (2020-12) are generated from the types
// and their field tags:
//
//	json:"name"   the wire name
//	kelso:"…"     comma-separated: summary (may appear in summaries and logs), sensitive (never in summaries or
//	              logs; redacted before hashing), target (canonicalised for policy), free_text, summary_trim=N,
//	              summary_safe (query text that is not content). A field can't be both summary and sensitive.
//	              view=standard or view=full: output fields shown only from that fields
//	              preset up (View, Project); such fields must be omitempty.
//	jsonschema:"…" schema constraints (maxLength=…, enum=…)
//	doc:"…"       the field's description, emitted as the schema's "description"; the kit
//	              requires one on every input field.
type Op[In, Out any] struct {
	ID      string // "<connector>.<noun>[.<sub-noun>].<verb>", equal to the manifest op id
	Version int    // major version, equal to the manifest op version
	Title   string
	// Summary is a template over summary-safe input fields: `Comment on {owner}/{repo}#{number}: "{body|trim:60}"`.
	// It may also name a target that RuleFields computes.
	Summary string
	// Targets canonicalise target fields for policy matching (07 Request descriptor). Unresolvable targets refuse
	// the call (target_unresolved).
	Targets Targets
	// Preview renders before/after for the approval card; required for writes.
	Preview func(ctx Ctx, in In) (Preview, error)
	// RuleFields computes extra rule fields from the input (all recipients of a mail), merged into targets.
	RuleFields func(in In) map[string][]string
	// Run executes the op. It builds requests with Ctx.Request and sends each with Ctx.Do.
	Run func(ctx Ctx, in In) (Out, error)
}

// Targets maps a target field name to its canonicaliser.
type Targets map[string]Canonicalizer

// Canonicalizer returns the canonical form of a target value. It may look the value up through ctx (a Slack user
// to its DM channel). It must be idempotent, and all aliases must canonicalise to the same value.
type Canonicalizer func(ctx Ctx, value string) (string, error)

// Preview is what an approver sees for a write.
type Preview struct {
	Before    string   `json:"before,omitempty"`
	After     string   `json:"after,omitempty"`
	Text      string   `json:"text,omitempty"`
	RiskNotes []string `json:"risk_notes,omitempty"`
	// Names are what the approval of a long read names (the place, since, its option), signed into its statement.
	Names map[string]string `json:"-"`
}

// Ctx is the runtime the gateway hands to op code. It is the only way out.
type Ctx interface {
	context.Context
	// Request starts a request for a route of this op's manifest. pathTemplate is the manifest route path with
	// {name} segments; options fill path parameters, query, headers and body.
	Request(method, pathTemplate string, opts ...RequestOption) *Request
	// Do checks the request against the op's manifest routes (a read op can't send a write), attaches a grant,
	// sends it to the broker and decodes a JSON response into out (nil to discard). Service errors come back as
	// *Error with a class.
	Do(req *Request, out any) error
	// DoRaw is Do without decoding; the body is capped by the connector limits.
	DoRaw(req *Request) (*Response, error)
	// Connection describes the connection the call runs on.
	Connection() Connection
}

// Connection is what op code may know about its connection. No secrets.
type Connection struct {
	ID        string
	Label     string
	Connector string
	Config    map[string]string // config values: fence-shaping ones (base URLs) and settings (max_items); never secrets
	// Account is the service account the broker pinned for the connection, as the broker reported
	// it (the manifest's account.acts_as or else its account id: a mailbox address, lower-cased); empty until reported and when canonicalising
	// policy rules offline. A canonicaliser may resolve an alias of the account ("primary") with it; without it the
	// alias is unresolved, never guessed.
	Account string
	// AccountName (chat actors) is the pinned account's name as the identity probe labels it (Mattermost's username),
	// cleaned by the gateway; empty when unknown. Only a watch normaliser gets it, to match mentions by name: it is
	// display text, never an identity check.
	AccountName string
}

// Request is one HTTP request an op wants to send. It is relative to the slot's fence base; the runtime makes it
// absolute and computes the request hash the grant binds.
type Request struct {
	Method       string
	PathTemplate string            // manifest route path, e.g. "/repos/{owner}/{repo}/issues/{number}"
	PathParams   map[string]string // values for the template segments; escaped by the runtime
	Query        url.Values
	// RawQuery is a service's signed query, carried unchanged (SignedQuery): only on a file route marked
	// query: signed, and never together with Query. It is a credential: never log it or put it in an error.
	RawQuery string
	// RawPath is a signed URL's escaped path relative to the file host's prefix, carried byte for byte
	// (SignedPath): only on a query: signed file route, and never together with PathParams.
	RawPath     string
	Header      http.Header // only the connector's allow-listed headers pass; Authorization is refused
	Body        []byte
	ContentType string
	Slot        string // credential slot; "" means "default"
}

// RequestOption configures a Request.
type RequestOption func(*Request)

// Response is a service response as the broker returned it, after the leak scan.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// PageInput is the pagination input every list op accepts (09 Catalog conventions).
type PageInput struct {
	Limit  int    `json:"limit,omitempty"`
	Cursor string `json:"cursor,omitempty"` // opaque, sealed by the gateway; replay elsewhere fails with cursor_invalid
}

// Page is the pagination output every list op returns: the items, the cursor to the rest and what the page says
// about its completeness (PageState).
type Page[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next,omitempty"`
	PageState
}

// PageState is what every page says about its completeness; a list op's output embeds it (kit.Page does, and so does
// a page an op shapes itself: CheckOp refuses an output with a complete flag that doesn't). Complete says the listing
// shows everything the service has: it is false on a last page too (no next) when the op left items out, which
// Omitted then counts, or when the service answered only part of the results or lets no more be read; Incomplete
// then lists every reason that applies (a complete false with no cursor said nothing about why), never only
// the first one met, so a page that withheld items and then met a service limit never reads as one that only
// withheld. Invoke refuses a page whose state contradicts itself (checkPageState).
type PageState struct {
	Complete   bool       `json:"complete"`
	Omitted    int        `json:"omitted,omitempty" doc:"Items of this page the op left out (withheld), so complete is false; absent when it counted none."`
	Incomplete Incomplete `json:"incomplete,omitempty" doc:"Every reason complete is false where a next doesn't say it: withheld (the op left items out; omitted counts them where a count may be shown), service_timeout (the service answered only part of the results; ask again or narrow the query), service_cap (the service lets no more of the results be read; narrow the query). Only withheld alone means every other item is listed." jsonschema:"enum=withheld|service_timeout|service_cap"`
}

// Values of PageState.Incomplete, in the order a list of them keeps.
const (
	IncompleteWithheld       = "withheld"
	IncompleteServiceTimeout = "service_timeout"
	IncompleteServiceCap     = "service_cap"
)

// incompleteOrder is the order an Incomplete list keeps, so equal sets read the same whatever order the op met
// them in; it is also every value a list may hold.
var incompleteOrder = []string{IncompleteWithheld, IncompleteServiceTimeout, IncompleteServiceCap}

// Incomplete is the set of reasons a page is not complete (PageState.Incomplete): each reason once, in
// incompleteOrder. Every reason the op met is listed, so a later one never hides behind an earlier one.
type Incomplete []string

// Add puts reason (an Incomplete value) into the set; one already there is kept once, and "" adds nothing.
func (r *Incomplete) Add(reason string) {
	if reason == "" || slices.Contains(*r, reason) {
		return
	}
	*r = append(*r, reason)
	slices.SortStableFunc(*r, func(a, b string) int { return incompleteRank(a) - incompleteRank(b) })
}

// Has reports whether reason is in the set.
func (r Incomplete) Has(reason string) bool { return slices.Contains(r, reason) }

func incompleteRank(reason string) int {
	if i := slices.Index(incompleteOrder, reason); i >= 0 {
		return i
	}
	return len(incompleteOrder) // not a known value (Invoke refuses it): after the known ones, in the order added
}

// Withhold marks one item the op left out of the page: complete false, counted in Omitted, and withheld among the
// page's Incomplete reasons.
func (s *PageState) Withhold() {
	s.Omitted++
	s.Short(IncompleteWithheld)
}

// WithholdUncounted marks items the op left out without saying how many (a count that would itself tell what the
// policy hides): complete false and withheld among the reasons, Omitted unchanged.
func (s *PageState) WithholdUncounted() { s.Short(IncompleteWithheld) }

// Short marks the page incomplete for reason (an Incomplete value), beside any reason already set.
func (s *PageState) Short(reason string) {
	s.Complete = false
	s.Incomplete.Add(reason)
}

// Rest returns the next of a page whose service says whether more results follow (more) and gives the cursor to
// them: the cursor, with complete false, when kelso can carry it; when the service says there is more but gives no
// cursor, or one longer than MaxServiceCursorLen, "" and the page short (service_cap), never a page that reads as
// whole. Without more it changes nothing.
func (s *PageState) Rest(more bool, cursor string) string {
	if !more {
		return ""
	}
	s.Complete = false
	if cursor == "" || len(cursor) > MaxServiceCursorLen {
		s.Short(IncompleteServiceCap)
		return ""
	}
	return cursor
}

func (s *PageState) pageState() *PageState { return s }

// pageStater is an output that embeds PageState.
type pageStater interface{ pageState() *PageState }

// checkPageState refuses a page whose state contradicts itself, a connector bug a client would read as a whole
// listing or could not explain: complete with a reason or an omitted count, not complete with neither a next nor a
// reason, omitted items without withheld, or a reason that is not an Incomplete value.
func checkPageState(s *PageState, next string) error {
	bad := func(why string) error {
		return &CallError{Code: problem.Internal, Reason: "output page state: " + why}
	}
	for _, r := range s.Incomplete {
		if !slices.Contains(incompleteOrder, r) {
			return bad("incomplete holds " + strconv.Quote(r) + ", not a reason")
		}
	}
	switch {
	case s.Complete && (len(s.Incomplete) > 0 || s.Omitted > 0):
		return bad("complete with a reason or omitted items")
	case !s.Complete && next == "" && len(s.Incomplete) == 0:
		return bad("not complete with neither a next nor a reason")
	case s.Omitted > 0 && !slices.Contains(s.Incomplete, IncompleteWithheld):
		return bad("omitted items without withheld")
	case s.Omitted < 0:
		return bad("a negative omitted count")
	}
	return nil
}

// ErrorClass classifies a service error (09 Catalog conventions).
type ErrorClass string

// Error classes.
const (
	ErrAuthInvalid     ErrorClass = "auth_invalid"
	ErrSourceForbidden ErrorClass = "source_forbidden"
	ErrNotFound        ErrorClass = "not_found"
	ErrRateLimited     ErrorClass = "rate_limited"
	ErrConflict        ErrorClass = "conflict"
	ErrTransient       ErrorClass = "transient"
	ErrInvalidInput    ErrorClass = "invalid_input"
)

// Error is a classified service error. Message is the service's own text, capped and scrubbed by the runtime; it
// never contains request bodies or secrets, and it is for the log only. Reason is what the caller is shown of it:
// connector-fixed text, or a service error code the connector matched against the codes it knows (and values of a
// checked shape, such as Slack's needed scopes), never the service's free text. Empty shows the class alone.
type Error struct {
	Class      ErrorClass
	Status     int
	Message    string
	Reason     string
	RetryAfter int // seconds, 0 if none
	// FromTool is an error that the tool itself answered with (isError), not one of the protocol around it.
	FromTool bool
}

func (e *Error) Error() string { return string(e.Class) + ": " + e.Message }

// Definition is the type-erased description of an op for the catalog.
type Definition struct {
	ID           string
	Version      int
	Title        string
	Summary      string
	InputSchema  json.RawMessage // JSON Schema 2020-12
	OutputSchema json.RawMessage
}

// AnyOp is an Op with its types erased, as the gateway's catalog and op runtime hold it. Op[In, Out] implements it.
type AnyOp interface {
	Definition() Definition
	// Invoke validates input against the input schema, runs the op and returns the projected output.
	Invoke(ctx Ctx, input json.RawMessage) (any, error)
	// Describe renders the summary and canonical targets for the request descriptor without running the op.
	Describe(ctx Ctx, input json.RawMessage) (Described, error)
	// RenderPreview renders the approval preview (writes).
	RenderPreview(ctx Ctx, input json.RawMessage) (Preview, error)
}

// InputCanonicalizer is implemented by every Op: CanonicalInput returns the input with each alias_of field folded
// into its canonical field (re-encoded only when the op has an alias field; otherwise the input comes back as
// given). The gateway calls it before anything hashes, describes, holds or records the input, so one value sent
// under either name is one call (policy, approvals, idempotency, audit).
type InputCanonicalizer interface {
	CanonicalInput(input json.RawMessage) (json.RawMessage, error)
	// InputAliases maps each alias_of input field to the field it names (JSON names); nil when there is none.
	// What reads canonical inputs by a field's other name (a watch subject's field, for attribution) uses it.
	InputAliases() map[string]string
}

// Described is what Describe returns for the request descriptor.
type Described struct {
	Summary string
	Targets map[string][]string
	Args    map[string]any // validated input, sensitive fields redacted
}

// Connector is one connector's Go side: its ops. The manifest is embedded in api/manifests.
type Connector struct {
	ID    string
	Major int
	Ops   []AnyOp
	// Watches are the connector's watch kinds (watch.go), equal to the manifest's watches section.
	Watches []WatchKind
	// Trust, when set, looks up whether an author may push to the container of the item it wrote (10 Source trust:
	// trusted collaborators). Nil: the connector reports no permissions.
	Trust *AuthorTrust
}

// AuthorTrust is how the gateway learns an author's permission on the container of an item (a repository): it runs
// ReadOp, a read op of the connector, as its own audited read for the caller of the op whose output it screens (or,
// at watch intake, for the watch source). A caller's read is decided by policy as the caller's read of ReadOp; every
// read is checked by the broker against that op, like a declared read. It isn't listed in manifest reads, since read
// ops declare none.
type AuthorTrust struct {
	ReadOp string
	// Input is ReadOp's input for author in container ("owner/name"); false when either can't be named.
	Input func(container, author string) (any, bool)
	// Push reports whether ReadOp's projected output grants push or higher; anything else, malformed included, is
	// false.
	Push func(out json.RawMessage) bool
}
