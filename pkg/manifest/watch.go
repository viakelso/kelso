package manifest

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

// This file is a public contract (docs/design/36-contracts.md): the watch kinds of a manifest
// (09 Watch specs, 23 Poll specs). The broker executes only these declarative specs; it runs no connector code.

// WatchSpec is one watch kind: how the broker polls for changes of one kind on one connection.
type WatchSpec struct {
	// Op is the read op ("gitlab.issue.list@1") whose route, projection and field map the kind reuses; the broker's
	// route check and the ceiling treat each poll as a call of that op. It must be a read op of this manifest.
	Op string `json:"op"`
	// Request is the poll's request template, filled from the canonical arguments ({args.name}) and the cursor
	// ({cursor.since}, {cursor.token}, {cursor.offset}). It must match a route of Op and lie inside the fence.
	Request PollRequest `json:"request"`
	// Cursor says how the broker keeps its place.
	Cursor PollCursor `json:"cursor"`
	// Item points at each item's id and version, relative to an item.
	Item PollItem `json:"item"`
	// Pages bounds and drives pagination.
	Pages PollPages `json:"pages"`
	// Cadence bounds the poll interval; the gateway sets each source's cadence within it, never above the cap.
	Cadence PollCadence `json:"cadence"`
	// Events are the event types the normaliser may emit, each with its latency class and an optional tighter cap.
	Events map[string]EventClass `json:"events"`
	// IDVariants are the words that tell apart two events of one version of an item in the event's id
	// (kit.Event.Variant), each with where every event with it shows it: an event type of Events, or
	// IDVariantChanges. The gateway drops an event with any other variant, so an id tells a receiver nothing its
	// event doesn't.
	IDVariants map[string]string `json:"id_variants,omitempty"`
	// Deletions says whether the kind reports deletions; deletions it doesn't report are never invented.
	Deletions bool `json:"deletions,omitempty"`
	// RequestsPerPoll is the expected number of requests per poll, for the budget check (default 1).
	RequestsPerPoll int `json:"requests_per_poll,omitempty"`
	// RateGroup is the rate group polls draw from; empty means the connection's default group.
	RateGroup string `json:"rate_group,omitempty"`
	// Hints are response headers that set the next poll time (Retry-After and X-RateLimit-* always count):
	// ["X-Poll-Interval"].
	Hints []string `json:"hints,omitempty"`
	// Stream names a Stream of this manifest that delivers this kind in near real time; the poll is then the
	// reconcile poll, at the stream's reconcile_s while it works and at the cap while it doesn't.
	Stream string `json:"stream,omitempty"`
	// StreamMatch (Slack real-time DMs) matches the stream's messages to this kind's sources in place of
	// the stream's own targets: an account-wide kind (every direct conversation of the account) names no target
	// the stream's targets point at (a channel). Only with Stream.
	StreamMatch *WatchStreamMatch `json:"stream_match,omitempty"`
	// Each makes the poll a fan-out: one listing of containers, then Request once per
	// listed container (PollEach, each.go).
	Each *PollEach `json:"each,omitempty"`
	// Variants are alternative poll requests for sources whose canonical arguments differ
	// in shape: a kind whose arguments are optional or chosen from a fixed set (a project, or the account's
	// involvement) can't put a clause into a request only when an argument is present, since a template fills
	// values, never clauses. Each variant names the exact set of arguments it serves (When); the request of a
	// source is the first variant whose When matches its arguments, else Request when the source's argument names
	// are exactly those Request's {args.*} placeholders use. Arguments that match nothing fill no request
	// (pollspec.ErrTemplate), so the broker refuses the source instead of polling a broader request. Every
	// variant's request has Request's method, slot and base and uses the same {cursor.*} placeholders; only
	// its path, query and body differ, and every request is fixed text from the manifest.
	Variants []PollVariant `json:"variants,omitempty"`
	// Subject says how an app addresses the kind's item in this connector's ops: the op
	// input fields that name it and where each value comes from, and the grammar of subject.id (subject.go).
	Subject *WatchSubject `json:"subject,omitempty"`
}

// IDVariantChanges is the value of an id variant the event names in its changes, thin events included.
const IDVariantChanges = "changes"

// IDVariantShown reports whether variant, the event's, is one w declares and an event of typ with these changes shows
// it. An event without a variant is always fine.
func (w WatchSpec) IDVariantShown(variant, typ string, changes []string) bool {
	if variant == "" {
		return true
	}
	where, ok := w.IDVariants[variant]
	return ok && (where == typ || where == IDVariantChanges && slices.Contains(changes, variant))
}

// VersionShown reports whether an event of w about the item id shows its version: as the item's version (ShownVersion),
// or because the version is the item's id (mail), which every event names.
func (w WatchSpec) VersionShown(version, id string) bool {
	return version == id || ShownVersion(w.Item.VersionOrder, version) != ""
}

// WatchStreamMatch is how a stream's message is matched to a source of one watch kind (WatchSpec.StreamMatch).
type WatchStreamMatch struct {
	// Targets replace the stream's targets for this kind's sources: JSON pointers into a message by target name,
	// every one matched to the source's canonical argument of that name.
	Targets map[string]string `json:"targets"`
	// Account, when set, is a JSON pointer to an object in a message that names the account it was delivered for
	// (Slack: /payload/authorizations/0, the installation an event is visible to): read with the manifest's
	// account id pointers, as the identity probe reads its answer, it must be the source's connection's pinned
	// account. An account-wide kind then gets only its own account's messages from a stream that carries several
	// accounts' (the connections of one Slack app share its socket).
	Account string `json:"account,omitempty"`
	// Where, when set, passes on only the messages whose value at Pointer is one of Types (Slack: a direct
	// conversation's channel_type, im or mpim); the others are no change for this kind.
	Where *StreamEvents `json:"where,omitempty"`
	// KeepCadence keeps the kind's polls at their cadence while the stream works, instead of relaxing them to the
	// stream's reconcile_s: the stream may not carry the kind's messages at all (a setting of the service app the
	// broker can't see), and the poll is then all the kind has.
	KeepCadence bool `json:"keep_cadence,omitempty"`
}

// PollVariant is one alternative poll request of a watch kind (WatchSpec.Variants).
type PollVariant struct {
	// When names every canonical argument a source of this variant has, and nothing else: each maps to the
	// argument's value as text (a string as it is, an integer in decimal, a boolean as true or false) or to
	// VariantAny, any scalar value. A source with an argument When doesn't name, or without one it names, doesn't
	// match.
	When map[string]string `json:"when"`
	// Request is the variant's poll request; its {args.*} placeholders name only arguments in When.
	Request PollRequest `json:"request"`
}

// VariantAny is the When value that matches any scalar value of the argument.
const VariantAny = "*"

// ArgNames returns the argument names a request template's {args.*} placeholders use, sorted and without repeats.
func (r PollRequest) ArgNames() []string {
	var out []string
	add := func(s string) {
		for _, m := range watchArgRE.FindAllStringSubmatch(s, -1) {
			if !slices.Contains(out, m[1]) {
				out = append(out, m[1])
			}
		}
	}
	add(r.Path)
	for _, v := range r.Query {
		add(v)
	}
	add(string(r.Body))
	slices.Sort(out)
	return out
}

// watchArgRE matches an {args.<name>} placeholder.
var watchArgRE = regexp.MustCompile(`\{args\.([A-Za-z0-9_]+)\}`)

// PollRequest is a poll's request template.
type PollRequest struct {
	Method string            `json:"method,omitempty"`
	Path   string            `json:"path,omitempty"` // a route template of Op, with {args.*} and {cursor.*} placeholders
	Query  map[string]string `json:"query,omitempty"`
	// Body is a JSON template for POST reads (a GraphQL query fixed in the manifest), with the same placeholders
	// as JSON string values.
	Body json.RawMessage `json:"body,omitempty"`
	Slot string          `json:"slot,omitempty"` // default "default"
	// Base is the fence base Path is relative to, as Route.Base; it must equal the matched route's.
	Base string `json:"base,omitempty"`
	// Verb (ADR-0060, additive) makes the poll a read verb of the broker's mail transport that Op declares, in
	// place of Method and Path: Query then holds the verb's arguments (pkg/mailwire PollArgs).
	Verb string `json:"verb,omitempty"`
}

// PollCursor is a watch kind's cursor.
type PollCursor struct {
	// Kind is CursorSince, CursorToken, CursorOffset, CursorETag or CursorStream. A CursorStream kind is read from its
	// Stream alone, for changes no poll can list: it is never polled, and its Request only names the read it stands
	// for (the op's route, which the ceiling and the lint check).
	Kind string `json:"kind"`
	// From is a JSON pointer to where the next value comes from: the newest item's timestamp for since
	// ("/*/updated_at", "*" over the items), the response's next token for token, the last update id for offset.
	// Empty for etag (the validator is the ETag or Last-Modified header).
	From string `json:"from,omitempty"`
	// OverlapS re-reads this many seconds before the newest timestamp seen (since); the seen-set absorbs the overlap.
	OverlapS int `json:"overlap_s,omitempty"`
	// Expired lists the statuses that mean an expired token (token): the broker restarts and reports a gap.
	Expired []int `json:"expired,omitempty"`
	// Render is how {cursor.since} is sent (since): RenderAbsolute (the default) sends the
	// newest value seen less the overlap, in the value's own form; RenderRelativeMinutes sends "-<N>m", N the whole
	// minutes from that instant to the poll, rounded up (at least 1), for services that read absolute times in an
	// account time zone the broker doesn't know. Relative rendering needs timestamp values and a StartS.
	// RenderUnix (for chat services) sends decimal unix seconds: a first poll with StartS sends the
	// poll's time less StartS with six fraction digits, later polls the newest value less the overlap; its values
	// must be decimals. RenderUnixMs (for services that count in milliseconds) takes integer unix
	// milliseconds (JSON numbers or decimal strings without a fraction): compared as integers, the overlap
	// subtracted as overlap_s × 1000, and a first poll with StartS sending the poll's time less StartS in
	// milliseconds; any other value is refused.
	Render string `json:"render,omitempty"`
	// StartS is how far back a source's first poll reads, in seconds (since): its
	// {cursor.since} is the poll's time less StartS (RFC 3339 in UTC, or "-<N>m" when relative) instead of empty.
	// 0 leaves the first poll without a since value (a full listing within the page limit).
	StartS int `json:"start_s,omitempty"`
	// Order is the order of a since listing by the cursor's field (since): OrderAscending (the
	// default, oldest first) or OrderDescending (newest first, for services without an ascending time-filtered
	// listing). A descending poll reads pages until it reads a value below the floor, the committed value less the
	// overlap; it is complete then or when the listing ends, and a gap when it stops at pages.max (or a full batch)
	// first, reported once per cursor value. Its items below the floor aren't delivered again. Descending needs
	// From to point into Item.List ("<list>/*/<field>"), so each item carries its value.
	Order string `json:"order,omitempty"`
	// Exclusive declares that the service's since filter is exclusive ("updated after" the value sent) instead of
	// inclusive ("at or after", the default) (since). The broker's requests that must read the
	// items at a value again (the tight re-poll, keyset pages within a poll) then step back a second instead of
	// sending the value itself.
	Exclusive bool `json:"exclusive,omitempty"`
	// Start (token cursors only) is how a source without a token gets its first one, for services
	// whose change feed needs a starting point (a mailbox's history id): the broker sends Start.Request when the
	// source has no token (new, or after an expired one, which also marks the batch gap), takes the token at
	// Start.From, and emits no events from that response. Without Start, a missing token omits its query parameter
	// and the poll itself is the fresh listing.
	Start *PollStart `json:"start,omitempty"`
	// Floor (since cursors only, with from inside item.list) declares a listing that may
	// return items below the value it was asked from (a chat thread's parent, listed first whatever the filter):
	// such an item is neither delivered nor counted for the cursor. The lower bound is the poll's first since
	// value (the committed value less the overlap, or now less start_s on a first poll).
	Floor bool `json:"floor,omitempty"`
}

// PollStart is a token cursor's start request. Request must be a route of the kind's op, like the poll request.
type PollStart struct {
	Request PollRequest `json:"request"`
	From    string      `json:"from"` // JSON pointer to the first token in the response
}

// Since listing orders (PollCursor.Order).
const (
	OrderAscending  = "ascending"
	OrderDescending = "descending"
)

// Since renderings (PollCursor.Render).
const (
	RenderAbsolute        = "absolute"
	RenderRelativeMinutes = "relative_minutes"
	RenderUnix            = "unix"
	RenderUnixMs          = "unix_ms"
)

// Cursor kinds (23 Poll specs).
const (
	CursorSince  = "since"
	CursorToken  = "token"
	CursorOffset = "offset"
	CursorETag   = "etag"
	CursorStream = "stream"
)

// PollItem locates items and their identity (ItemIDs reads both). Its ID must equal the reused op's Identity.ID,
// and the kind's noun is the op's Identity.Type, so a polled item and the same item read through the op share one
// item reference.
type PollItem struct {
	List    string `json:"list,omitempty"` // JSON pointer to the array of items in a page; "" is the page itself
	ID      string `json:"id"`             // JSON pointer to the item id, relative to an item; = the op's Identity.ID
	Version string `json:"version"`        // JSON pointer to the item version (the change detector)
	// VersionOrder says how two versions of one item compare (VersionTime, VersionNumber, VersionEquality,
	// VersionFixed): what an app may conclude from the subject.version of the kind's events.
	VersionOrder string `json:"version_order"`
	Deleted      string `json:"deleted,omitempty"`
	// Order points at a JSON array of the items' keys, in the listing's order, for services that
	// list items as the members of an object ({"order": [ids], "posts": {id: post}}): List then names that object,
	// and the items are the members the array names, in its order; a key without a member is skipped, as is a
	// member no key names. A "*" over List in Cursor.From reads the same items. ItemIDsOf reads ids the same way.
	Order string `json:"order,omitempty"`
	// Scope (chat actors, an account-wide search) points at the item's container, relative to an item, for a
	// listing across containers whose ids are unique only within one (a search's matches: a message's ts within its
	// channel, "/channel/id"): the seen-set qualifies each id by it, as a fan-out qualifies by its container. It
	// stands for the op identity's scope argument, which such a listing has none of. Not with each (the fan-out
	// qualifies already).
	Scope string `json:"scope,omitempty"`
}

// PollPages drives pagination.
type PollPages struct {
	Style string `json:"style"` // PagesNone, PagesLinkHeader, PagesCursor, PagesOffset
	Max   int    `json:"max"`   // pages per poll, at most 64 (pkg/watchwire.MaxPages)
	Next  string `json:"next,omitempty"`
	Param string `json:"param,omitempty"`
}

// Pagination styles.
const (
	PagesNone       = "none"
	PagesLinkHeader = "link-header"
	PagesCursor     = "cursor" // Next points at the next-page token in the response, sent as Param
	PagesOffset     = "offset" // Param is the offset parameter
)

// PollCadence bounds a kind's poll interval in seconds: MinS ≤ DefaultS ≤ MaxS.
type PollCadence struct {
	MinS     int `json:"min_s"`
	DefaultS int `json:"default_s"`
	MaxS     int `json:"max_s"`
}

// EventClass is an event type's latency class in a manifest, with an optional tighter cap in seconds. In the
// manifest it is written either as the class alone ("activity") or as {class, cap_s}; it encodes as the object.
type EventClass struct {
	Class string `json:"class"`
	CapS  int    `json:"cap_s,omitempty"`
}

var errEventClass = errors.New("manifest: an event class is a class name or {class, cap_s}")

// UnmarshalJSON accepts "class" or {"class": …, "cap_s": …} and refuses anything else, unknown fields included.
func (e *EventClass) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	if len(b) > 0 && b[0] == '"' {
		var s string
		if err := json.Unmarshal(b, &s); err != nil {
			return errEventClass
		}
		*e = EventClass{Class: s}
		return nil
	}
	type plain EventClass
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p plain
	if err := dec.Decode(&p); err != nil {
		return errEventClass
	}
	*e = EventClass(p)
	return nil
}
