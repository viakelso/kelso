package kit

import (
	"encoding/json"
	"time"
)

// This file is a public contract (docs/design/36-contracts.md): how a connector declares a watch
// kind (23 Watches, 09 Watch kinds). The poll itself runs at the broker from the manifest's poll spec
// (pkg/manifest.WatchSpec); the connector's Go side only canonicalises a watch's arguments at the gateway and turns
// the raw pages of an accepted batch into events. A watch kind sends no request of its own.

// WatchKind is one watch kind of a connector, registered next to its ops (Connector.Watches).
type WatchKind interface {
	// Spec describes the kind; Kind and Op equal the manifest's watches entry and its read op.
	Spec() WatchSpec
	// Canonicalize validates a watch's arguments and returns their canonical form (names resolved to ids through
	// ctx, lists sorted, defaults filled), so equal watches of one chain root share a source. It must be idempotent.
	// Unresolvable or invalid arguments return *Error with class invalid_input (or not_found).
	Canonicalize(ctx Ctx, args map[string]any) (map[string]any, error)
	// Normalize turns one raw page of a batch (a service response body, as the broker's poll or stream returned
	// it) into events. It must not call the service: ctx carries the connection only, and Ctx.Do fails. Items it
	// can't parse are skipped and counted, never guessed at. Events come back in the service's change order.
	Normalize(ctx Ctx, page RawPage) ([]Event, error)
}

// WatchOpInput is implemented by a watch kind whose canonical arguments are not its read op's input as they stand:
// an argument that only scopes the source (slack's team, which the connection fills in) or a name the op spells
// otherwise. The gateway describes the read op for policy with the input OpInput
// returns (23 Watches: policy sees an ordinary read); a kind without it is described with its canonical arguments.
// OpInput gets the canonical arguments as JSON decodes them (numbers are json.Number) and must not keep them.
type WatchOpInput interface {
	OpInput(args map[string]any) map[string]any
}

// RawPage is one raw page of a watch batch as Normalize receives it.
type RawPage struct {
	Status int
	Header map[string][]string // the response headers the manifest's cursor and pages rules read
	Body   []byte              // capped by watchwire.MaxPageBytes
	// Streamed marks a message pushed over a stream rather than a poll response.
	Streamed bool
	// Args are the source's canonical arguments, as Canonicalize returned them. A poll
	// response need not name its container (a chat history page doesn't name its channel), so a kind whose read op
	// has a scoped identity (manifest.ItemIdentity.Scope) builds its item keys from Args[scope]. The intake always
	// passes them, for polled and streamed pages alike; a kind that needs them refuses a page without them (an
	// error, such as slack.ErrPage), never keying events by what the page itself says.
	Args map[string]any
}

// WatchSpec is a watch kind's description for the catalog and the watch API.
type WatchSpec struct {
	Kind string // "<connector>.<noun>.<verb>", equal to the manifest's watches key
	Op   string // the read op whose output shape the events reuse, "gitlab.issue.list@1"
	// Item is the item type events carry in subject.type and in their ids: the read op's manifest identity type,
	// fully qualified ("gitlab.issue"; pkg/manifest.ItemIdentity). It is the kind without its change.
	Item string
	// Args is the JSON Schema (2020-12) of the watch arguments.
	Args json.RawMessage
	// Events are the event types the kind can emit (api/schemas/latency-classes.json names their classes).
	Events []string
}

// Event is one normalised change, before screening. The gateway derives its id (pkg/eventref.EventID over
// connection, Subject.Type, Subject.ID and EventVersion), screens Item with the read op's field map and fills source,
// screening and taint (api/schemas/event.v1.json).
type Event struct {
	Type    string  // an event type of the kind, "issue.commented"
	Subject Subject // what changed
	// Version is the item's version as the service gives it (updated_at, etag, a history id): equal versions are one
	// event, and the event shows it as subject.version (manifest.ShownVersion). The gateway drops an event whose version
	// wouldn't be shown, with a gap, unless it is Subject.ID. The manifest's item.version_order says how two compare.
	Version string
	// Variant tells apart two events of one version of an item that report different things (an issue's update, and
	// its leaving the account's involvement by the same update). It goes into the event id (EventVersion), so it is one
	// of the fixed words the kind declares (manifest.WatchSpec.IDVariants), never data, and the event shows it: by its
	// type or in Changes. The gateway drops any other, with a gap.
	Variant string
	Time    time.Time // when the service says it changed
	Actor   *Actor    // who changed it, if the service says
	// Item is the changed item in the read op's output shape (one element of its items), screened like a read.
	Item json.RawMessage
	// Changes names the fields that changed, when the service says (no values).
	Changes []string
	// Deleted marks a deletion (the item may be absent).
	Deleted bool
	// Unusable marks an item no event can be made of (UnusableItem); the gateway reads no other field.
	Unusable bool `json:",omitempty"`
}

// UnusableItem is what a normaliser returns for an item of the watch that has no usable id, time, version or shape, or
// that it can't read at all: the change is lost, and the gateway reports a gap for it. An item the watch doesn't ask for
// (another type or target, no change of the kind's) is left out instead: nothing is lost.
func UnusableItem() Event { return Event{Unusable: true} }

// EventVersion is the item version the event's id hashes (pkg/eventref.Item.Version): Version, with "#" and the
// Variant when there is one. The two can't be told apart in the id, so the versions of a kind that sets a Variant
// must not contain "#".
func (e Event) EventVersion() string {
	if e.Variant == "" {
		return e.Version
	}
	return e.Version + "#" + e.Variant
}

// Subject identifies the changed item.
type Subject struct {
	Type  string // item type, fully qualified: the read op's manifest identity type, "gitlab.issue"
	ID    string // the item key: the service's id at the op's identity pointer, scoped by manifest.ItemKey when the identity has a scope
	URL   string // the item's page at the service, if any
	Title string // a short title; it is service content and is screened with the item
}

// Actor is who made a change, as the service names them.
type Actor struct {
	ID   string
	Name string // service content; screened with the item
}
