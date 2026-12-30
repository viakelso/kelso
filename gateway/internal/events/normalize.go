package events

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/attribution"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/eventref"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// This file turns a batch's raw pages into events (23 Normalisation) and holds the shape checks every untrusted
// input of the intake and the watch API passes: canonical arguments, the event body, and the wrapping that lets an
// event's item go through the read op's field map exactly as one item of a call result does.

// Bounds of what normalisation accepts. Pages are already bounded by pkg/watchwire; these bound what a connector's
// normaliser may make of them.
const (
	// MaxEventsPerBatch is the most events one batch may yield; a batch beyond it is rejected (malformed).
	MaxEventsPerBatch = 10000
	// MaxChanges is the most changed-field names an event keeps.
	MaxChanges = 32
	// MaxArgDepth bounds the nesting of watch arguments.
	MaxArgDepth = 8
)

// ErrMalformed marks a batch the kind can't normalise: the gateway answers a rejected ack (reason malformed), so
// the broker skips it with a gap instead of re-sending it forever.
var ErrMalformed = errors.New("events: malformed batch")

// changeName is a changed field's name: a name, never a value.
var changeName = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,64}$`)

// normalized is one event a normaliser produced, checked, with its stable id and item reference.
type normalized struct {
	ev  kit.Event
	id  string // evt_…
	ref string // itm_…
	// version is the item version as events show it (manifest.ShownVersion); the id hashes ev's own. It is "" only for a
	// version that is the item's id (manifest.WatchSpec.VersionShown).
	version string
	// mark is the id's variant when the event shows it in its changes ("" when its type does, or without one): a thin
	// event keeps it there, so the id tells nothing its event doesn't.
	mark string
}

// normalizePages runs the kind's normaliser over every page, in order, and keeps the events that pass the shape
// checks: a type the kind declares, the kind's item type, an item id and version that make a stable id, a version and
// a variant the event shows, an item that is JSON. Events that fail, and items the normaliser calls unusable, are dropped
// and counted, never guessed at (the intake reports a gap for them); repeated ids (one version of one item
// seen twice in a batch, the overlap of a since cursor) are kept once. A normaliser that fails or panics, or more
// than MaxEventsPerBatch events, make the batch malformed. args are the source's canonical arguments, passed on
// every page (kit.RawPage.Args). streamed are the indices of the pages pushed over a stream (WatchBatch.
// streamed_pages): those pages get kit.RawPage.Streamed; an index out of range is ignored.
func normalizePages(ctx context.Context, k *Kind, con kit.Connection, args map[string]any, pages [][]byte, streamed []uint32) (out []normalized, dropped int, err error) {
	kc := &noCallCtx{Context: ctx, conn: con}
	pushed := make([]bool, len(pages))
	for _, i := range streamed {
		if uint64(i) < uint64(len(pages)) {
			pushed[i] = true
		}
	}
	seen := map[string]bool{}
	for i, page := range pages {
		evs, err := safeNormalize(kc, k.Impl, kit.RawPage{Status: 200, Body: page, Args: maps.Clone(args), Streamed: pushed[i]})
		if err != nil {
			return nil, 0, err
		}
		for _, ev := range evs {
			n, ok := checkEvent(k, con.ID, ev)
			if !ok {
				dropped++
				continue
			}
			if seen[n.id] {
				continue
			}
			seen[n.id] = true
			out = append(out, n)
			if len(out) > MaxEventsPerBatch {
				return nil, 0, fmt.Errorf("%w: more than %d events", ErrMalformed, MaxEventsPerBatch)
			}
		}
	}
	return out, dropped, nil
}

// safeNormalize calls connector code on untrusted bytes: an error or a panic is a malformed batch.
func safeNormalize(ctx kit.Ctx, k kit.WatchKind, page kit.RawPage) (evs []kit.Event, err error) {
	defer func() {
		if v := recover(); v != nil {
			evs, err = nil, fmt.Errorf("%w: normaliser panicked (%T)", ErrMalformed, v)
		}
	}()
	evs, err = k.Normalize(ctx, page)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrMalformed, errClass(err))
	}
	return evs, nil
}

// errClass names a connector error without its message (which may quote service content).
func errClass(err error) string {
	var ke *kit.Error
	if errors.As(err, &ke) {
		return string(ke.Class)
	}
	return "normalise"
}

// checkEvent checks one event against its kind and derives its id and item reference.
func checkEvent(k *Kind, con string, ev kit.Event) (normalized, bool) {
	if ev.Unusable {
		return normalized{}, false
	}
	if _, ok := k.Spec.Events[ev.Type]; !ok || ev.Subject.Type != k.Item {
		return normalized{}, false
	}
	if len(ev.Item) > 0 && !json.Valid(ev.Item) {
		return normalized{}, false
	}
	if len(ev.Item) == 0 && !ev.Deleted {
		return normalized{}, false
	}
	it := eventref.Item{Connection: con, Type: ev.Subject.Type, ID: ev.Subject.ID, Version: ev.EventVersion()}
	id, err := eventref.EventID(it)
	if err != nil {
		return normalized{}, false
	}
	ref, err := eventref.ItemRef(it)
	if err != nil {
		return normalized{}, false
	}
	var ch []string
	for _, c := range ev.Changes {
		if changeName.MatchString(c) && len(ch) < MaxChanges {
			ch = append(ch, c)
		}
	}
	ev.Changes = ch
	if !k.Spec.VersionShown(ev.Version, ev.Subject.ID) || !k.Spec.IDVariantShown(ev.Variant, ev.Type, ch) {
		return normalized{}, false
	}
	n := normalized{ev: ev, id: id, ref: ref, version: manifest.ShownVersion(k.Spec.Item.VersionOrder, ev.Version)}
	if ev.Variant != "" && k.Spec.IDVariants[ev.Variant] == manifest.IDVariantChanges {
		n.mark = ev.Variant
	}
	return n, true
}

// noCallCtx is the kit.Ctx of watch-kind code at the gateway: it knows the connection and can't send anything
// (kit.WatchKind: Normalize must not call the service; Canonicalize gets the same context, so arguments must name
// ids, and names that need a lookup are refused).
type noCallCtx struct {
	context.Context
	conn kit.Connection
}

func (c *noCallCtx) Request(method, pathTemplate string, opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest(method, pathTemplate, opts...)
}
func (c *noCallCtx) Do(req *kit.Request, _ any) error {
	_, err := c.DoRaw(req)
	return err
}
func (c *noCallCtx) DoRaw(*kit.Request) (*kit.Response, error) {
	return nil, kelso.New(problem.TargetUnresolved, "watch arguments must name ids: no lookup runs for a watch")
}
func (c *noCallCtx) Connection() kit.Connection { return c.conn }

// ---------------------------------------------------------------------------------------------------------------
// Canonical arguments
// ---------------------------------------------------------------------------------------------------------------

// canonicalArgs checks a canonicalised argument map and returns it in the two forms the gateway keeps: JSON (the
// watch record, the read op's input for the policy descriptor) and deterministic CBOR (the source record, whose
// SHA-256 is the source key). Values are strings, booleans, integers, lists and maps, nested at most MaxArgDepth
// deep; fractions, nulls and anything else are invalid_input, so equal arguments always encode alike.
func canonicalArgs(args map[string]any) (json.RawMessage, []byte, error) {
	if args == nil {
		args = map[string]any{}
	}
	norm, err := normArg(args, 0)
	if err != nil {
		return nil, nil, kelso.New(problem.InvalidInput, "args: "+err.Error())
	}
	js, err := json.Marshal(norm)
	if err != nil {
		return nil, nil, kelso.New(problem.InvalidInput, "args")
	}
	cb, err := brokerlocal.Marshal(norm)
	if err != nil {
		return nil, nil, kelso.New(problem.InvalidInput, "args")
	}
	if len(cb) > brokerlocal.MaxSourceArgsBytes {
		return nil, nil, kelso.New(problem.InvalidInput, "args: too large")
	}
	return js, cb, nil
}

// normArg returns v with numbers as int64, after checking its shape.
func normArg(v any, depth int) (any, error) {
	if depth > MaxArgDepth {
		return nil, errors.New("nested too deep")
	}
	switch t := v.(type) {
	case string, bool:
		return t, nil
	case int:
		return int64(t), nil
	case int64:
		return t, nil
	case int32:
		return int64(t), nil
	case uint32:
		return int64(t), nil
	case float64:
		if t != math.Trunc(t) || math.Abs(t) > 1<<53 {
			return nil, errors.New("numbers must be integers")
		}
		return int64(t), nil
	case json.Number:
		n, err := strconv.ParseInt(t.String(), 10, 64)
		if err != nil {
			return nil, errors.New("numbers must be integers")
		}
		return n, nil
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			n, err := normArg(x, depth+1)
			if err != nil {
				return nil, err
			}
			out[i] = n
		}
		return out, nil
	case []string:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = x
		}
		return out, nil
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if k == "" || len(k) > 64 {
				return nil, errors.New("argument names are 1..64 bytes")
			}
			n, err := normArg(x, depth+1)
			if err != nil {
				return nil, err
			}
			out[k] = n
		}
		return out, nil
	default:
		return nil, fmt.Errorf("unsupported value %T", v)
	}
}

// decodeArgs decodes a JSON object of arguments with numbers kept exact.
func decodeArgs(b []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil || dec.More() {
		return nil, errors.New("events: arguments are not a JSON object")
	}
	if m == nil {
		m = map[string]any{}
	}
	return m, nil
}

// ---------------------------------------------------------------------------------------------------------------
// Items through the read op's field map
// ---------------------------------------------------------------------------------------------------------------

// wrapItem places one item where the read op's output keeps its items (the identity's list pointer), as a
// one-element list, so the op's field map (paths like items[*].title) applies to it exactly as to a call result.
func wrapItem(list string, item json.RawMessage) (json.RawMessage, error) {
	doc := []byte("[" + string(item) + "]")
	if list == "" {
		return doc, nil
	}
	toks, err := pointerTokens(list)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	for _, t := range toks {
		k, err := json.Marshal(t)
		if err != nil {
			return nil, err
		}
		b.WriteByte('{')
		b.Write(k)
		b.WriteByte(':')
	}
	b.Write(doc)
	for range toks {
		b.WriteByte('}')
	}
	return b.Bytes(), nil
}

// unwrapItem returns the item wrapItem placed, after screening: the first element of the list at the pointer. A
// screened document without it (the filter withheld the item as a whole) gives nil.
func unwrapItem(list string, doc json.RawMessage) (json.RawMessage, error) {
	toks, err := pointerTokens(list)
	if err != nil {
		return nil, err
	}
	cur := json.RawMessage(doc)
	for _, t := range toks {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(cur, &m); err != nil {
			return nil, err
		}
		next, ok := m[t]
		if !ok {
			return nil, nil
		}
		cur = next
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(cur, &arr); err != nil {
		return nil, err
	}
	if len(arr) == 0 {
		return nil, nil
	}
	return arr[0], nil
}

// pointerTokens splits a JSON pointer (RFC 6901) into its unescaped tokens; "" has none.
func pointerTokens(p string) ([]string, error) {
	if p == "" {
		return nil, nil
	}
	if !strings.HasPrefix(p, "/") || !utf8.ValidString(p) {
		return nil, errors.New("events: not a JSON pointer")
	}
	toks := strings.Split(p[1:], "/")
	for i, t := range toks {
		toks[i] = strings.ReplaceAll(strings.ReplaceAll(t, "~1", "/"), "~0", "~")
	}
	return toks, nil
}

// ---------------------------------------------------------------------------------------------------------------
// The event body (api/schemas/event.v1.json, service_event)
// ---------------------------------------------------------------------------------------------------------------

// Body is a service event as a subscription delivers it.
//
// The subject carries the item type, the item key and the item reference; its URL and title, and the actor's id
// and name, are service content outside the read op's field map and are left out (the item, screened, carries
// them where the op shows them). The actor is only marked untrusted: trust rules belong to the content controls.
type Body struct {
	ID        string            `json:"id"`
	Type      string            `json:"type"`
	Source    BodySource        `json:"source"`
	Subject   BodySubject       `json:"subject"`
	Time      string            `json:"time"`
	Seen      string            `json:"seen"`
	Actor     *BodyActor        `json:"actor,omitempty"`
	Item      json.RawMessage   `json:"item,omitempty"`
	Changes   []string          `json:"changes,omitempty"`
	Screening *screen.Screening `json:"screening,omitempty"`
	Taint     core.Taint        `json:"taint"`
}

// BodySource is the event's source part.
type BodySource struct {
	Connection string `json:"connection"`
	Kind       string `json:"kind"`
	Watch      string `json:"watch,omitempty"`
	// As (06 Identity probe) is who the connection acts as, from its identity probe: "person"
	// (a person's token, or one the connector tells apart but hasn't named a bot) or "bot". Absent when the
	// connector doesn't tell people from bots. An app tells a mention or a DM of the person from one of its bot.
	As string `json:"as,omitempty"`
}

// sourceAs is BodySource.As for a resolved connection.
func sourceAs(c core.ConnectionRef) string {
	switch {
	case c.AccountKind == manifest.ActorBot:
		return manifest.ActorBot
	case c.AsPerson:
		return manifest.ActorPerson
	}
	return ""
}

// BodySubject is the event's subject part. Title and URL are service content: they are set only when the same
// text survived the subscriber's screening of the item (see survived), and never in thin events.
type BodySubject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Ref  string `json:"ref,omitempty"`
	// Version is the item version the event is about, as the service gives it, a time in RFC 3339 form; metadata like
	// the event's time, so thin events carry it too. Absent when it is the item's id and doesn't read as a version (manifest.WatchSpec.VersionShown).
	Version string `json:"version,omitempty"`
	URL     string `json:"url,omitempty"`
	Title   string `json:"title,omitempty"`
	// Args are the op input fields that address the item (manifest.WatchSubject), never in thin events.
	Args map[string]any `json:"args,omitempty"`
}

// BodyActor is the event's actor part: the service's id of the author when it survived screening (an id can be an
// email a data rule masks), and whether the workspace's trust rules trust it (false until trust rules exist: 10
// Source trust).
type BodyActor struct {
	ID      string `json:"id,omitempty"`
	Trusted bool   `json:"trusted"`
	// Self says the service names the connection's own account as the actor; Via, that kelso executed a write on the
	// item close to the change for another chain of the subscriber's user (attribution.Pick). Both are given only with
	// ID: an actor id screening left out leaves them out too.
	Self bool             `json:"self"`
	Via  *attribution.Via `json:"via,omitempty"`
}

// surface is the part of an event outside its item that is service content: the subject's title and URL and the
// actor's id, as screening left them.
type surface struct {
	title, url, actor string
}

// survived returns the subject title, URL and actor id of ev that appear unchanged as a string of the screened
// item. They are screened "with the item" this way: a value the field map, a data rule or a detector touched in the
// item (masked, withheld, removed) doesn't match and is left out, as is one the item doesn't carry at all, which
// nothing screened. Fail closed: no top-level copy of content the subscriber's read wouldn't show.
func survived(ev kit.Event, item json.RawMessage) surface {
	if len(item) == 0 {
		return surface{}
	}
	var v any
	if err := json.Unmarshal(item, &v); err != nil {
		return surface{}
	}
	leaves := map[string]bool{}
	var walk func(any, int)
	walk = func(x any, depth int) {
		if depth > 64 {
			return
		}
		switch t := x.(type) {
		case string:
			leaves[t] = true
		case []any:
			for _, e := range t {
				walk(e, depth+1)
			}
		case map[string]any:
			for _, e := range t {
				walk(e, depth+1)
			}
		}
	}
	walk(v, 0)
	keep := func(s string) string {
		if s != "" && leaves[s] {
			return s
		}
		return ""
	}
	out := surface{title: keep(ev.Subject.Title), url: keep(ev.Subject.URL)}
	if ev.Actor != nil {
		out.actor = keep(ev.Actor.ID)
	}
	return out
}

// rfc3339 formats a time for an event (UTC).
func rfc3339(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// eventBody builds a service event; thin leaves out the item, the changes, the actor, the screening and the
// subject's ref, title and URL (subscriptions with content: none: the subject is its type, id and version only).
func eventBody(n normalized, con core.ConnectionRef, kind string, watch core.WatchID, seen time.Time, thin bool,
	item json.RawMessage, sc *screen.Screening, taint core.Taint, sf surface, at eventAttribution) ([]byte, error) {
	t := n.ev.Time
	if t.IsZero() {
		t = seen
	}
	b := Body{ID: n.id, Type: n.ev.Type, Source: BodySource{Connection: string(con.ID), Kind: kind, Watch: string(watch),
		As: sourceAs(con)},
		Subject: BodySubject{Type: n.ev.Subject.Type, ID: n.ev.Subject.ID, Version: n.version},
		Time:    rfc3339(t),
		Seen:    rfc3339(seen), Taint: taint}
	if b.Taint == "" {
		b.Taint = core.TaintNone
	}
	if !thin {
		b.Subject.Ref, b.Subject.Title, b.Subject.URL = n.ref, sf.title, sf.url
		if n.ev.Actor != nil {
			b.Actor = &BodyActor{ID: sf.actor, Trusted: false}
			// self and via are derived from the actor's id: given only when the id itself survived screening, so
			// an actor a data rule masked isn't disclosed as the connection's own account.
			if sf.actor != "" && at.self {
				b.Actor.Self, b.Actor.Via = true, at.via
			}
		}
		b.Subject.Args = at.args
		b.Item, b.Changes, b.Screening = item, n.ev.Changes, sc
	} else if n.mark != "" {
		b.Changes = []string{n.mark}
	}
	return json.Marshal(b)
}
