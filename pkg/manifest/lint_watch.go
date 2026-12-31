package manifest

import (
	"encoding/json"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/latency"
	"viakelso.com/kelso/pkg/mailwire"
)

// Lint of the watches section, the stream fields and the rate group
// fields (09 Watch specs): every watch kind's request matches a route of its op and sits inside the fence, and the op
// is a read.

var watchPlaceholderRE = regexp.MustCompile(`\{[^{}]*\}`)

// idVariantRE is a word of WatchSpec.IDVariants: also a change name (an event's changes), and never a "#".
var idVariantRE = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)

// shapeOf replaces every {placeholder} with {} so a watch request's path ({args.project}) compares with its op's
// route template ({project}).
func shapeOf(tpl string) string { return watchPlaceholderRE.ReplaceAllString(tpl, "{}") }

func (l *linter) watches() {
	m := l.m
	streams := map[string]Stream{}
	for i, s := range m.Streams {
		streams[s.Kind] = s
		l.stream(fmt.Sprintf("streams[%d]", i), s)
		l.streamSlot(fmt.Sprintf("streams[%d]", i), s)
	}
	for name, g := range m.RateGroups {
		p := "rate_groups." + name
		if g.PollShare < 0 || g.PollShare > 1 {
			l.add(p+".poll_share", "rate_group_poll_share", "poll_share is in (0, 1]")
		}
		if g.SourcesAtCap < 0 {
			l.add(p+".sources_at_cap", "rate_group_sources_at_cap", "sources_at_cap must not be negative")
		}
		// A socket-mode stream makes the connections of one service app share its rate groups' buckets
		// (ceiling.Groups.Share); a ceiling_rate group would then run at the ceiling of whichever connection last
		// drew on the shared bucket, so one owner's raised ceiling would raise the app's budget for all of them.
		if g.CeilingRate && slices.ContainsFunc(m.Streams, func(s Stream) bool { return s.Mechanism == StreamSocketMode }) {
			l.add(p+".ceiling_rate", "rate_group_ceiling_rate_shared",
				"ceiling_rate is per connection; a socket-mode stream shares the group's budget between connections")
		}
	}
	ops := map[string]Op{}
	for _, op := range m.Ops {
		ops[OpRef(op)] = op
	}
	used := map[string]bool{}
	for _, name := range slices.Sorted(maps.Keys(m.Watches)) {
		w := m.Watches[name]
		p := "watches." + name
		if !brokerlocal.ValidWatchKind(name) || !strings.HasPrefix(name, m.ID+".") {
			l.add(p, "watch_kind_invalid", "watch kinds are <connector>.<noun>.<change> and start with %q", m.ID)
		}
		op, ok := ops[w.Op]
		switch {
		case !ok:
			l.add(p+".op", "watch_op_unknown", "op %q is not an op of this manifest (id@version)", w.Op)
		case op.Kind != KindRead:
			l.add(p+".op", "watch_op_not_read", "a watch kind reuses a read op")
		default:
			l.watchRequest(p+".request", w.Request, op)
			l.watchEach(p, w, op, ops)
			l.watchVariants(p+".variants", w, op)
			if w.Cursor.Start != nil {
				l.watchRequest(p+".cursor.start.request", w.Cursor.Start.Request, op)
			}
			switch {
			case op.Identity == nil:
				l.add(p+".op", "watch_op_identity", "a watch kind's read op declares its item identity")
			case op.Identity.TypeAt != "":
				l.add(p+".op", "watch_op_identity", "a watch kind's read op has items of one type (no type_at)")
			case op.Identity.ID != w.Item.ID:
				l.add(p+".item.id", "watch_item_id", "item.id must equal the op's identity id %q", op.Identity.ID)
			case op.Identity.Type != ItemType(name):
				l.add(p, "watch_item_type", "the kind's noun must be the op's item type %q", op.Identity.Type)
			case op.Identity.VersionOrder != "" && op.Identity.VersionOrder != w.Item.VersionOrder:
				l.add(p+".item.version_order", "watch_item_version_order", "the op's versions compare by %q", op.Identity.VersionOrder)
			case op.Identity.Scope != "" && w.Item.Scope == "" && !requestUses(w.Request, "{args."+op.Identity.Scope+"}"):
				l.add(p+".request", "watch_item_scope", "the identity's scope %q is an argument of the kind, or item.scope reads it from each item", op.Identity.Scope)
			}
		}
		if sc := w.Item.Scope; sc != "" && (!validPointer(sc) || w.Each != nil) {
			l.add(p+".item.scope", "watch_item_scope", "item.scope is a JSON pointer into an item, and a fan-out has none (it qualifies by its container)")
		}
		l.watchCursor(p+".cursor", w)
		if w.Item.ID == "" || !validPointer(w.Item.ID) || w.Item.Version == "" || !validPointer(w.Item.Version) ||
			!validPointer(w.Item.List) || !validPointer(w.Item.Deleted) {
			l.add(p+".item", "watch_item", "item id and version are JSON pointers; list and deleted are optional pointers")
		}
		if !slices.Contains(VersionOrders, w.Item.VersionOrder) {
			l.add(p+".item.version_order", "watch_item_version_order", "version_order is one of %s", strings.Join(VersionOrders, ", "))
		}
		if o := w.Item.Order; o != "" && (!validPointer(o) || w.Item.List == "" || o == w.Item.List ||
			strings.HasPrefix(o, w.Item.List+"/") || strings.HasPrefix(w.Item.List, o+"/")) {
			l.add(p+".item.order", "watch_item_order",
				"order points at an array of keys beside item.list, the object of items (neither inside the other)")
		}
		l.watchPages(p+".pages", w.Pages, requestUses(w.Request, "{cursor.page}"))
		if c := w.Cadence; c.MinS < 1 || c.MinS > c.DefaultS || c.DefaultS > c.MaxS {
			l.add(p+".cadence", "watch_cadence", "1 <= min_s <= default_s <= max_s")
		}
		// Headroom under the caps: the gateway clamps a source's max_s
		// to latency.PollInterval of its cap, so max_s above the loosest cap's is never used, and a min_s above the
		// tightest cap's can't meet it.
		if tight, loose, ok := kindCaps(w); ok {
			if hi := latency.PollInterval(w.RequestsPerPoll, loose); time.Duration(w.Cadence.MaxS)*time.Second > hi {
				l.add(p+".cadence.max_s", "watch_cadence_cap", "max_s must leave the poll (0.5 s a request) and the 5 s "+
					"margin under the kind's loosest cap, %v: at most %d", loose, int(hi/time.Second))
			}
			if lo := latency.PollInterval(w.RequestsPerPoll, tight); time.Duration(w.Cadence.MinS)*time.Second > lo {
				l.add(p+".cadence.min_s", "watch_cadence_cap", "min_s must leave the poll (0.5 s a request) and the 5 s "+
					"margin under the kind's tightest cap, %v: at most %d", tight, int(lo/time.Second))
			}
		}
		l.watchEvents(p+".events", w)
		for _, word := range slices.Sorted(maps.Keys(w.IDVariants)) {
			_, isType := w.Events[w.IDVariants[word]]
			if !idVariantRE.MatchString(word) || !isType && w.IDVariants[word] != IDVariantChanges {
				l.add(p+".id_variants."+word, "watch_id_variant",
					"an id variant is a fixed word (a-z and _), shown by one of the kind's event types or by %q", IDVariantChanges)
			}
		}
		if w.RequestsPerPoll < 0 || w.RequestsPerPoll > 64 {
			l.add(p+".requests_per_poll", "watch_requests_per_poll", "requests_per_poll is 1..64 (0: the default 1)")
		}
		if w.RateGroup != "" {
			if _, ok := m.RateGroups[w.RateGroup]; !ok {
				l.add(p+".rate_group", "watch_rate_group_unknown", "rate group %q is not declared", w.RateGroup)
			}
			used[w.RateGroup] = true
		}
		if fg := FirstRateGroup(w); fg != "" {
			if _, ok := m.RateGroups[fg]; ok {
				used[fg] = true
			}
		}
		for _, h := range w.Hints {
			if !headerTokenRE.MatchString(h) {
				l.add(p+".hints", "watch_hint_invalid", "hints are header names")
				continue
			}
			switch k, prefix := HintKindOf(h); k {
			case HintLimit:
				l.add(p+".hints", "watch_hint_invalid", "%s is a window's size, which sets no poll time", h)
			case HintRemaining, HintReset:
				if !hasHint(w.Hints, prefix, k) {
					l.add(p+".hints", "watch_hint_unpaired", "%s needs its pair (…-Remaining with …-Reset)", h)
				}
			}
		}
		if w.Stream != "" {
			st, ok := streams[w.Stream]
			if !ok {
				l.add(p+".stream", "watch_stream_unknown", "stream %q is not declared", w.Stream)
			}
			// A socket-mode socket is shared by every connection of its app on the broker and carries all of
			// their installations' events: a kind on it names the account each message is for, so a connection
			// gets only what the service delivered for its own account (fails closed at the broker otherwise).
			if ok && st.Mechanism == StreamSocketMode && (w.StreamMatch == nil || w.StreamMatch.Account == "") {
				l.add(p+".stream_match", "watch_stream_match", "a kind on a socket-mode stream needs stream_match.account")
			}
		}
		l.streamMatch(p+".stream_match", w)
	}
	for _, name := range slices.Sorted(maps.Keys(used)) {
		g := m.RateGroups[name]
		p := "rate_groups." + name
		if g.Assumption == "" || g.SourcesAtCap < 1 {
			l.add(p, "rate_group_watch_budget", "a rate group watches draw from states its assumption and sources_at_cap")
			continue
		}
		if !SourcesAtCapFits(m, name) {
			l.add(p+".sources_at_cap", "rate_group_over_budget",
				"sources_at_cap sources at their caps need more than the group's poll share")
		}
	}
}

// maxVariantArgs bounds the arguments a variant names; maxVariantValue the length of a value it names.
const (
	maxVariantArgs  = 8
	maxVariantValue = 128
)

// cursorPlaceholderRE matches a {cursor.<name>} placeholder.
var cursorPlaceholderRE = regexp.MustCompile(`\{cursor\.[a-z]+\}`)

// cursorPlaceholders returns the {cursor.*} placeholders a request uses, sorted and without repeats.
func cursorPlaceholders(r PollRequest) []string {
	all := cursorPlaceholderRE.FindAllString(r.Path+"\x00"+strings.Join(slices.Sorted(maps.Values(r.Query)), "\x00")+"\x00"+string(r.Body), -1)
	slices.Sort(all)
	return slices.Compact(all)
}

// watchVariants checks a kind's request variants (WatchSpec.Variants): each names a non-empty, fixed set of
// arguments with fixed values, differs from the kind's request only in path, query and body (method, slot and base
// equal, the same cursor placeholders), fills only from the arguments it names and uses every argument it names
// with VariantAny (an argument whose value the request doesn't carry would be read past: a project the watch names,
// polled as every project), and is a route of the op like the kind's request. A fixed-value name may go unused: its
// value is the variant's fixed text. Two variants never name the same arguments with the same values. A kind with a
// cursor start request has no variants: the start request would read for every shape alike.
func (l *linter) watchVariants(p string, w WatchSpec, op Op) {
	if len(w.Variants) > 0 && w.Cursor.Start != nil {
		l.add(p, "watch_variant_start", "a kind with a cursor start request has no variants (its start request can't vary with them)")
	}
	seen := map[string]bool{}
	cur := cursorPlaceholders(w.Request)
	for i, v := range w.Variants {
		pv := fmt.Sprintf("%s[%d]", p, i)
		ok := len(v.When) > 0 && len(v.When) <= maxVariantArgs
		for k, val := range v.When {
			if !argNameRE.MatchString(k) || val == "" || len(val) > maxVariantValue || strings.ContainsAny(val, "{}") ||
				strings.IndexFunc(val, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
				ok = false
			}
		}
		if !ok {
			l.add(pv+".when", "watch_variant_when",
				"when names 1..%d arguments, each with a value (1..%d characters, no braces or controls) or %q",
				maxVariantArgs, maxVariantValue, VariantAny)
		}
		r := v.Request
		if r.Method != w.Request.Method || r.Slot != w.Request.Slot || r.Base != w.Request.Base {
			l.add(pv+".request", "watch_variant_request", "a variant's request has the kind's request method, slot and base")
		}
		l.watchRequest(pv+".request", r, op)
		used := r.ArgNames()
		for _, a := range used {
			if _, named := v.When[a]; !named {
				l.add(pv+".request", "watch_variant_args", "the request fills {args.%s}, which when doesn't name", a)
			}
		}
		for _, a := range slices.Sorted(maps.Keys(v.When)) {
			if v.When[a] == VariantAny && !slices.Contains(used, a) {
				l.add(pv+".request", "watch_variant_args", "when takes any %s, which the request doesn't fill ({args.%s})", a, a)
			}
		}
		if !slices.Equal(cursorPlaceholders(r), cur) {
			l.add(pv+".request", "watch_variant_cursor", "a variant's request uses the kind's request's cursor placeholders")
		}
		if op.Identity != nil && op.Identity.Scope != "" && !requestUses(r, "{args."+op.Identity.Scope+"}") {
			l.add(pv+".request", "watch_item_scope", "the identity's scope %q is an argument of the kind", op.Identity.Scope)
		}
		key, _ := json.Marshal(v.When) // map keys encode sorted
		if seen[string(key)] {
			l.add(pv+".when", "watch_variant_duplicate", "another variant names the same arguments and values")
		}
		seen[string(key)] = true
	}
}

// requestUses reports whether a poll request template uses a placeholder.
func requestUses(r PollRequest, ph string) bool {
	if strings.Contains(r.Path, ph) || strings.Contains(string(r.Body), ph) {
		return true
	}
	for _, v := range r.Query {
		if strings.Contains(v, ph) {
			return true
		}
	}
	return false
}

func (l *linter) watchRequest(p string, r PollRequest, op Op) {
	if r.Verb != "" {
		l.watchVerbRequest(p, r, op)
		return
	}
	if !slices.Contains([]string{"GET", "HEAD", "POST"}, r.Method) {
		l.add(p+".method", "watch_request_method", "a poll is GET, HEAD or a read_post POST")
	}
	slot := r.Slot
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	shape := shapeOf(r.Path)
	match := slices.ContainsFunc(op.Routes, func(rt Route) bool {
		return rt.Method == r.Method && slotOf(rt) == slot && rt.Base == r.Base && shapeOf(rt.Path) == shape
	})
	if !match {
		l.add(p+".path", "watch_request_route", "the request must be a route of its op (method, slot, base and path)")
	}
	// A poll on a route with pinned GraphQL documents sends one of them (documents.go), so the broker's pin holds
	// for polls as for calls.
	for _, rt := range op.Routes {
		if rt.Method == r.Method && slotOf(rt) == slot && shapeOf(rt.Path) == shape && len(rt.Documents) > 0 &&
			CheckDocument(rt, "application/json", "", "", pollBodyShape(r.Body)) != nil {
			l.add(p+".body", "watch_request_document", "the poll body's query is one of its route's documents")
		}
	}
	for k, v := range r.Query {
		if k == "" || strings.ContainsAny(k, "&=#") || strings.ContainsAny(v, "&#") {
			l.add(p+".query", "watch_request_query", "query keys and values are single parameters")
		}
	}
	for _, ph := range watchPlaceholderRE.FindAllString(r.Path+strings.Join(slices.Collect(maps.Values(r.Query)), ""), -1) {
		in := strings.Trim(ph, "{}")
		if !strings.HasPrefix(in, "args.") && !strings.HasPrefix(in, "cursor.") {
			l.add(p, "watch_request_placeholder", "placeholders are {args.<name>} or {cursor.<name>}")
		}
	}
	if len(r.Body) > 0 {
		var body any
		if err := json.Unmarshal(r.Body, &body); err != nil {
			l.add(p+".body", "watch_request_body", "a body template is one JSON value")
		} else if graphQLPlaceholder(body, "", 0) {
			l.add(p+".body", "watch_request_body",
				"no placeholder inside a GraphQL document (\"query\"): pass arguments and cursor values as variables")
		}
	}
}

// bodyPlaceholderRE matches the placeholders of a body template (pkg/pollspec fills them).
var bodyPlaceholderRE = regexp.MustCompile(`\{(?:args\.[A-Za-z0-9_]+|cursor\.[a-z]+)\}`)

// graphQLPlaceholder reports whether a placeholder appears in a string under a "query" key: a value spliced into a
// GraphQL document could change it, whatever its JSON escaping.
func graphQLPlaceholder(v any, key string, depth int) bool {
	if depth > 32 {
		return true
	}
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			if graphQLPlaceholder(x, k, depth+1) {
				return true
			}
		}
	case []any:
		for _, x := range t {
			if graphQLPlaceholder(x, key, depth+1) {
				return true
			}
		}
	case string:
		return key == "query" && bodyPlaceholderRE.MatchString(t)
	}
	return false
}

func (l *linter) watchCursor(p string, w WatchSpec) {
	c := w.Cursor
	switch c.Kind {
	case CursorSince, CursorToken, CursorOffset:
		if c.From == "" || !validPointer(strings.ReplaceAll(c.From, "*", "0")) {
			l.add(p+".from", "watch_cursor_from", "%s cursors name where the next value comes from", c.Kind)
		}
	case CursorETag:
	case CursorStream:
		if w.Stream == "" {
			l.add(p, "watch_cursor_stream", "a stream cursor needs the kind's stream")
		}
		if w.StreamMatch != nil && w.StreamMatch.KeepCadence {
			l.add(p, "watch_cursor_stream", "a stream cursor's kind is never polled: it has no cadence to keep")
		}
	default:
		l.add(p+".kind", "watch_cursor_kind", "cursor kinds are since, token, offset, etag and stream")
	}
	if c.OverlapS < 0 || (c.OverlapS > 0 && c.Kind != CursorSince) {
		l.add(p+".overlap_s", "watch_cursor_overlap", "overlap_s is for since cursors")
	}
	if len(c.Expired) > 0 && c.Kind != CursorToken {
		l.add(p+".expired", "watch_cursor_expired", "expired statuses are for token cursors")
	}
	switch c.Render {
	case "", RenderAbsolute, RenderUnix, RenderUnixMs:
	case RenderRelativeMinutes:
		if c.StartS <= 0 {
			l.add(p+".start_s", "watch_cursor_render", "a relative since rendering needs start_s")
		}
	default:
		l.add(p+".render", "watch_cursor_render", "since renderings are absolute, relative_minutes, unix and unix_ms")
	}
	if c.Render != "" && c.Kind != CursorSince {
		l.add(p+".render", "watch_cursor_render", "render is for since cursors")
	}
	if c.StartS < 0 || c.StartS > 30*86400 || (c.StartS > 0 && c.Kind != CursorSince) {
		l.add(p+".start_s", "watch_cursor_start", "start_s is for since cursors, at most 30 days")
	}
	switch c.Order {
	case "", OrderAscending:
	case OrderDescending:
		before, after, star := strings.Cut(c.From, "/*")
		if !star || before != w.Item.List || (after != "" && !strings.HasPrefix(after, "/")) {
			l.add(p+".from", "watch_cursor_order", "a descending listing needs from inside item.list (<list>/*/<field>)")
		}
	default:
		l.add(p+".order", "watch_cursor_order", "since listing orders are ascending and descending")
	}
	if c.Kind == CursorSince && c.Order != OrderDescending && !requestUses(w.Request, "{cursor.since}") {
		// An ascending since listing the request doesn't filter lists the items below the cursor again on every
		// poll; once the seen-set is pruned to the cursor they would be delivered again.
		l.add(p, "watch_cursor_since", "an ascending since cursor needs {cursor.since} in the request")
	}
	if c.Order != "" && c.Kind != CursorSince {
		l.add(p+".order", "watch_cursor_order", "order is for since cursors")
	}
	if c.Exclusive && c.Kind != CursorSince {
		l.add(p+".exclusive", "watch_cursor_exclusive", "exclusive is for since cursors")
	}
	if st := c.Start; st != nil {
		if c.Kind != CursorToken {
			l.add(p+".start", "watch_cursor_start", "a start request is for token cursors")
		}
		if st.From == "" || !validPointer(st.From) {
			l.add(p+".start.from", "watch_cursor_start", "start.from is a JSON pointer to the first token")
		}
		if requestUses(st.Request, "{cursor.") {
			l.add(p+".start.request", "watch_cursor_start", "a start request has no cursor to fill")
		}
	}
}

// watchPages checks the pagination. inTemplate is whether the request has {cursor.page}, which takes the page
// token in place of pages.param (a GraphQL body's "after").
func (l *linter) watchPages(p string, pg PollPages, inTemplate bool) {
	switch pg.Style {
	case PagesNone, PagesLinkHeader:
	case PagesCursor:
		if pg.Next == "" || !validPointer(pg.Next) || (pg.Param == "" && !inTemplate) {
			l.add(p, "watch_pages_cursor", "cursor pagination needs next (a JSON pointer) and param or {cursor.page} in the request")
		}
	case PagesOffset:
		if pg.Param == "" {
			l.add(p, "watch_pages_offset", "offset pagination needs param")
		}
	default:
		l.add(p+".style", "watch_pages_style", "pages are none, link-header, cursor or offset")
	}
	if pg.Max < 1 || pg.Max > 64 {
		l.add(p+".max", "watch_pages_max", "max is 1..64")
	}
}

func (l *linter) watchEvents(p string, w WatchSpec) {
	if len(w.Events) == 0 {
		l.add(p, "watch_events_missing", "a watch kind names the event types it may emit")
	}
	for _, t := range slices.Sorted(maps.Keys(w.Events)) {
		ec := w.Events[t]
		if ec.CapS < 0 {
			l.add(p+"."+t, "watch_event_class", "cap_s must not be negative")
			continue
		}
		if _, err := latency.Effective(t, latency.Class(ec.Class), uint32(ec.CapS)); err != nil { //nolint:gosec // checked >= 0
			l.add(p+"."+t, "watch_event_class", "%v", err)
		}
		if strings.HasSuffix(t, ".deleted") && !w.Deletions {
			l.add(p+"."+t, "watch_event_deletion", "a kind that doesn't report deletions can't emit %s", t)
		}
	}
}

func (l *linter) stream(p string, s Stream) {
	if s.Mechanism == "" {
		// A stream entry with a kind and a slot only is valid; it feeds no watch kind.
		if s.Connect != nil || s.ReconcileS != 0 || s.TimeoutS != 0 || len(s.Targets) > 0 || s.Ack != "" || s.Resume != "" ||
			s.Events != nil {
			l.add(p+".mechanism", "stream_mechanism", "a stream with watch fields names its mechanism")
		}
		return
	}
	if !slices.Contains([]string{StreamWebSocket, StreamSocketMode, StreamLongPoll}, s.Mechanism) {
		l.add(p+".mechanism", "stream_mechanism", "mechanisms are websocket, socket_mode and long_poll")
	}
	if s.Connect == nil || !slices.Contains([]string{"GET", "POST"}, s.Connect.Method) || !strings.HasPrefix(s.Connect.Path, "/") ||
		!validPointer(s.Connect.URLPointer) {
		l.add(p+".connect", "stream_connect", "a stream needs its connect request (GET or POST, a path, an optional url_pointer)")
	} else {
		l.routeInFence(p+".connect.path", slotOr(s.Slot), s.Connect.Path)
	}
	switch s.Mechanism {
	case StreamLongPoll:
		if s.TimeoutS < 1 || s.TimeoutS > 60 {
			l.add(p+".timeout_s", "stream_timeout", "a long-poll holds 1..60 s")
		}
	default:
		if s.ReconcileS < 30 || s.ReconcileS > 3600 {
			l.add(p+".reconcile_s", "stream_reconcile", "a socket stream's reconcile poll runs every 30..3600 s")
		}
		if len(s.Targets) == 0 {
			l.add(p+".targets", "stream_targets", "a socket stream names where a message's target is, so the broker can filter")
		}
	}
	for name, ptr := range s.Targets {
		if !validIdent(name) || ptr == "" || !validPointer(ptr) {
			l.add(p+".targets."+name, "stream_targets", "targets map identifiers to JSON pointers")
		}
	}
	if !validPointer(s.Ack) || !validPointer(s.Resume) {
		l.add(p, "stream_pointer", "ack and resume are JSON pointers")
	}
	if !validEventFilter(s.Events) {
		l.add(p+".events", "stream_events", "an event filter names a JSON pointer and distinct, non-empty event types")
	}
}

// validEventFilter reports whether an event filter (nil: none) names a JSON pointer and distinct, non-empty types.
func validEventFilter(e *StreamEvents) bool {
	return e == nil || e.Pointer != "" && validPointer(e.Pointer) && len(e.Types) > 0 && !slices.Contains(e.Types, "") &&
		len(slices.Compact(slices.Sorted(slices.Values(e.Types)))) == len(e.Types)
}

// OwnStream reports whether a stream mechanism's stream is one connection's own, carrying only its account's
// messages (the broker opens one per connection): websocket and long_poll. A kind without arguments may match their
// messages without targets. Socket mode is not one (an app's one socket is shared by its connections), and neither
// is a mechanism this allow-list doesn't name, so a mechanism added later fails closed until it is listed.
func OwnStream(mechanism string) bool {
	switch mechanism {
	case StreamWebSocket, StreamLongPoll:
		return true
	}
	return false
}

// streamMatch checks a kind's own stream match (WatchSpec.StreamMatch): only with a stream, with targets that map
// identifiers to JSON pointers and a valid filter.
func (l *linter) streamMatch(p string, w WatchSpec) {
	sm := w.StreamMatch
	if sm == nil {
		return
	}
	if w.Stream == "" {
		l.add(p, "watch_stream_match", "a stream match needs the kind's stream")
	}
	// A match without targets passes the stream's messages (those its filter and account match pass) to every
	// source of the kind on the connection, which has no arguments: an account-wide kind on a stream of the
	// connection's own (a Mattermost WebSocket). Only the mechanisms whose stream is one connection's own
	// (OwnStream) allow it: a shared socket-mode socket carries other connections' messages, so there a kind
	// names targets as well as the account, and a mechanism added later is refused until it is known to be per
	// connection (fails closed).
	if len(sm.Targets) == 0 {
		st, _ := streamOf(l.m, w.Stream)
		args := w.Request.ArgNames()
		if w.Each != nil {
			args = slices.DeleteFunc(args, func(a string) bool { return a == w.Each.Arg })
		}
		if !OwnStream(st.Mechanism) || len(args) > 0 {
			l.add(p+".targets", "watch_stream_match", "a stream match names the targets a source is matched by, "+
				"unless the stream is the connection's own and the kind takes no arguments")
		}
	}
	for name, ptr := range sm.Targets {
		if !validIdent(name) || ptr == "" || !validPointer(ptr) {
			l.add(p+".targets."+name, "watch_stream_match", "targets map identifiers to JSON pointers")
		}
	}
	if !validEventFilter(sm.Where) {
		l.add(p+".where", "watch_stream_match", "a filter names a JSON pointer and distinct, non-empty values")
	}
	if sm.Account != "" && (!validPointer(sm.Account) || l.m.Account == nil || len(l.m.Account.ID) == 0) {
		l.add(p+".account", "watch_stream_match", "an account match is a JSON pointer, read with the manifest's account id pointers")
	}
}

// streamSlot checks that a stream's own credential slot authenticates the stream alone: a socket-mode
// stream's slot holds an app-level token, which names no account, so the broker can't compare it with the pin
// (06 App-level tokens). An op route, a watch poll, a file host or the identity probe in that slot would send that
// unpinned token for something other than the stream. A socket-mode stream needs a slot of its own; a stream in the
// default slot uses the connection's pinned credential and is not checked here.
func (l *linter) streamSlot(p string, s Stream) {
	slot := slotOr(s.Slot)
	if slot == brokerlocal.SlotDefault {
		if s.Mechanism == StreamSocketMode {
			l.add(p+".slot", LintStreamSlotShared, "a socket-mode stream's app-level token needs a slot of its own")
		}
		return
	}
	shared := func(what string) {
		l.add(p+".slot", LintStreamSlotShared, "stream slot %q is also used by %s", slot, what)
	}
	for _, o := range l.m.Ops {
		for _, r := range o.Routes {
			if slotOr(r.Slot) == slot {
				shared("op " + o.ID)
			}
		}
	}
	for _, name := range slices.Sorted(maps.Keys(l.m.Watches)) {
		if slotOr(l.m.Watches[name].Request.Slot) == slot {
			shared("watch " + name)
		}
	}
	if f := l.m.Files; f != nil {
		for _, h := range f.Hosts {
			if h.SlotOf() == slot {
				shared("a file host")
			}
		}
	}
	if a := l.m.Account; a != nil {
		probes := []Probe{a.Probe}
		if a.Alt != nil {
			probes = append(probes, a.Alt.Probe)
		}
		for _, pr := range probes {
			for _, base := range l.m.Fence[slot] {
				if pr.URL != "" && strings.HasPrefix(pr.URL, base) {
					shared("the identity probe")
				}
			}
		}
	}
}

// LintStreamSlotShared is the lint code of a stream slot that something other than the stream uses.
const LintStreamSlotShared = "stream_slot_shared"

func slotOr(s string) string {
	if s == "" {
		return brokerlocal.SlotDefault
	}
	return s
}

// KindCap returns a watch kind's tightest cap: the smallest effective cap of the event types it may emit. A
// source's cap is the smallest cap of the event types its watches ask for, so this is the worst case of the kind.
func KindCap(w WatchSpec) (time.Duration, bool) {
	var caps []time.Duration
	for t, ec := range w.Events {
		if ec.CapS < 0 {
			return 0, false
		}
		c, err := latency.Effective(t, latency.Class(ec.Class), uint32(ec.CapS)) //nolint:gosec // checked >= 0
		if err != nil {
			return 0, false
		}
		caps = append(caps, c)
	}
	if len(caps) == 0 {
		return 0, false
	}
	return latency.SourceCap(caps), true
}

// kindCaps returns the tightest and the loosest effective cap of the event types a watch kind may emit.
func kindCaps(w WatchSpec) (tight, loose time.Duration, ok bool) {
	for t, ec := range w.Events {
		if ec.CapS < 0 {
			return 0, 0, false
		}
		c, err := latency.Effective(t, latency.Class(ec.Class), uint32(ec.CapS)) //nolint:gosec // checked >= 0
		if err != nil {
			return 0, 0, false
		}
		if !ok || c < tight {
			tight = c
		}
		if !ok || c > loose {
			loose = c
		}
		ok = true
	}
	return tight, loose, ok
}

// GroupPollRate is the requests a second a source of watch kind w, polled as the scheduler polls an idle source
// (latency.SourcePollRate over its requests_per_poll), takes from rate group group: its share of the poll's requests
// (GroupRequests) at the same interval. A kind whose recency request has a group of its own takes 1 request a poll
// from that group and the rest from its own.
func GroupPollRate(w WatchSpec, group string, capDur, maxS time.Duration) float64 {
	n := GroupRequests(w, group)
	if n == 0 {
		return 0
	}
	rpp := max(w.RequestsPerPoll, 1)
	return latency.SourcePollRate(rpp, capDur, maxS) * float64(n) / float64(rpp)
}

// SourcesAtCapFits checks a rate group's sources_at_cap against its poll budget (23 Cadence, budgets and backoff):
// sources_at_cap sources of the group's most demanding watch kind, each polled as the scheduler polls an idle source
// at the kind's cap (every cap − 5 s less 0.5 s a request, and never slower than its max_s: latency.SourcePollRate),
// must need at most poll_share × rps requests per second. A kind counts with the requests it charges to the group
// (GroupPollRate): a fan-out's recency request in its own group counts there, not in the kind's. The gateway's admission uses the same arithmetic per
// source.
func SourcesAtCapFits(m Manifest, group string) bool {
	g, ok := m.RateGroups[group]
	if !ok || !(g.RPS > 0) {
		return false
	}
	share := g.PollShare
	if share == 0 {
		share = DefaultPollShare
	}
	worst := 0.0
	for _, w := range m.Watches {
		if GroupRequests(w, group) == 0 {
			continue
		}
		c, ok := KindCap(w)
		if !ok {
			return false
		}
		worst = max(worst, GroupPollRate(w, group, c, time.Duration(w.Cadence.MaxS)*time.Second))
	}
	return float64(g.SourcesAtCap)*worst <= share*g.RPS
}

// pollBodyShape is a poll body template with its variables dropped (placeholders fill only variables), for
// CheckDocument.
func pollBodyShape(b json.RawMessage) []byte {
	var m map[string]json.RawMessage
	if json.Unmarshal(b, &m) != nil {
		return b
	}
	delete(m, "variables")
	out, err := json.Marshal(m)
	if err != nil {
		return b
	}
	return out
}

// hasHint reports whether hints has the other half of a counted hint pair of prefix: the reset of a remaining, the
// remaining of a reset.
func hasHint(hints []string, prefix string, k HintKind) bool {
	want := HintReset
	if k == HintReset {
		want = HintRemaining
	}
	for _, h := range hints {
		if hk, hp := HintKindOf(h); hk == want && strings.EqualFold(hp, prefix) {
			return true
		}
	}
	return false
}

// streamOf is the manifest's stream of kind name.
func streamOf(m Manifest, name string) (Stream, bool) {
	for _, st := range m.Streams {
		if st.Kind == name {
			return st, true
		}
	}
	return Stream{}, false
}

// watchVerbRequest checks a mail poll (PollRequest.Verb): a read verb its op declares on the slot, no HTTP fields,
// and query keys that are mail poll arguments with {args.*} and {cursor.*} placeholders only.
func (l *linter) watchVerbRequest(p string, r PollRequest, op Op) {
	rt, ok := OpVerb(op, r.Verb)
	slot := r.Slot
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	if !ok || !mailwire.IsRead(r.Verb) || slotOf(rt) != slot {
		l.add(p+".verb", "watch_request_route", "a mail poll is a read verb its op declares on the slot")
	}
	if r.Method != "" || r.Path != "" || len(r.Body) > 0 || r.Base != "" {
		l.add(p, "watch_request_route", "a mail poll has a verb and a query, no method, path, body or base")
	}
	for k, v := range r.Query {
		if !mailwire.PollArg(k) {
			l.add(p+".query", "watch_request_query", "a mail poll's query keys are folder and since")
		}
		for _, ph := range watchPlaceholderRE.FindAllString(v, -1) {
			in := strings.Trim(ph, "{}")
			if !strings.HasPrefix(in, "args.") && !strings.HasPrefix(in, "cursor.") {
				l.add(p, "watch_request_placeholder", "placeholders are {args.<name>} or {cursor.<name>}")
			}
		}
	}
}
