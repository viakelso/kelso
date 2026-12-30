package pollspec

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/watchwire"
)

// Request is one request of a poll, before the Doer resolves it against the connection's fence: a path relative to
// the slot's first fence base with an encoded query, or an absolute URL (the next page a Link header named), which
// the Doer checks like any other.
type Request struct {
	Method string
	// Verb (ADR-0060) is a mail poll's read verb, in place of Method and Path; Query holds its arguments
	// (pkg/mailwire PollArgs).
	Verb string
	Slot string // the spec's credential slot ("" is the default slot)
	// Base names the prefix of the slot's fence the path is relative to ("" is the first). The Doer resolves it.
	Base   string
	Path   string // escaped path relative to the slot's fence base; empty when URL is set
	Query  string // encoded query, sorted by key
	URL    string // an absolute URL; set only for a link-header continuation
	Header http.Header
	Body   []byte
	// Op, when set, is the read op (id@version) the request is a route of, other than the kind's: a fan-out's
	// recency request (manifest.PollEachFirst). The Doer checks the route and the ceiling against it.
	Op string
	// First marks a fan-out's recency request (manifest.PollEachFirst), which a poll may go without: a Doer that
	// can't charge it to its rate group refuses it, and the poll keeps to its turns.
	First bool
	// Partial marks a fan-out's listing (manifest.PollEach), whose answer the poll can use in part: a Doer may answer
	// one over its size cap with the cap's first bytes and Response.Truncated instead of refusing it, and the poll
	// reads the containers they hold whole and reports a gap.
	Partial bool
}

// Response is what the service answered, after the Doer's checks (size cap, leak scan).
type Response struct {
	Status int
	Header http.Header
	Body   []byte
	// URL is the absolute URL the request went to; a relative Link target resolves against it. Empty refuses
	// relative targets.
	URL string
	// Truncated says Body is the first bytes of a larger answer to a Partial request (at most
	// watchwire.MaxPageBytes): the rest was over the Doer's size cap.
	Truncated bool
}

// Doer sends one request of a poll. An error means the request was refused or failed before an answer (the broker:
// a refusal of verification steps 5–12, or a transport failure); a non-2xx answer is a Response, not an error.
type Doer interface {
	Do(ctx context.Context, r Request) (Response, error)
}

// StatusError is an answer a poll can't use: a status other than 2xx (and 304 for etag cursors). The scheduler
// backs off on 429 and 5xx and reports the source failing on 401 and 403.
type StatusError struct {
	Status int
	Header http.Header
}

func (e *StatusError) Error() string { return "pollspec: service answered " + strconv.Itoa(e.Status) }

// Errors.
var (
	// ErrUnsupported is returned for a spec this executor doesn't run (stream cursors belong to the stream host).
	ErrUnsupported = errors.New("pollspec: cursor kind not run by the poll executor")
	// ErrTooLarge is returned for a page over watchwire.MaxPageBytes.
	ErrTooLarge = errors.New("pollspec: page over the size bound")
	// ErrNotSent is matched (errors.Is) by a Doer's error for a request it refused before sending it (no rate
	// budget, a route or ceiling refusal): such a request is not counted in Result.Requests.
	ErrNotSent = errors.New("pollspec: request refused before it was sent")
)

// Result is one poll's outcome.
type Result struct {
	// Pages are the pages with items the source hasn't delivered, filtered to those items. Empty for an empty poll.
	Pages [][]byte
	// Items are the new item versions in Pages, in order (items without an id are in Unnamed instead). The
	// caller adds them to the seen-set once the batch carrying them is committed. A seeding poll (a new declared
	// descending source without start_s) has no Pages but lists the items it read, which the caller adds to the
	// seen-set as it takes the poll's cursor.
	Items []Item
	// Unnamed is Poll.Unnamed after the poll. It belongs to Cursor: the caller takes and stores both together.
	Unnamed Unnamed
	// Cursor is the next cursor (WatchBatch.cursor_after once encoded).
	Cursor Cursor
	// Gap is set when the poll knows changes were missed: an expired sync token restarted the listing, or a
	// since listing that isn't ascending stopped at the page limit, or items without a usable id were left out
	// (Unnamed.Full).
	Gap bool
	// Requests is the number of requests sent.
	Requests int
	// Status and Header are those of the last answer (the scheduler reads rate hints from them).
	Status int
	Header http.Header
	// Unchanged is set for a 304 answer to a conditional request.
	Unchanged bool
	// Primed is set when the poll took a new source's start and delivered nothing: an etag or token source primed,
	// a declared descending source without start_s seeded, or a start request took the first token. The caller
	// stores Cursor (and Items in the seen-set) as committed at once: a restart that found the empty committed
	// cursor would start the source over and drop what changed in between.
	Primed bool
}

// Empty reports whether the poll found nothing to deliver.
func (r Result) Empty() bool { return len(r.Pages) == 0 && !r.Gap }

// Poll is one poll of a source.
type Poll struct {
	Spec   manifest.WatchSpec
	Args   map[string]any // the source's canonical arguments
	Cursor Cursor         // the cursor after the last batch emitted (committed or not)
	Seen   *Seen          // item versions delivered since the committed cursor, plus those of unacked batches
	// Unnamed is what the source remembers of items the seen-set can't hold, as of Cursor. Digest makes a keyed digest
	// of such an item's content; without it they are delivered at every poll that lists them.
	Unnamed Unnamed
	Digest  func(ctx context.Context, content []byte) ([]byte, error)
	// Base is the fence prefix the spec's request names ("" is the slot's first).
	Base string
	// Start, for a token cursor, is the request that obtains a first token without listing: a source without a
	// token (new, or after its token expired) sends it instead of a full listing, delivers nothing and keeps the
	// token.
	Start *StartRequest
	// Now is the poll's time, for relative rendering (manifest.PollCursor); zero is the system clock.
	Now time.Time
	// Born is when the source was created (the broker records it with the source record): a since cursor without
	// a value starts start_s before it, so a source that delivered nothing yet (an empty cursor) still reads every
	// change since its creation after the broker was down. Zero, or a time after Now: the start is start_s before
	// Now. Zero is also a source stored before the broker recorded creations: it doesn't prime (23 Poll specs), as
	// its first listing may be under way or delivered already.
	Born time.Time

	unnamed   *unnamedPoll // the poll's work on Unnamed; nil without Digest
	container string       // the container a fan-out reads, in the polls it runs itself
}

// ForSpec returns the poll of spec with its base and its start request taken from the manifest (PollRequest.Base,
// PollCursor.Start); the caller fills Args, Cursor, Seen and Now.
func ForSpec(spec manifest.WatchSpec) Poll {
	p := Poll{Spec: spec, Base: spec.Request.Base}
	if st := spec.Cursor.Start; st != nil {
		p.Start = &StartRequest{Request: st.Request, Base: st.Request.Base, From: st.From}
	}
	return p
}

// StartRequest is a token cursor's start request: a route of the spec's op, and a JSON pointer to the token in its answer.
type StartRequest struct {
	Request manifest.PollRequest
	Base    string
	From    string
}

// ErrNoToken is returned when a start request's answer has no token at its pointer.
var ErrNoToken = errors.New("pollspec: start request answered without a token")

// Run runs the poll through d. It doesn't change p.Seen.
func Run(ctx context.Context, d Doer, p Poll) (Result, error) {
	if p.Digest == nil {
		res, err := runSpec(ctx, d, p)
		res.Unnamed = p.Unnamed
		return res, err
	}
	if p.Now.IsZero() {
		p.Now = time.Now()
	}
	p.unnamed = newUnnamedPoll(p)
	res, err := runSpec(ctx, d, p)
	if err != nil {
		res.Unnamed = p.Unnamed
		return res, err
	}
	var gap bool
	res.Unnamed, gap = p.unnamed.settle(p.Now)
	res.Gap = res.Gap || gap
	return res, nil
}

func runSpec(ctx context.Context, d Doer, p Poll) (Result, error) {
	if p.Spec.Cursor.Kind == manifest.CursorStream {
		return Result{}, ErrUnsupported
	}
	spec, err := ForArgs(p.Spec, p.Args)
	if err != nil {
		return Result{}, err
	}
	p.Spec = spec
	if p.Cursor.Kind != p.Spec.Cursor.Kind || p.Cursor.check() != nil {
		return Result{}, ErrCursor
	}
	if p.Seen == nil {
		p.Seen = NewSeen(0)
	}
	if p.Spec.Each != nil {
		return runEach(ctx, d, p) // a fan-out (each.go)
	}
	token := p.Spec.Cursor.Kind == manifest.CursorToken
	if token && p.Start != nil && p.Cursor.Value == "" && p.Cursor.Next == "" {
		return start(ctx, d, p, false)
	}
	res, err := run(ctx, d, p)
	var se *StatusError
	if token && errors.As(err, &se) && expired(p.Spec, se.Status) {
		// The token expired: start again (with the start request, or a fresh listing) and say changes may have
		// been missed.
		p.Cursor = Start(p.Spec)
		p.Cursor.Primed = true // the fresh listing after an expiry is delivered (with the gap), not primed
		if p.unnamed != nil {
			*p.unnamed = *newUnnamedPoll(p) // nothing the failed listing read is delivered
		}
		n := res.Requests
		if p.Start != nil {
			res, err = start(ctx, d, p, true)
		} else {
			res, err = run(ctx, d, p)
			res.Gap = true
		}
		res.Requests += n
	}
	return res, err
}

// start sends a token cursor's start request and keeps the token it answers with; it delivers nothing.
func start(ctx context.Context, d Doer, p Poll, gap bool) (Result, error) {
	f := filler{args: p.Args, cursor: map[string]string{phPage: "", phToken: ""}}
	r := p.Start.Request
	res := Result{Cursor: Start(p.Spec), Gap: gap}
	path, err := f.path(r.Path)
	if err != nil {
		return res, err
	}
	q, err := f.query(r.Query)
	if err != nil {
		return res, err
	}
	body, err := f.body(r.Body)
	if err != nil {
		return res, err
	}
	req := Request{Method: r.Method, Verb: r.Verb, Slot: r.Slot, Base: p.Start.Base, Path: path, Query: q.Encode(),
		Body: body, Header: http.Header{}}
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.Do(ctx, req)
	res.Requests++
	if err != nil {
		return res, err
	}
	res.Status, res.Header = resp.Status, resp.Header
	if resp.Status < 200 || resp.Status > 299 {
		return res, &StatusError{Status: resp.Status, Header: resp.Header}
	}
	doc, err := decodePage(resp.Body)
	if err != nil {
		return res, err
	}
	res.Primed = !gap
	x, ok := at(doc, p.Start.From)
	tok, isText := text(x)
	if !ok || !isText || tok == "" || len(tok) > MaxValueBytes {
		return res, ErrNoToken
	}
	res.Cursor.Value = tok
	return res, nil
}

func expired(spec manifest.WatchSpec, status int) bool {
	if len(spec.Cursor.Expired) == 0 {
		return status == http.StatusGone
	}
	return slices.Contains(spec.Cursor.Expired, status)
}

// cursorValues are the cursor placeholders' values for the requests of one listing at now; a since cursor without
// a value starts start_s before start (startAt).
func cursorValues(spec manifest.WatchSpec, c Cursor, now, start time.Time) (map[string]string, error) {
	m := map[string]string{phPage: ""}
	switch c.Kind {
	case manifest.CursorSince:
		overlap := time.Duration(spec.Cursor.OverlapS) * time.Second
		if c.Full {
			overlap = min(overlap, time.Second)
		}
		if c.Tight {
			overlap = minStep(spec.Cursor)
		}
		v, err := sinceValueAt(spec.Cursor, c.Value, overlap, now, start)
		if err != nil {
			return nil, err
		}
		m[phSince] = v
	case manifest.CursorToken:
		m[phToken] = c.Value
	case manifest.CursorOffset:
		m[phOffset] = c.Value
	}
	return m, nil
}

// sinceValueAt renders {cursor.since} for newest (the cursor's value) at now: start_s back from start for a source
// without a value yet, newest less the overlap otherwise; absolute or "-<N>m" as the cursor's render says.
// startValue is where a since cursor without a value starts: start_s before from (the source's start, startAt), as
// a decimal for a unix render and RFC 3339 UTC otherwise; "" without start_s.
func startValue(c manifest.PollCursor, now time.Time) string {
	if c.StartS <= 0 {
		return ""
	}
	return startValueBack(c, now, c.StartS)
}

// startValueBack is now less back seconds in a since cursor's value form (see startValue).
func startValueBack(c manifest.PollCursor, now time.Time, back int) string {
	from := now.Add(-time.Duration(back) * time.Second)
	if c.Render == manifest.RenderUnixMs {
		return strconv.FormatInt(max(from.UnixMilli(), 0), 10)
	}
	if c.Render == manifest.RenderUnix {
		us := from.UnixMicro()
		return fmt.Sprintf("%d.%06d", us/1e6, us%1e6)
	}
	return from.UTC().Format(time.RFC3339)
}

func sinceValueAt(c manifest.PollCursor, newest string, overlap time.Duration, now, start time.Time) (string, error) {
	relative := c.Render == manifest.RenderRelativeMinutes
	unix := c.Render == manifest.RenderUnix
	if newest == "" {
		if c.StartS <= 0 {
			return "", nil
		}
		if relative {
			return relativeMinutes(start.Add(-time.Duration(c.StartS)*time.Second), now), nil
		}
		return startValue(c, start), nil
	}
	if unix && !isDecimal(newest) {
		return "", fmt.Errorf("%w: a unix since needs decimal values, got %q", ErrTemplate, truncate(newest, 40))
	}
	if c.Render == manifest.RenderUnixMs {
		if !isUint(newest) {
			return "", fmt.Errorf("%w: a unix_ms since needs integer values, got %q", ErrTemplate, truncate(newest, 40))
		}
		return sinceRequestMs(newest, overlap), nil
	}
	if !relative {
		return sinceRequest(newest, overlap), nil
	}
	v := parseSince(newest)
	if v.t.IsZero() {
		return "", fmt.Errorf("%w: a relative since needs timestamps, got %q", ErrTemplate, truncate(newest, 40))
	}
	return relativeMinutes(v.t.Add(-overlap), now), nil
}

// relativeMinutes renders from as "-<N>m" at now: N whole minutes, rounded up so the window never starts late, at
// least 1.
func relativeMinutes(from, now time.Time) string {
	d := now.Sub(from)
	n := max(int64((d+time.Minute-1)/time.Minute), 1)
	return "-" + strconv.FormatInt(n, 10) + "m"
}

// position is where a page of a listing starts: the first page, a page token, an offset or a next-page URL.
type position struct {
	first bool
	token string // cursor pages
	off   int64  // offset pages
	url   string // link-header pages
}

func (pos position) continuation(style string) string {
	switch style {
	case manifest.PagesCursor:
		return pos.token
	case manifest.PagesOffset:
		return strconv.FormatInt(pos.off, 10)
	case manifest.PagesLinkHeader:
		return pos.url
	}
	return ""
}

// startAt is where a since cursor without a value counts start_s back from: the source's creation, else now.
func startAt(p Poll, now time.Time) time.Time {
	if !p.Born.IsZero() && p.Born.Before(now) {
		return p.Born
	}
	return now
}

func run(ctx context.Context, d Doer, p Poll) (Result, error) {
	spec, cur := p.Spec, p.Cursor
	res := Result{Cursor: cur}
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	start := startAt(p, now)
	vals, err := cursorValues(spec, cur, now, start)
	if err != nil {
		return res, err
	}
	f := filler{args: p.Args, cursor: vals}
	lower := floorOf(spec, vals) // a floor listing's lower bound (each.go)
	pos := position{first: true}
	if cur.Next != "" {
		pos.first = false
		switch spec.Pages.Style {
		case manifest.PagesCursor:
			pos.token = cur.Next
		case manifest.PagesOffset:
			n, err := strconv.ParseInt(cur.Next, 10, 64)
			if err != nil || n < 0 {
				return res, ErrCursor
			}
			pos.off = n
		case manifest.PagesLinkHeader:
			pos.url = cur.Next
		default:
			return res, ErrCursor
		}
	}
	maxPages := min(max(spec.Pages.Max, 1), watchwire.MaxPages)
	high := cur.Value
	atPtr, perItem := itemSincePointer(spec)
	// An ascending listing's later pages hold nothing older than its earlier pages. Within a page the order matters
	// only for a listing paged by position (keyset pages ask from a page's newest value): a listing paged by opaque
	// tokens toward newer items may sort each page newest first.
	var prevMax string  // the newest since value of the pages read before this one
	descending := false // a page went below an earlier page: the listing isn't ascending
	// A declared descending listing (newest first) reads until it passes the floor, the committed value less the
	// overlap (rows that become visible late, with a timestamp the last poll already passed, sort below the
	// committed value); its items older than the floor were delivered before (or predate the source) and aren't
	// delivered again.
	declDesc := spec.Cursor.Kind == manifest.CursorSince && spec.Cursor.Order == manifest.OrderDescending
	reached := false
	floor := ""
	committed := "" // the value a declared descending poll reads down to
	// A new declared descending source (no value yet) doesn't replay the listing's history: with start_s it reads
	// down to start_s before its start (startAt) as if that were its committed value (no overlap below it); without start_s it only
	// reads the newest page to seed its cursor, and delivers nothing.
	seedOnly := false
	if declDesc {
		switch {
		case cur.Value != "":
			committed = cur.Value
			if floor = seenFloor(spec, cur.Value); floor == cur.Value {
				floor = ""
			}
		case spec.Cursor.StartS > 0:
			committed = startValue(spec.Cursor, start)
			floor = committed
		default:
			seedOnly = true
		}
	}
	// A new etag source, or a new token source without a start request, primes instead of replaying the listing
	// (23 Poll specs): its first listing yields the validator or the first sync token, and nothing of it is
	// delivered. Its items are returned for the seen-set, as a delivered batch's would be: an etag source's next 200
	// lists them again (a token source's next poll lists only changes). A listing longer than a poll's pages keeps
	// priming until it ends (etag) or the token comes. Only a source created since the broker records creations
	// (Born) primes: an older one may be in the middle of its first listing, or have a service without validators.
	prime := false
	switch spec.Cursor.Kind {
	case manifest.CursorETag:
		// A priming cursor has no validator yet, or continues the listing it primes on: one with a validator and no
		// continuation was stored before the flag existed (a broker that set Born at a source's first load), and
		// its source delivers.
		prime = !cur.Primed && !p.Born.IsZero() && (cur.Value == "" && cur.Modified == "" || cur.Next != "")
	case manifest.CursorToken:
		prime = !cur.Primed && cur.Value == "" && p.Start == nil && !p.Born.IsZero()
	}
	// An ascending since listing paged by position (link-header page numbers, offsets) whose request sends
	// {cursor.since} pages by keyset instead: each next page is the
	// filtered query again from the newest value read (less a second for a declared exclusive filter, so it
	// loses nothing at that value; inPoll absorbs the re-read), never a page number or offset, which shifts when
	// an item on a page already read is updated during the walk. Only a page that doesn't move the newest value
	// (more items at it than a page holds) is followed by the service's next page, and a positional page that
	// meets an item read before with another version marks the poll gap. A poll resumed at a saved page position
	// (stuck) starts positionally.
	// Opaque page tokens (cursor pages) are keyset already and are followed as they are.
	positional := spec.Pages.Style == manifest.PagesLinkHeader || spec.Pages.Style == manifest.PagesOffset
	keyset := spec.Cursor.Kind == manifest.CursorSince && !declDesc && positional &&
		usesPlaceholder(phSince, spec.Request.Path, spec.Request.Query, spec.Request.Body)
	byKey := keyset && cur.Next == "" // the next request is the filtered query (else the next page)
	base := cur.Value                 // the since value the last keyset request was built from
	future := now.Add(MaxFutureSkew)
	inPoll := map[Item]bool{}
	readIDs := map[string]string{} // item id → version read in this poll (a positional walk's shift check)
	total := 0
	next := ""
	for page := 0; ; page++ {
		if page == maxPages {
			next = pos.continuation(spec.Pages.Style)
			break
		}
		bp := pos
		if byKey {
			bp = position{first: true} // the filtered query again; pos keeps the service's next page for Next
		}
		req, err := build(spec, f, bp, cur)
		req.Base = p.Base
		if err != nil {
			return res, err
		}
		resp, err := d.Do(ctx, req)
		res.Requests++
		if err != nil {
			return res, err
		}
		res.Status, res.Header = resp.Status, resp.Header
		if spec.Cursor.Kind == manifest.CursorETag && resp.Status == http.StatusNotModified && page == 0 {
			res.Unchanged = true
			return res, nil
		}
		if resp.Status < 200 || resp.Status > 299 {
			return res, &StatusError{Status: resp.Status, Header: resp.Header}
		}
		if len(resp.Body) > watchwire.MaxPageBytes {
			return res, ErrTooLarge
		}
		if total+len(resp.Body) > watchwire.MaxBatchBytes {
			// The batch is full: this page starts the next poll.
			next = pos.continuation(spec.Pages.Style)
			if next == "" {
				return res, ErrTooLarge
			}
			break
		}
		doc, err := decodePage(resp.Body)
		if err != nil {
			return res, err
		}
		items, ok := pageItems(doc, spec.Item)
		if !ok {
			return res, ErrPage
		}
		keep := make([]bool, len(items))
		kept := 0
		for i, raw := range items {
			it := identify(raw, spec.Item.ID, spec.Item.Version)
			if spec.Item.Scope != "" {
				it.ID = scoped(raw, spec.Item.Scope, it.ID)
			}
			if perItem {
				if x, ok := at(raw, atPtr); ok {
					if v, ok := text(x); ok && len(v) <= MaxSeenIDBytes {
						it.At = v
					}
				}
			}
			if it.ID != "" && spec.Cursor.Kind == manifest.CursorSince && positional {
				// A positional walk that meets an item again with another version: the item moved while the
				// walk went on, so the page positions shifted and an item may have been skipped.
				if v, ok := readIDs[it.ID]; ok && v != it.Version && !byKey {
					res.Gap = true
				}
				readIDs[it.ID] = it.Version
			}
			unnamed := p.unnamed != nil && !it.fits(spec, p.container)
			if !unnamed && it.ID != "" && (p.Seen.Has(it) || inPoll[it]) {
				continue
			}
			if belowFloor(lower, it.At) {
				continue // listed whatever the filter (a thread's parent): not a change since the value asked from
			}
			if floor != "" && olderSince(it.At, floor) {
				continue // a descending listing past the committed window
			}
			if unnamed {
				ok, err := p.unnamed.deliver(ctx, p.container, raw, seedOnly || prime)
				if err != nil {
					return res, err
				}
				if ok {
					keep[i] = true
					kept++
				}
				continue
			}
			if seedOnly || prime {
				// A new source without start_s (or a priming etag source): its history isn't delivered, but the
				// items read go to the seen-set, so the next poll's overlap (or relisting) doesn't deliver them.
				if it.ID != "" && !inPoll[it] {
					inPoll[it] = true
					res.Items = append(res.Items, it)
				}
				continue
			}
			keep[i] = true
			kept++
			if it.ID != "" {
				inPoll[it] = true
				res.Items = append(res.Items, it)
			}
		}
		if kept > 0 {
			body := resp.Body
			if kept < len(items) {
				if spec.Item.Order != "" {
					body, err = filterOrdered(resp.Body, spec.Item, keep)
				} else {
					body, err = filterPage(resp.Body, spec.Item.List, keep)
				}
				if err != nil {
					return res, err
				}
			}
			res.Pages = append(res.Pages, body)
			total += len(body)
		}
		switch spec.Cursor.Kind {
		case manifest.CursorSince:
			pageMax, last := "", ""
			for _, v := range starValuesIn(doc, spec.Cursor.From, spec.Item) {
				if v == "" || len(v) > MaxValueBytes || (spec.Cursor.Render == manifest.RenderUnixMs && !isUint(v)) {
					continue // a unix_ms cursor takes integer milliseconds only, so no other value can wedge it
				}
				if belowFloor(lower, v) {
					continue
				}
				ref := high
				if ref == "" {
					ref = startValue(spec.Cursor, start)
				}
				if !ofForm(v, ref) {
					continue // no request can ask from it
				}
				if (prevMax != "" && compareSince(v, prevMax) < 0) || (positional && last != "" && compareSince(v, last) < 0) {
					descending = true
				}
				if compareSince(v, pageMax) > 0 || !ofForm(pageMax, v) {
					pageMax = v
				}
				last = v
				switch {
				case !declDesc || committed == "":
				case floor != "" && compareSince(v, floor) < 0:
					reached = true // read past the floor: everything from the floor up is read
				case floor == "" && compareSince(v, committed) <= 0:
					reached = true // a value without a time or decimal form: no overlap to read
				}
				if inFuture(spec.Cursor, v, future) {
					continue // a value in the future (a service clock or bug) never moves the cursor
				}
				if compareSince(v, high) > 0 || !ofForm(high, v) {
					high = v // also in place of a value of no form, the first one read
				}
			}
			if compareSince(pageMax, prevMax) > 0 {
				prevMax = pageMax
			}
		case manifest.CursorToken:
			for _, v := range starValuesIn(doc, spec.Cursor.From, spec.Item) {
				if v != "" && len(v) <= MaxValueBytes {
					res.Cursor.Value = v
				}
			}
		case manifest.CursorOffset:
			for _, v := range starValuesIn(doc, spec.Cursor.From, spec.Item) {
				if n, ok := nextOffset(v); ok && compareOffset(n, high) > 0 {
					high = n
				}
			}
		case manifest.CursorETag:
			if page == 0 && pos.first {
				res.Cursor.Value = clip(resp.Header.Get("ETag"))
				res.Cursor.Modified = clip(resp.Header.Get("Last-Modified"))
				res.Cursor.Primed = !prime // later polls deliver, even if the service sends no validator
			}
		}
		more := false
		pos.first = false
		switch spec.Pages.Style {
		case manifest.PagesLinkHeader:
			if u := nextLink(resp.Header, resp.URL); u != "" && len(u) <= 2*MaxValueBytes {
				pos.url, more = u, true
			}
		case manifest.PagesCursor:
			if x, ok := at(doc, spec.Pages.Next); ok {
				if t, ok := text(x); ok && t != "" && len(t) <= 2*MaxValueBytes {
					pos.token, more = t, true
				}
			}
		case manifest.PagesOffset:
			if len(items) > 0 {
				pos.off += int64(len(items))
				more = true
			}
		}
		if !more || reached || seedOnly {
			break
		}
		if keyset {
			if descending {
				next = pos.continuation(spec.Pages.Style) // not ascending after all: the unread pages are a gap
				break
			}
			// Keyset again from the newest value when it moved, or when the page was filled by the overlap's
			// re-reads (the query asked from further back than the newest value); the service's next page only
			// when a query from the newest value itself didn't move it.
			v, err := sinceValueAt(spec.Cursor, high, minStep(spec.Cursor), now, start)
			if err != nil {
				return res, err
			}
			byKey = compareSince(high, base) > 0 || v != f.cursor[phSince]
			if byKey {
				f.cursor[phSince], base, prevMax = v, high, "" // the re-read starts at (or below) the newest value read
			}
		}
	}
	if high == "" && spec.Cursor.Kind == manifest.CursorSince {
		// A source's first poll that found nothing keeps where it started (start_s before its start) as its value:
		// the next poll asks from there, not from its own now less start_s, which would skip what changed in between.
		high = startValue(spec.Cursor, start)
	}
	if declDesc {
		// Complete when the poll read past the floor or the listing ended; a gap when it stopped at the page limit
		// or a full batch first (the unread pages may hold items at or above the floor). The gap is reported once
		// per cursor value: a poll that stops short again without moving the value (more pages of items inside the
		// overlap than a poll reads) doesn't report it again. The cursor is the newest value; the next poll starts
		// at the newest page again.
		if cur.Value == "" && committed != "" {
			// A new source's start: the cursor is at least the start plus the overlap, so the next poll's floor
			// (the value less the overlap) is the start and never reaches the history before it.
			seed := startValueBack(spec.Cursor, start, max(spec.Cursor.StartS-spec.Cursor.OverlapS, 0))
			if compareSince(seed, high) > 0 {
				high = seed
			}
		}
		short := next != "" && committed != "" && !reached
		// this value's gap went out with an earlier poll, and nothing new turned up within reach since (new rows under
		// the same value mean the listing moved under the window, so more may be out of reach again)
		reported := cur.Gapped && high == cur.Value && len(res.Items) == 0
		res.Gap = res.Gap || (short && !reported)
		res.Cursor.Value, res.Cursor.Full, res.Cursor.Tight, res.Cursor.Next = high, false, false, ""
		res.Cursor.Gapped = short
		res.Primed = seedOnly
		return res, nil
	}
	switch spec.Cursor.Kind {
	case manifest.CursorSince:
		// A full poll (pages.max reached) advances to the newest value it read: the listing is ascending, so the
		// next poll, from that value, lists everything it didn't read. A full poll that didn't move the newest
		// value first asks again without overlap (Tight); only a tight poll that didn't move it either is stuck on
		// more items of one timestamp than a poll's pages hold, and continues at its next page.
		still := next != "" && high == cur.Value && cur.Full
		stuck := still && cur.Tight
		switch {
		case next != "" && descending:
			// Not ascending: the unread pages hold older items the next poll (from the newest value) won't list.
			res.Gap = true
		case cur.Next != "":
			// Resumed at a page position an earlier poll saved: the listing may have shifted in between, so this
			// poll can't prove it read every item of that timestamp.
			res.Gap = true
		}
		res.Cursor.Value, res.Cursor.Full, res.Cursor.Tight = high, next != "", still
		res.Cursor.Next = ""
		if stuck {
			res.Cursor.Next = next
		}
	case manifest.CursorOffset:
		res.Cursor.Value, res.Cursor.Next = high, ""
	default:
		res.Cursor.Next = next
		if prime && next == "" && spec.Cursor.Kind == manifest.CursorETag {
			res.Cursor.Primed = true // the listing ended: later polls deliver, even without a validator
		}
	}
	res.Primed = prime || seedOnly
	return res, nil
}

func clip(s string) string {
	if len(s) > MaxValueBytes {
		return ""
	}
	return s
}

// nextOffset is an update id + 1, in decimal; false for anything but a non-negative integer.
func nextOffset(v string) (string, bool) {
	n, ok := new(big.Int).SetString(v, 10)
	if !ok || n.Sign() < 0 || n.BitLen() > 63 {
		return "", false
	}
	return n.Add(n, big.NewInt(1)).String(), true
}

func compareOffset(a, b string) int {
	if b == "" {
		return 1
	}
	x, _ := new(big.Int).SetString(a, 10)
	y, ok := new(big.Int).SetString(b, 10)
	if x == nil || !ok {
		return 0
	}
	return x.Cmp(y)
}

// build returns the request of one page.
func build(spec manifest.WatchSpec, f filler, pos position, cur Cursor) (Request, error) {
	r := spec.Request
	req := Request{Method: r.Method, Verb: r.Verb, Slot: r.Slot, Header: http.Header{}}
	if spec.Cursor.Kind == manifest.CursorETag && pos.first {
		if cur.Value != "" {
			req.Header.Set("If-None-Match", cur.Value)
		}
		if cur.Modified != "" {
			req.Header.Set("If-Modified-Since", cur.Modified)
		}
	}
	if pos.url != "" {
		req.URL = pos.url
		return req, nil
	}
	pageInTemplate := usesPage(r.Path, r.Query, r.Body)
	if pageInTemplate && spec.Pages.Style == manifest.PagesCursor {
		f.cursor[phPage] = pos.token
	}
	path, err := f.path(r.Path)
	if err != nil {
		return Request{}, err
	}
	q, err := f.query(r.Query)
	if err != nil {
		return Request{}, err
	}
	switch {
	case spec.Pages.Style == manifest.PagesCursor && !pageInTemplate && pos.token != "":
		q.Set(spec.Pages.Param, pos.token)
	case spec.Pages.Style == manifest.PagesOffset && pos.off > 0:
		q.Set(spec.Pages.Param, strconv.FormatInt(pos.off, 10))
	}
	body, err := f.body(r.Body)
	if err != nil {
		return Request{}, err
	}
	req.Path, req.Query, req.Body = path, q.Encode(), body
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case req.Verb != "" && (req.Path != "" || req.Method != "" || len(body) > 0):
		return Request{}, fmt.Errorf("%w: a mail verb request has no path, method or body", ErrTemplate)
	case req.Verb == "" && req.Path == "":
		return Request{}, fmt.Errorf("%w: empty path", ErrTemplate)
	}
	return req, nil
}

// CheckArgs reports whether a source's arguments fill the spec's request template (every {args.*} placeholder
// present and a scalar, no empty path segment): the broker refuses a source whose polls could never be built.
func CheckArgs(spec manifest.WatchSpec, args map[string]any) error {
	spec, err := ForArgs(spec, args)
	if err != nil {
		return err
	}
	if spec.Each != nil {
		return checkEachArgs(spec, args)
	}
	c := Start(spec)
	vals, err := cursorValues(spec, c, time.Now(), time.Now())
	if err != nil {
		return err
	}
	_, err = build(spec, filler{args: args, cursor: vals}, position{first: true}, c)
	return err
}

// ForArgs returns spec with the poll request of a source with canonical arguments args (manifest.WatchSpec.Variants):
// the first variant whose When names exactly args' names, each value equal to the argument's text (or
// manifest.VariantAny for any scalar), else the kind's own request when args' names are exactly those its
// {args.*} placeholders use. The returned spec has no variants. A spec without variants is returned as it is.
// Arguments that fit no request are ErrTemplate: the source is refused, never polled with a request that leaves an
// argument out (which would read more than the watch asked for). The same holds for the variant chosen: one that
// doesn't fill every argument its When takes as VariantAny, or a kind with a cursor start request (which can't vary
// with the variant), is ErrTemplate, whatever the manifest's lint said.
func ForArgs(spec manifest.WatchSpec, args map[string]any) (manifest.WatchSpec, error) {
	if len(spec.Variants) == 0 {
		return spec, nil
	}
	if spec.Each != nil {
		// A fan-out's request takes each.arg, which no source argument may name, so a variant chosen by the
		// source's arguments can't tell its requests apart; lint refuses both on one kind (watch_each_variants).
		return manifest.WatchSpec{}, fmt.Errorf("%w: a fan-out kind has no variants", ErrTemplate)
	}
	if spec.Cursor.Start != nil {
		return manifest.WatchSpec{}, fmt.Errorf("%w: a kind with a cursor start request has no variants", ErrTemplate)
	}
	names := slices.Sorted(maps.Keys(args))
	for _, v := range spec.Variants {
		if variantMatches(v.When, args, names) {
			r := v.Request
			if r.Method != spec.Request.Method || r.Slot != spec.Request.Slot || r.Base != spec.Request.Base {
				return manifest.WatchSpec{}, fmt.Errorf("%w: a variant's method, slot or base differs from the kind's", ErrTemplate)
			}
			used := r.ArgNames()
			for n, want := range v.When {
				if want == manifest.VariantAny && !slices.Contains(used, n) {
					return manifest.WatchSpec{}, fmt.Errorf("%w: the variant's request leaves an argument out", ErrTemplate)
				}
			}
			spec.Request, spec.Variants = r, nil
			return spec, nil
		}
	}
	if !slices.Equal(names, spec.Request.ArgNames()) {
		return manifest.WatchSpec{}, fmt.Errorf("%w: the arguments fit no request of the kind", ErrTemplate)
	}
	spec.Variants = nil
	return spec, nil
}

// variantMatches reports whether a variant's When names exactly the arguments (names sorted) with their values.
func variantMatches(when map[string]string, args map[string]any, names []string) bool {
	if len(when) != len(names) {
		return false
	}
	for _, n := range names {
		want, ok := when[n]
		if !ok {
			return false
		}
		if _, list := args[n].([]any); list {
			return false // a variant names single values
		}
		got, ok := scalar(args[n])
		if !ok {
			return false
		}
		if want != manifest.VariantAny && want != got {
			return false
		}
	}
	return true
}

// truncate shortens service text quoted in an error.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// MaxFutureSkew is how far past the poll's time a since value may lie and still move the cursor. A later value (a
// service clock off, or a hostile service) would make every later change look old and skip it.
const MaxFutureSkew = 10 * time.Minute

// itemSincePointer returns the pointer of a since cursor's value within one item, when the spec's from pointer reads
// it per item ("/messages/*/ts" over the items at "/messages").
func itemSincePointer(spec manifest.WatchSpec) (string, bool) {
	if spec.Cursor.Kind != manifest.CursorSince {
		return "", false
	}
	before, after, star := strings.Cut(spec.Cursor.From, "/*")
	if !star || before != spec.Item.List || (after != "" && !strings.HasPrefix(after, "/")) {
		return "", false
	}
	return after, true
}

// inFuture reports whether since value v lies after future: a timestamp, or a decimal of unix seconds when the
// cursor renders unix (other decimals, such as sequence numbers, aren't times).
func inFuture(c manifest.PollCursor, v string, future time.Time) bool {
	pv := parseSince(v)
	switch {
	case !pv.t.IsZero():
		return pv.t.After(future)
	case pv.n != nil && c.Render == manifest.RenderUnix:
		return pv.n.Cmp(new(big.Rat).SetInt64(future.Unix())) > 0
	case pv.n != nil && c.Render == manifest.RenderUnixMs:
		return pv.n.Cmp(new(big.Rat).SetInt64(future.UnixMilli())) > 0
	}
	return false
}

// minStep is the least overlap a since request needs to read the items at its value again: none for an inclusive
// filter (the default, "updated at or after"), a second for a declared exclusive one ("updated after").
func minStep(c manifest.PollCursor) time.Duration {
	if c.Exclusive {
		return time.Second
	}
	return 0
}

// seenFloor is the oldest since value a listing from a cursor with value v can return: v less the overlap (at least
// a second), and a minute more for a relative rendering, which rounds up. It is v itself when v is neither a time
// nor a decimal.
func seenFloor(spec manifest.WatchSpec, v string) string {
	overlap := time.Duration(spec.Cursor.OverlapS) * time.Second
	if spec.Cursor.Render == manifest.RenderRelativeMinutes {
		overlap += time.Minute
	}
	if spec.Cursor.Render == manifest.RenderUnixMs {
		return sinceRequestMs(v, max(overlap, time.Second))
	}
	return sinceRequest(v, max(overlap, time.Second))
}

// PruneSeen forgets the seen-set entries a listing from cursor c can't return again: for a since cursor whose items
// carry their value, those older than the value it would request (less the overlap, and a minute more for a
// relative rendering, which rounds up). An item whose value isn't of the cursor's form stays: the service may go on
// listing it. Exact cursors (token, offset) need no seen-set beyond a poll; callers keep
// it empty. It returns s.
func PruneSeen(spec manifest.WatchSpec, c Cursor, s *Seen) *Seen {
	if s == nil || spec.Cursor.Kind != manifest.CursorSince || c.Value == "" {
		return s
	}
	floor := seenFloor(spec, c.Value)
	if floor == c.Value { // not a time or decimal: nothing to compare against
		return s
	}
	s.Prune(func(it Item) bool { return !olderSince(it.At, floor) })
	return s
}
