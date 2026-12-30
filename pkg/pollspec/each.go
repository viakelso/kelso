package pollspec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/watchwire"
)

// Fan-out polls (manifest.PollEach) and the floor rule of a since cursor
// (manifest.PollCursor.Floor).
//
// A fan-out poll sends the kind's listing request (each.request, paged by each.pages), reads the container ids it
// lists, and runs the kind's own request for up to each.max of them, the argument each.arg set to the id.
//
// The containers are read in rounds (cycles) in id order: a poll reads the next each.max ids after the last one
// read (Cursor.After), and a cycle ends when it has read the last id. Every container of a cycle is asked from
// one since value (Cursor.Value): the time the previous cycle started, less eachMarginS. A container read in one
// cycle is read again in the next, and everything that reached it after its read in the first is newer than
// that cycle's start, so nothing that lands in a container while other containers are being read (a slow poll,
// a long rotation) is skipped; the seen-set absorbs what the overlap reads twice. The value is the poll's own
// clock (Poll.Now), not the service's timestamps, so the margin also absorbs a clock skew between the broker and
// the service of up to eachMarginS. A container the listing shows for the first time after its position in the
// cycle was passed is new since the cycle started, so the next cycle's value covers it too.
//
// What it never does silently:
//
//   - a listing still paged at its page limit, or listing an id the poll can't use, marks every poll gap while it
//     lasts (those containers are never read); a listing that doesn't name its list (an error answered with 200)
//     fails the poll;
//   - a container's own listing cut at its page limit marks the poll gap (its unread items are older);
//   - a container whose answer can't be delivered (a page too large, not a page, a 4xx other than 401, 403 and
//     429) is skipped until its next turn and marks the poll gap: one container never stops the others.
//     Transport errors, 401, 403, 429 and 5xx fail the whole poll, which the scheduler backs off;
//   - a batch that fills up (watchwire.MaxBatchBytes or watchwire.MaxPages) before a container's pages fit ends
//     the poll there: the cycle continues at that container next time, from the same value.
//
// Latency: with more containers than each.max, a container is read once a cycle, every ceil(n / max) polls.
//
// Recency (each.first): one more request a poll lists recent items with their containers. A listed container with
// an item at or after the cycle's since value that the seen-set doesn't hold is read in this poll too, from the
// cycle's value like every read, in the answer's order: the turns take max less those reads, at least one, and the
// recent containers the rest. Reading a container out of its turn changes nothing of the cycle (its after, its
// value), so what the turns guarantee holds whatever the recency answer says; it only makes a container with news
// come sooner. A recency request that fails (refused, an error status, not a page) leaves the poll to the turns.
//
// Recency from the listing (each.at, chat actors): where the listing itself says when each container last
// changed (a channel's last_post_at), a container whose value is at or after the cycle's since value and newer than
// every item of it the seen-set holds is read in this poll the same way, newest first, at no extra request. The
// listing's filter (each.where) leaves out the containers that aren't the kind's (a team's channels among direct
// conversations); they are not read and are no gap.
//
// Seen-set entries are qualified by their container ("<container>/<id>"), so equal ids in two containers never
// suppress each other. Every delivered page gets the container id written at each.into, a top-level member,
// replacing whatever the service sent under that name: a normaliser keys the page's items by the container the
// executor asked for.

// eachMarginS is how far before a cycle's start the next cycle asks every container from (see above).
const eachMarginS = 60

// maxEachListed bounds the container ids a fan-out's listing may hold; beyond it the listing is cut (a gap).
const maxEachListed = 4096

// containerID is a container id a fan-out accepts: it is filled into a request and qualifies seen-set ids, so it
// has no "/" (the qualifier's separator) and no characters that need escaping.
var containerID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// qualify is a seen-set id of item id in container c.
func qualify(c, id string) string { return c + "/" + id }

// containerSeen is the part of s that belongs to container c, with unqualified ids.
func containerSeen(s *Seen, c string) *Seen {
	out := NewSeen(0)
	prefix := c + "/"
	for _, it := range s.order {
		if id, ok := strings.CutPrefix(it.ID, prefix); ok {
			it.ID = id
			out.Add(it)
		}
	}
	return out
}

// belowFloor reports whether since value v lies below a floor listing's lower bound (manifest.PollCursor.Floor).
func belowFloor(lower, v string) bool {
	return lower != "" && olderSince(v, lower)
}

// floorOf is the lower bound of a floor listing asked from the since values vals, or "" when the cursor has none.
func floorOf(spec manifest.WatchSpec, vals map[string]string) string {
	if !spec.Cursor.Floor || spec.Cursor.Kind != manifest.CursorSince {
		return ""
	}
	return vals[phSince]
}

// listSpec is the spec that builds a fan-out's listing requests.
func listSpec(e *manifest.PollEach) manifest.WatchSpec {
	return manifest.WatchSpec{Request: e.Request, Pages: e.Pages, Cursor: manifest.PollCursor{Kind: manifest.CursorToken}}
}

// containers sends the listing and returns the usable container ids, deduplicated and sorted, and whether the
// listing was incomplete (cut at its page limit or at maxEachListed, or listing an id that isn't usable). A
// container each.where leaves out is not listed (and is no gap). With each.at, lastAt holds each listed
// container's latest activity, where the listing gives one.
func containers(ctx context.Context, d Doer, p Poll, res *Result) (ids []string, left bool, lastAt map[string]string, err error) {
	e := p.Spec.Each
	if e.At != "" {
		lastAt = map[string]string{}
	}
	ids, left, err = listContainers(ctx, d, p, res, lastAt)
	return ids, left, lastAt, err
}

// listContainers is containers, filling lastAt when it isn't nil.
func listContainers(ctx context.Context, d Doer, p Poll, res *Result, lastAt map[string]string) ([]string, bool, error) {
	e := p.Spec.Each
	ls := listSpec(e)
	f := filler{args: p.Args, cursor: map[string]string{phPage: ""}}
	pos := position{first: true}
	var ids []string
	have := map[string]bool{}
	left := false
	maxPages := min(max(e.Pages.Max, 1), watchwire.MaxPages)
	for page := 0; ; page++ {
		if page == maxPages {
			left = true
			break
		}
		req, err := build(ls, f, pos, Cursor{})
		if err != nil {
			return nil, false, err
		}
		req.Base, req.Partial = e.Request.Base, true
		resp, err := d.Do(ctx, req)
		res.Requests++
		if err != nil {
			return nil, false, err
		}
		res.Status, res.Header = resp.Status, resp.Header
		if resp.Status < 200 || resp.Status > 299 {
			return nil, false, &StatusError{Status: resp.Status, Header: resp.Header}
		}
		var items []any
		var doc any
		cut := resp.Truncated || len(resp.Body) > watchwire.MaxPageBytes
		if cut {
			// A listing over the size cap (an account in very many channels): the containers its first
			// MaxPageBytes hold whole are read, the rest are unlisted, and the poll is a gap while it lasts.
			// Only a listing that is the array itself can be read in part; any other answer that large (a
			// listing in an object, an error page) fails the poll, as a listing that names no list does, rather
			// than passing for a gap every poll.
			left = true
			var ok bool
			if items, ok = prefixItems(resp.Body[:min(len(resp.Body), watchwire.MaxPageBytes)]); e.List != "" || !ok {
				return nil, false, ErrPage
			}
		} else {
			if doc, err = decodePage(resp.Body); err != nil {
				return nil, false, err
			}
			// The listing must name its list: a service that answers an error with 200 and no list (Slack's
			// ok:false: a revoked token, a missing scope) fails the poll instead of listing no container.
			if _, present := at(doc, e.List); !present {
				return nil, false, ErrPage
			}
			if _, isList := doc.([]any); e.List == "" && !isList {
				return nil, false, ErrPage // a listing that is the array itself must be one
			}
			var ok bool
			if items, ok = itemsOf(doc, e.List); !ok {
				return nil, false, ErrPage
			}
		}
		for _, raw := range items {
			if w := e.Where; w != nil {
				if v, ok := textAt(raw, w.Pointer); !ok || !slices.Contains(w.Types, v) {
					continue // not a container of the kind's (a team channel among direct conversations)
				}
			}
			x, _ := at(raw, e.ID)
			id, ok := text(x)
			switch {
			case !ok || !containerID.MatchString(id):
				left = true // a container the poll can't ask for: its items would be lost unannounced
			case have[id]:
			case len(ids) == maxEachListed:
				left = true
			default:
				have[id] = true
				ids = append(ids, id)
				if lastAt != nil {
					if v, ok := textAt(raw, e.At); ok && v != "" && len(v) <= MaxValueBytes {
						lastAt[id] = v
					}
				}
			}
		}
		pos.first = false
		if cut {
			break // no next page to trust past a cut answer
		}
		more := false
		if e.Pages.Style == manifest.PagesCursor {
			if x, ok := at(doc, e.Pages.Next); ok {
				if t, ok := text(x); ok && t != "" && len(t) <= 2*MaxValueBytes {
					pos.token, more = t, true
				}
			}
		}
		if !more {
			break
		}
	}
	slices.Sort(ids)
	return ids, left, nil
}

// prefixItems decodes the elements a JSON array cut short holds whole (a listing over the size cap the Doer answered
// in part, Response.Truncated), in order; the element the cut falls in, and anything after, is left out. A prefix
// that doesn't open an array, or nests too deep, is not a listing (false).
func prefixItems(body []byte) ([]any, bool) {
	if depthOver(body, maxDepth) {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return nil, false
	}
	var out []any
	for dec.More() {
		var v any
		if err := dec.Decode(&v); err != nil {
			break
		}
		out = append(out, v)
	}
	return out, true
}

// annotate writes the container id c at the top-level member into of a page (a JSON object), replacing any member
// of that name the service sent.
func annotate(body []byte, into, c string) ([]byte, error) {
	var obj map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&obj); err != nil || obj == nil || !atEnd(dec) {
		return nil, ErrPage
	}
	v, err := json.Marshal(c)
	if err != nil {
		return nil, ErrPage
	}
	obj[strings.TrimPrefix(into, "/")] = v
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(obj); err != nil {
		return nil, ErrPage
	}
	return bytes.TrimSuffix(out.Bytes(), []byte("\n")), nil
}

// laterSince is the later of two since values ("" is the earliest).
func laterSince(a, b string) string {
	if a == "" || (b != "" && compareSince(b, a) > 0) {
		return b
	}
	return a
}

// runEach runs a fan-out poll (the spec has Each and an ascending since cursor; lint holds both).
func runEach(ctx context.Context, d Doer, p Poll) (Result, error) {
	spec, e := p.Spec, p.Spec.Each
	res := Result{Cursor: p.Cursor}
	if spec.Cursor.Kind != manifest.CursorSince || spec.Cursor.Order == manifest.OrderDescending {
		return res, ErrUnsupported
	}
	if p.Now.IsZero() {
		p.Now = time.Now() // one poll time for every container
	}
	ids, left, lastAt, err := containers(ctx, d, p, &res)
	if err != nil {
		return res, err
	}
	res.Gap = left // a listing cut or holding an unusable id: its containers are unread, at every poll
	inner := spec
	inner.Each = nil
	value := p.Cursor.Value // "" until the first cycle ends: the containers are asked from start_s
	now := startValueBack(spec.Cursor, p.Now, eachMarginS)
	pending, after := p.Cursor.Pending, p.Cursor.After
	if after == "" || pending == "" {
		pending, after = now, "" // a cycle starts at this poll
	}
	i, _ := slices.BinarySearch(ids, after)
	if after != "" && i < len(ids) && ids[i] == after {
		i++
	}
	if i == len(ids) && after != "" {
		// What the cycle had left is gone from the listing: the cycle is over; start the next one here.
		value, pending, after, i = laterSince(value, pending), now, "", 0
	}
	var recentIDs []string
	hush := p.Cursor.Hush
	if e.First != nil && len(ids) > 0 {
		floor := value
		if floor == "" {
			floor = startValue(spec.Cursor, startAt(p, p.Now))
		}
		recentIDs, hush = recent(ctx, d, p, ids, floor, &res)
	}
	if e.At != "" && len(ids) > 0 {
		floor := value
		if floor == "" {
			floor = startValue(spec.Cursor, startAt(p, p.Now))
		}
		recentIDs = active(lastAt, floor, p.Seen)
	}
	turns := e.Max
	if len(recentIDs) > 0 {
		turns = max(1, e.Max-len(recentIDs))
	}
	todo := ids[i:min(i+turns, len(ids))]
	var extra []string
	for _, c := range recentIDs {
		if len(todo)+len(extra) == e.Max {
			break
		}
		if !slices.Contains(todo, c) {
			extra = append(extra, c)
		}
	}
	// A page position or a tight re-poll belongs to one listing and is never carried across them.
	cur := Cursor{V: CursorVersion, Kind: spec.Cursor.Kind, Value: value}
	total := 0
	// readOne reads container c and adds what it delivered; full is true when the batch can't take it (nothing
	// added); skipped when its answer can't be delivered (a gap).
	readOne := func(c string) (full, skipped bool, err error) {
		args := maps.Clone(p.Args)
		if args == nil {
			args = map[string]any{}
		}
		args[e.Arg] = c
		unnamed := p.unnamed.clone()
		r, err := run(ctx, d, Poll{Spec: inner, Args: args, Cursor: cur, Seen: containerSeen(p.Seen, c), Base: p.Base,
			Now: p.Now, Born: p.Born, unnamed: unnamed, container: c})
		res.Requests += r.Requests
		if r.Status != 0 {
			res.Status, res.Header = r.Status, r.Header
		}
		var pages [][]byte
		size := 0
		if err == nil {
			pages, size, err = annotateAll(r.Pages, e.Into, c)
		}
		if err == nil && size > watchwire.MaxBatchBytes {
			err = ErrTooLarge // more than a batch on its own
		}
		if err != nil {
			if !containerFault(err) {
				return false, false, err // the service or the credential fails: the whole poll fails and backs off
			}
			// This container's answer can't be delivered (too large, not a page, gone): skip it until its next
			// turn and say gap, so one conversation never stops the others.
			res.Gap = true
			return false, true, nil
		}
		if total+size > watchwire.MaxBatchBytes || len(res.Pages)+len(pages) > watchwire.MaxPages {
			return true, false, nil
		}
		if unnamed != nil {
			*p.unnamed = *unnamed // only now is what was read delivered
		}
		total += size
		res.Pages = append(res.Pages, pages...)
		for _, it := range r.Items {
			it.ID = qualify(c, it.ID)
			res.Items = append(res.Items, it)
		}
		if r.Gap || r.Cursor.Full || r.Cursor.Next != "" {
			res.Gap = true
		}
		return false, false, nil
	}
	full := false
	for _, c := range todo {
		f, _, err := readOne(c)
		if err != nil {
			return failHushed(res, p.Cursor, hush, err)
		}
		if f {
			full = true
			break // the batch is full: deliver what fits; the cycle continues at c next time, from the same value
		}
		after = c
	}
	// The recent containers, out of their turns: the cycle's after and value stay as the turns left them.
	for _, c := range extra {
		if full {
			break
		}
		gap := res.Gap
		f, skipped, err := readOne(c)
		if err != nil {
			return failHushed(res, p.Cursor, hush, err)
		}
		if skipped {
			res.Gap = gap // its turn reads it again: nothing is lost by skipping it here
		}
		full = f
	}
	if len(ids) == 0 || after == ids[len(ids)-1] {
		value, pending, after = laterSince(value, pending), "", "" // the cycle is over
	}
	res.Cursor = Cursor{V: CursorVersion, Kind: spec.Cursor.Kind, Value: value, Pending: pending, After: after, Hush: hush}
	return res, nil
}

// failHushed is a fan-out poll that failed after its recency request: its cursor is the poll's own with the
// recency hush the request left, so a caller that keeps the hush (the broker's scheduler, in its head cursor) doesn't
// send a 429'd search again before its Retry-After though nothing of the poll is committed.
func failHushed(res Result, cur Cursor, hush string, err error) (Result, error) {
	res.Cursor = cur
	res.Cursor.Hush = hush
	return res, err
}

// annotateAll writes the container into each page and returns the pages and their size; a page over
// watchwire.MaxPageBytes once annotated is ErrTooLarge.
func annotateAll(in [][]byte, into, c string) ([][]byte, int, error) {
	out := make([][]byte, 0, len(in))
	size := 0
	for _, pg := range in {
		b, err := annotate(pg, into, c)
		if err != nil {
			return nil, 0, err
		}
		if len(b) > watchwire.MaxPageBytes {
			return nil, 0, ErrTooLarge
		}
		out = append(out, b)
		size += len(b)
	}
	return out, size, nil
}

// containerFault reports whether a container's error belongs to that container alone (its answer too large or
// not a page, or a 4xx other than 401, 403 and 429: the container is gone or refused), so the fan-out skips it
// with a gap. Transport errors, 401, 403, 429 and 5xx fail the poll: they are the service's or the credential's.
func containerFault(err error) bool {
	if errors.Is(err, ErrTooLarge) || errors.Is(err, ErrPage) {
		return true
	}
	var se *StatusError
	if errors.As(err, &se) {
		return se.Status >= 400 && se.Status < 500 && se.Status != 401 && se.Status != 403 && se.Status != 429
	}
	return false
}

// checkEachArgs is CheckArgs for a fan-out: the listing request with the source's arguments, and the kind's
// request with a container id in each.arg.
func checkEachArgs(spec manifest.WatchSpec, args map[string]any) error {
	e := spec.Each
	if _, err := build(listSpec(e), filler{args: args, cursor: map[string]string{phPage: ""}}, position{first: true},
		Cursor{}); err != nil {
		return err
	}
	if _, present := args[e.Arg]; present {
		return ErrTemplate // the container comes from the listing, never from the source
	}
	a := maps.Clone(args)
	if a == nil {
		a = map[string]any{}
	}
	a[e.Arg] = "C0"
	inner := spec
	inner.Each = nil
	return CheckArgs(inner, a)
}

// recent sends a fan-out's recency request (each.first) and returns the containers of ids it lists with an item
// at or after floor that the seen-set doesn't hold, in the answer's order, each once. Any failure gives none. hush is
// the cursor's Hush after it: while the cursor's is ahead of the poll's time no request is sent, and a 429 sets it to
// the answer's Retry-After (a minute without one, at most an hour), so a rate-limited search isn't sent again every
// poll; the turns carry the poll meanwhile.
func recent(ctx context.Context, d Doer, p Poll, ids []string, floor string, res *Result) (out []string, hush string) {
	now := p.Now
	if now.IsZero() {
		now = time.Now()
	}
	hush = p.Cursor.Hush
	if hush != "" {
		if until, err := strconv.ParseInt(hush, 10, 64); err == nil && now.Unix() < until {
			return nil, hush
		}
		hush = ""
	}
	f := p.Spec.Each.First
	ls := manifest.WatchSpec{Request: f.Request, Pages: manifest.PollPages{Style: manifest.PagesNone},
		Cursor: manifest.PollCursor{Kind: manifest.CursorToken}}
	req, err := build(ls, filler{args: p.Args, cursor: map[string]string{phPage: ""}}, position{first: true}, Cursor{})
	if err != nil {
		return nil, hush
	}
	req.Base, req.Op, req.First = f.Request.Base, f.Op, true
	resp, err := d.Do(ctx, req)
	if !errors.Is(err, ErrNotSent) {
		res.Requests++ // a request the Doer refused before sending it (no budget left for it) cost nothing
	}
	if err == nil && resp.Status == 429 {
		wait := time.Minute
		if s, err := strconv.Atoi(strings.TrimSpace(resp.Header.Get("Retry-After"))); err == nil && s > 0 {
			wait = time.Duration(min(s, 3600)) * time.Second
		}
		return nil, strconv.FormatInt(now.Add(wait).Unix(), 10)
	}
	if err != nil || resp.Status < 200 || resp.Status > 299 || len(resp.Body) > watchwire.MaxPageBytes {
		return nil, hush
	}
	doc, err := decodePage(resp.Body)
	if err != nil {
		return nil, hush
	}
	items, ok := itemsOf(doc, f.List)
	if !ok {
		return nil, hush
	}
	seen := map[string]bool{}
	if p.Seen != nil {
		for _, it := range p.Seen.order {
			seen[it.ID] = true
		}
	}
	for _, raw := range items {
		c, ok1 := textAt(raw, f.ID)
		id, ok2 := textAt(raw, f.Item)
		at, ok3 := textAt(raw, f.At)
		if !ok1 || !ok2 || !ok3 || id == "" || at == "" {
			continue
		}
		if _, listed := slices.BinarySearch(ids, c); !listed || slices.Contains(out, c) {
			continue
		}
		if (floor != "" && compareSince(at, floor) < 0) || seen[qualify(c, id)] {
			continue
		}
		out = append(out, c)
	}
	return out, hush
}

// active returns the containers whose latest activity in the listing (each.at, lastAt) is at or after floor and
// newer than every item of theirs the seen-set holds (by the items' since values), newest first (then by id): the
// containers with news the source hasn't delivered. A seen item without a since value counts as nothing.
func active(lastAt map[string]string, floor string, seen *Seen) []string {
	newest := map[string]string{} // container → the newest since value of its seen items
	if seen != nil {
		for _, it := range seen.order {
			c, _, ok := strings.Cut(it.ID, "/")
			if ok && it.At != "" && (newest[c] == "" || compareSince(it.At, newest[c]) > 0) {
				newest[c] = it.At
			}
		}
	}
	var out []string
	for c, v := range lastAt {
		if floor != "" && compareSince(v, floor) < 0 {
			continue // older than the cycle: its turn reads it
		}
		if n := newest[c]; n != "" && compareSince(n, v) >= 0 {
			continue // delivered
		}
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b string) int {
		if c := compareSince(lastAt[b], lastAt[a]); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	return out
}

// textAt is text of the value at ptr in a decoded item.
func textAt(v any, ptr string) (string, bool) {
	x, ok := at(v, ptr)
	if !ok {
		return "", false
	}
	return text(x)
}
