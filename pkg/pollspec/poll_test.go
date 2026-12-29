package pollspec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/manifest"
)

// doerFunc adapts a function to Doer and records requests.
type doerFunc struct {
	fn   func(Request) (Response, error)
	reqs []Request
}

func (d *doerFunc) Do(_ context.Context, r Request) (Response, error) {
	d.reqs = append(d.reqs, r)
	return d.fn(r)
}

func jsonResp(v any) Response {
	b, _ := json.Marshal(v)
	return Response{Status: 200, Header: http.Header{}, Body: b}
}

// issue is an item of the fake issue service.
type issue struct {
	ID      int    `json:"id"`
	Title   string `json:"title"`
	Updated string `json:"updated_at"`
}

var t0 = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

func ts(sec int) string { return t0.Add(time.Duration(sec) * time.Second).Format(time.RFC3339) }

// issueService answers the sample spec's listing: issues updated at or after updated_after, ascending, per_page
// per page, with a Link header to the next page.
type issueService struct {
	items   []issue
	perPage int
	desc    bool // list newest first
}

func (s *issueService) do(r Request) (Response, error) {
	var q url.Values
	page := 1
	if r.URL != "" {
		u, err := url.Parse(r.URL)
		if err != nil {
			return Response{}, err
		}
		q = u.Query()
		page, _ = strconv.Atoi(q.Get("page"))
	} else {
		q, _ = url.ParseQuery(r.Query)
	}
	var out []issue
	for _, it := range s.items {
		if since := q.Get("updated_after"); since == "" || it.Updated >= since {
			out = append(out, it)
		}
	}
	slices.SortStableFunc(out, func(a, b issue) int { return strings.Compare(a.Updated, b.Updated) })
	if s.desc {
		slices.Reverse(out)
	}
	per := s.perPage
	if per == 0 {
		per = 100
	}
	lo := min((page-1)*per, len(out))
	hi := min(lo+per, len(out))
	resp := jsonResp(out[lo:hi])
	if hi < len(out) {
		q.Set("page", strconv.Itoa(page+1))
		resp.Header.Set("Link", fmt.Sprintf(`<https://api.sample.example/api/projects/42/issues?%s>; rel="next"`, q.Encode()))
	}
	return resp, nil
}

func (s *issueService) put(id, sec int, title string) {
	for i := range s.items {
		if s.items[i].ID == id {
			s.items[i].Updated, s.items[i].Title = ts(sec), title
			return
		}
	}
	s.items = append(s.items, issue{ID: id, Title: title, Updated: ts(sec)})
}

func sinceSpec() manifest.WatchSpec {
	return manifest.WatchSpec{Op: "sample.issue.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/api/projects/{args.project}/issues",
			Query: map[string]string{"updated_after": "{cursor.since}", "sort": "asc"}},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/*/updated_at", OverlapS: 5},
		Item:   manifest.PollItem{ID: "/id", Version: "/updated_at"},
		Pages:  manifest.PollPages{Style: manifest.PagesLinkHeader, Max: 10}}
}

// poller keeps a source's state between polls the way the broker does, committing each batch at once.
type poller struct {
	spec manifest.WatchSpec
	args map[string]any
	cur  Cursor
	seen *Seen
	born time.Time // Poll.Born: set for a source created since the broker records creations
}

// newSource is newPoller for a source the broker created just now (Poll.Born set): an etag or token source primes.
func newSource(spec manifest.WatchSpec, args map[string]any) *poller {
	p := newPoller(spec, args)
	p.born = time.Now().Add(-time.Second)
	return p
}

func newPoller(spec manifest.WatchSpec, args map[string]any) *poller {
	return &poller{spec: spec, args: args, cur: Start(spec), seen: NewSeen(0)}
}

func (p *poller) poll(t *testing.T, d Doer) Result {
	t.Helper()
	res, err := Run(context.Background(), d, Poll{Spec: p.spec, Args: p.args, Cursor: p.cur, Seen: p.seen, Born: p.born})
	if err != nil {
		t.Fatalf("poll: %v", err)
	}
	enc, err := res.Cursor.Encode()
	if err != nil {
		t.Fatalf("cursor: %v", err)
	}
	if p.cur, err = DecodeCursor(enc, p.spec); err != nil {
		t.Fatalf("cursor round trip: %v", err)
	}
	p.seen.Add(res.Items...)
	return res
}

func ids(t *testing.T, pages [][]byte, list string) []string {
	t.Helper()
	var out []string
	for _, pg := range pages {
		got, err := manifest.ItemIDs(pg, list, "/id")
		if err != nil {
			t.Fatalf("page %s: %v", pg, err)
		}
		out = append(out, got...)
	}
	return out
}

func TestSinceCursorAndOverlap(t *testing.T) {
	svc := &issueService{}
	svc.put(1, 0, "a")
	svc.put(2, 10, "b")
	d := &doerFunc{fn: svc.do}
	p := newPoller(sinceSpec(), map[string]any{"project": uint64(42)})

	res := p.poll(t, d)
	if got := ids(t, res.Pages, ""); !slices.Equal(got, []string{"1", "2"}) {
		t.Fatalf("first poll %v", got)
	}
	if d.reqs[0].Path != "/api/projects/42/issues" || strings.Contains(d.reqs[0].Query, "updated_after") {
		t.Fatalf("first request %+v: the first poll lists from the start", d.reqs[0])
	}
	if p.cur.Value != ts(10) {
		t.Fatalf("cursor %q", p.cur.Value)
	}
	// Nothing changed: the overlap re-reads issue 2, the seen-set drops it, the poll is empty.
	res = p.poll(t, d)
	if !res.Empty() {
		t.Fatalf("overlap produced %s", res.Pages)
	}
	if q := d.reqs[1].Query; !strings.Contains(q, "updated_after="+url.QueryEscape(ts(5))) {
		t.Fatalf("since minus overlap: %s", q)
	}
	// Issue 2 changes and issue 3 appears: only they are delivered, each once.
	svc.put(2, 20, "b2")
	svc.put(3, 21, "c")
	res = p.poll(t, d)
	if got := ids(t, res.Pages, ""); !slices.Equal(got, []string{"2", "3"}) {
		t.Fatalf("changes %v", got)
	}
	if len(res.Items) != 2 || res.Items[0] != (Item{ID: "2", Version: ts(20), At: ts(20)}) {
		t.Fatalf("items %+v", res.Items)
	}
}

func TestSinceFiltersMixedPage(t *testing.T) {
	svc := &issueService{}
	svc.put(1, 0, "a")
	svc.put(2, 3, "b")
	p := newPoller(sinceSpec(), map[string]any{"project": "42"})
	d := &doerFunc{fn: svc.do}
	p.poll(t, d)
	svc.put(3, 4, "c") // inside the overlap window with 1 and 2
	res := p.poll(t, d)
	if got := ids(t, res.Pages, ""); !slices.Equal(got, []string{"3"}) {
		t.Fatalf("mixed page not filtered: %v", got)
	}
	var page []issue
	if err := json.Unmarshal(res.Pages[0], &page); err != nil || page[0].Title != "c" {
		t.Fatalf("filtered page %s: %v", res.Pages[0], err)
	}
}

// TestLinkHeaderPagesAndContinuation: a since listing paged by Link header pages by keyset within a poll (the
// filtered query again from the newest value read), and a full poll's successor asks from the newest
// value with one second of overlap, not the spec's five.
func TestLinkHeaderPagesAndContinuation(t *testing.T) {
	svc := &issueService{perPage: 2}
	for i := 1; i <= 7; i++ {
		svc.put(i, i*10, "x")
	}
	spec := sinceSpec()
	spec.Pages.Max = 2
	p := newPoller(spec, map[string]any{"project": 42})
	d := &doerFunc{fn: svc.do}
	res := p.poll(t, d)
	if got := ids(t, res.Pages, ""); !slices.Equal(got, []string{"1", "2", "3"}) {
		t.Fatalf("first poll %v", got)
	}
	if r := d.reqs[1]; r.URL != "" || !strings.Contains(r.Query, "updated_after="+url.QueryEscape(ts(20))) {
		t.Fatalf("second page by %q %q, want the keyset query", r.URL, r.Query)
	}
	if p.cur.Next != "" || p.cur.Value != ts(30) || !p.cur.Full {
		t.Fatalf("cursor at the page limit %+v", p.cur)
	}
	res = p.poll(t, d)
	if q := d.reqs[2].Query; !strings.Contains(q, "updated_after="+url.QueryEscape(ts(29))) {
		t.Fatalf("full cursor request %s", q)
	}
	if got := ids(t, res.Pages, ""); !slices.Equal(got, []string{"4", "5"}) {
		t.Fatalf("continued poll %v", got)
	}
	if got := ids(t, p.poll(t, d).Pages, ""); !slices.Equal(got, []string{"6", "7"}) || p.cur.Full || p.cur.Value != ts(70) {
		t.Fatalf("last poll %v, cursor %+v", got, p.cur)
	}
}

// An item on a page already read is updated during a multi-page walk. Page numbers shift (the updated item
// moves to the end), but keyset paging reads the listing again from the newest value, so no item is skipped.
func TestUpdateDuringWalk(t *testing.T) {
	svc := &issueService{perPage: 2}
	for i := 1; i <= 5; i++ {
		svc.put(i, i*60, "x")
	}
	spec := sinceSpec()
	spec.Pages.Max = 10
	p := newPoller(spec, map[string]any{"project": 42})
	n := 0
	d := &doerFunc{fn: func(r Request) (Response, error) {
		n++
		if n == 2 {
			svc.put(1, 1000, "updated") // between the requests for page 1 and page 2
		}
		return svc.do(r)
	}}
	got := map[string]bool{}
	for range 3 {
		res := p.poll(t, d)
		if res.Gap {
			t.Fatal("a keyset walk reported a gap")
		}
		for _, id := range ids(t, res.Pages, "") {
			got[id] = true
		}
	}
	for i := 1; i <= 5; i++ {
		if !got[strconv.Itoa(i)] {
			t.Fatalf("item %d skipped; delivered %v", i, got)
		}
	}
}

// Without {cursor.since} in the request a since listing can't page by keyset: a positional walk that meets an item
// again with another version (it moved while the walk went on) marks the poll gap.
func TestPositionalShiftIsGap(t *testing.T) {
	svc := &issueService{perPage: 2}
	for i := 1; i <= 5; i++ {
		svc.put(i, i*60, "x")
	}
	spec := sinceSpec()
	spec.Request.Query = map[string]string{"sort": "asc"}
	spec.Pages.Max = 10
	p := newPoller(spec, map[string]any{"project": 42})
	n := 0
	d := &doerFunc{fn: func(r Request) (Response, error) {
		n++
		if n == 2 {
			svc.put(1, 1000, "updated")
		}
		return svc.do(r)
	}}
	if res := p.poll(t, d); !res.Gap {
		t.Fatal("a shifted positional walk reported no gap")
	}
}

// More items of one timestamp than a poll's pages hold don't stall a since source: a full poll that didn't move
// the value continues at the next page.
func TestSinceStuckOnOneTimestamp(t *testing.T) {
	svc := &issueService{perPage: 1}
	for i := 1; i <= 4; i++ {
		svc.put(i, 0, "x")
	}
	spec := sinceSpec()
	spec.Pages.Max = 1
	p := newPoller(spec, map[string]any{"project": 1})
	d := &doerFunc{fn: svc.do}
	var got []string
	gaps := 0
	for range 12 {
		res := p.poll(t, d)
		got = append(got, ids(t, res.Pages, "")...)
		if res.Gap {
			gaps++
		}
	}
	if slices.Sort(got); !slices.Equal(got, []string{"1", "2", "3", "4"}) {
		t.Fatalf("delivered %v", got)
	}
	// Each poll resumed at a saved page position can't prove the listing didn't shift: it says gap.
	if gaps == 0 {
		t.Fatal("polls resumed at a page position reported no gap")
	}
}

// A burst larger than pages.max on distinct timestamps: full polls advance to the newest value read and the next
// ones list the rest, so every item arrives once and no poll reports a gap.
func TestSinceBurstBeyondPageLimit(t *testing.T) {
	svc := &issueService{perPage: 5}
	for i := 1; i <= 40; i++ {
		svc.put(i, i, "x")
	}
	spec := sinceSpec()
	spec.Pages.Max = 2
	p := newPoller(spec, map[string]any{"project": 1})
	d := &doerFunc{fn: svc.do}
	seen := map[string]int{}
	for range 10 {
		res := p.poll(t, d)
		if res.Gap {
			t.Fatal("an ascending burst reported a gap")
		}
		for _, id := range ids(t, res.Pages, "") {
			seen[id]++
		}
		PruneSeen(p.spec, p.cur, p.seen)
	}
	if len(seen) != 40 {
		t.Fatalf("delivered %d of 40", len(seen))
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("item %s delivered %d times", id, n)
		}
	}
}

// tokenService is a sync-token listing: a fresh listing (no token) returns everything and a token; a token
// returns the changes since it; an expired token answers 410.
type tokenService struct {
	log     []issue
	epoch   int
	perPage int
}

func (s *tokenService) do(r Request) (Response, error) {
	q, _ := url.ParseQuery(r.Query)
	from := 0
	if tok := q.Get("syncToken"); tok != "" {
		e, n, ok := strings.Cut(tok, ".")
		if !ok || e != strconv.Itoa(s.epoch) {
			return Response{Status: http.StatusGone, Header: http.Header{}, Body: []byte(`{"error":"gone"}`)}, nil
		}
		from, _ = strconv.Atoi(n)
	}
	if pt := q.Get("pageToken"); pt != "" {
		from, _ = strconv.Atoi(pt)
	}
	per := s.perPage
	if per == 0 {
		per = 100
	}
	hi := min(from+per, len(s.log))
	body := map[string]any{"items": s.log[from:hi]}
	if hi < len(s.log) {
		body["nextPageToken"] = strconv.Itoa(hi)
	} else {
		body["nextSyncToken"] = fmt.Sprintf("%d.%d", s.epoch, len(s.log))
	}
	return jsonResp(body), nil
}

func tokenSpec() manifest.WatchSpec {
	return manifest.WatchSpec{Op: "sample.event.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/calendars/{args.calendar}/events",
			Query: map[string]string{"syncToken": "{cursor.token}"}},
		Cursor: manifest.PollCursor{Kind: manifest.CursorToken, From: "/nextSyncToken", Expired: []int{410}},
		Item:   manifest.PollItem{List: "/items", ID: "/id", Version: "/updated_at"},
		Pages:  manifest.PollPages{Style: manifest.PagesCursor, Max: 5, Next: "/nextPageToken", Param: "pageToken"}}
}

func TestTokenCursorExpiresWithGap(t *testing.T) {
	svc := &tokenService{epoch: 1, perPage: 2}
	for i := 1; i <= 3; i++ {
		svc.log = append(svc.log, issue{ID: i, Updated: ts(i)})
	}
	p := newSource(tokenSpec(), map[string]any{"calendar": "primary"})
	d := &doerFunc{fn: svc.do}
	// A new source without a start request primes: it reads the whole listing (two pages) for the first token
	// and delivers none of it.
	res := p.poll(t, d)
	if len(res.Pages) != 0 || len(res.Items) != 3 || res.Gap || res.Requests != 2 || !res.Primed || !res.Empty() {
		t.Fatalf("priming listing %+v", res)
	}
	if p.cur.Value != "1.3" {
		t.Fatalf("token %q", p.cur.Value)
	}
	svc.log = append(svc.log, issue{ID: 4, Updated: ts(4)})
	res = p.poll(t, d)
	if got := ids(t, res.Pages, "/items"); !slices.Equal(got, []string{"4"}) || res.Gap || res.Primed {
		t.Fatalf("incremental %v", got)
	}
	// The token expires: the poll lists from the start, reports a gap, and the seen-set keeps known versions out.
	svc.epoch = 2
	svc.log = append(svc.log, issue{ID: 5, Updated: ts(5)})
	res = p.poll(t, d)
	if !res.Gap || res.Primed {
		t.Fatal("expired token without a gap, or primed")
	}
	if got := ids(t, res.Pages, "/items"); !slices.Equal(got, []string{"5"}) {
		t.Fatalf("restart delivered %v", got)
	}
	if p.cur.Value != "2.5" {
		t.Fatalf("token after restart %q", p.cur.Value)
	}
}

func TestOffsetCursor(t *testing.T) {
	var updates []map[string]any
	d := &doerFunc{fn: func(r Request) (Response, error) {
		q, _ := url.ParseQuery(r.Query)
		off, _ := strconv.Atoi(q.Get("offset"))
		var out []map[string]any
		for _, u := range updates {
			if int(u["update_id"].(float64)) >= off {
				out = append(out, u)
			}
		}
		return jsonResp(map[string]any{"ok": true, "result": out}), nil
	}}
	spec := manifest.WatchSpec{Op: "bot.update.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/getUpdates", Query: map[string]string{"offset": "{cursor.offset}"}},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorOffset, From: "/result/*/update_id"},
		Item:    manifest.PollItem{List: "/result", ID: "/update_id", Version: "/update_id"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone, Max: 1}}
	p := newPoller(spec, map[string]any{})
	if res := p.poll(t, d); !res.Empty() {
		t.Fatal("empty service gave a batch")
	}
	updates = append(updates, map[string]any{"update_id": float64(10)}, map[string]any{"update_id": float64(11)})
	res := p.poll(t, d)
	if len(res.Items) != 2 || p.cur.Value != "12" {
		t.Fatalf("items %v cursor %+v", res.Items, p.cur)
	}
	p.poll(t, d)
	if q := d.reqs[2].Query; q != "offset=12" {
		t.Fatalf("offset request %q", q)
	}
}

func TestETagCursor(t *testing.T) {
	etag := `"v1"`
	body := `[{"id":1,"updated_at":"a"}]`
	d := &doerFunc{fn: func(r Request) (Response, error) {
		if r.Header.Get("If-None-Match") == etag {
			return Response{Status: http.StatusNotModified, Header: http.Header{"Etag": {etag}}}, nil
		}
		return Response{Status: 200, Header: http.Header{"Etag": {etag}}, Body: []byte(body)}, nil
	}}
	spec := manifest.WatchSpec{Op: "x.event.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/events"},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorETag},
		Item:    manifest.PollItem{ID: "/id", Version: "/updated_at"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone, Max: 1}}
	p := newSource(spec, nil)
	// A new source primes: the first listing gives the validator, and its items go to the seen-set undelivered.
	if res := p.poll(t, d); len(res.Pages) != 0 || len(res.Items) != 1 || p.cur.Value != etag || !p.cur.Primed || !res.Primed {
		t.Fatalf("first %+v %+v", res, p.cur)
	}
	if res := p.poll(t, d); !res.Unchanged || !res.Empty() {
		t.Fatalf("304 not empty: %+v", res)
	}
	etag, body = `"v2"`, `[{"id":1,"updated_at":"a"},{"id":2,"updated_at":"b"}]`
	if res := p.poll(t, d); len(res.Items) != 1 || res.Items[0].ID != "2" {
		t.Fatalf("changed %+v", res.Items)
	}
}

// TestETagCursorPrimesOnce: a service that sends no validator lists everything on every poll; only the first poll
// primes, and later polls deliver what the seen-set doesn't hold.
func TestETagCursorPrimesOnce(t *testing.T) {
	body := `[{"id":1,"updated_at":"a"}]`
	d := &doerFunc{fn: func(r Request) (Response, error) {
		if r.Header.Get("If-None-Match") != "" || r.Header.Get("If-Modified-Since") != "" {
			t.Errorf("a validator the service never sent: %v", r.Header)
		}
		return Response{Status: 200, Body: []byte(body)}, nil
	}}
	spec := manifest.WatchSpec{Op: "x.event.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/events"},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorETag},
		Item:    manifest.PollItem{ID: "/id", Version: "/updated_at"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone, Max: 1}}
	p := newSource(spec, nil)
	if res := p.poll(t, d); len(res.Pages) != 0 || !p.cur.Primed {
		t.Fatalf("first %+v %+v", res, p.cur)
	}
	if res := p.poll(t, d); len(res.Pages) != 0 || len(res.Items) != 0 {
		t.Fatalf("unchanged listing delivered %+v", res)
	}
	body = `[{"id":1,"updated_at":"b"},{"id":2,"updated_at":"c"}]`
	if res := p.poll(t, d); len(res.Pages) != 1 || len(res.Items) != 2 {
		t.Fatalf("changed %+v", res.Items)
	}
	if res := p.poll(t, d); res.Primed {
		t.Fatalf("a later poll primed: %+v", res)
	}
	// Primed belongs to etag and token cursors only.
	if _, err := (Cursor{V: CursorVersion, Kind: manifest.CursorSince, Primed: true}).Encode(); err == nil {
		t.Error("a since cursor encodes primed")
	}
}

// TestOnlyNewSourcesPrime: a source stored before the broker recorded creations (no Born) never primes: an etag
// source's first listing is delivered as before, and a token source in the middle of its first listing delivers the
// rest of it. A new etag source whose listing is longer than a poll's pages primes until the listing ends.
func TestOnlyNewSourcesPrime(t *testing.T) {
	etagSpec := manifest.WatchSpec{Op: "x.event.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/events"},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorETag},
		Item:    manifest.PollItem{ID: "/id", Version: "/updated_at"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone, Max: 1}}
	d := &doerFunc{fn: func(Request) (Response, error) {
		return Response{Status: 200, Body: []byte(`[{"id":1,"updated_at":"a"}]`)}, nil
	}}
	old := newPoller(etagSpec, nil)
	if res := old.poll(t, d); len(res.Pages) != 1 || res.Primed || !old.cur.Primed {
		t.Fatalf("an older etag source primed: %+v %+v", res, old.cur)
	}
	// An etag cursor with a validator stored before the flag existed, by a broker that set Born at the source's
	// first load: its source delivered its first listing already, so the changed listing is delivered.
	stamped := newSource(etagSpec, nil)
	stamped.cur.Value = `"v0"`
	if res := stamped.poll(t, d); len(res.Pages) != 1 || res.Primed || !stamped.cur.Primed {
		t.Fatalf("an etag cursor with a validator primed: %+v %+v", res, stamped.cur)
	}

	svc := &tokenService{epoch: 1, perPage: 2}
	for i := 1; i <= 5; i++ {
		svc.log = append(svc.log, issue{ID: i, Updated: ts(i)})
	}
	tok := newPoller(tokenSpec(), map[string]any{"calendar": "primary"})
	tok.cur.Next = "2" // stored mid first listing, before the upgrade
	res := tok.poll(t, &doerFunc{fn: svc.do})
	if got := ids(t, res.Pages, "/items"); !slices.Equal(got, []string{"3", "4", "5"}) || res.Primed {
		t.Fatalf("an older token source's listing: %v %+v", got, res)
	}

	// A new etag source over three pages, one page a poll: two polls prime, the third continues and lists the
	// rest undelivered, then a change is delivered.
	paged := etagSpec
	paged.Item.List = "/items"
	paged.Pages = manifest.PollPages{Style: manifest.PagesCursor, Max: 1, Next: "/next", Param: "page"}
	versions := map[string]string{"1": "a", "2": "a", "3": "a"}
	pd := &doerFunc{fn: func(r Request) (Response, error) {
		q, _ := url.ParseQuery(r.Query)
		n := 1
		if v := q.Get("page"); v != "" {
			n, _ = strconv.Atoi(v)
		}
		k := strconv.Itoa(n)
		body := map[string]any{"items": []map[string]any{{"id": n, "updated_at": versions[k]}}}
		if n < 3 {
			body["next"] = strconv.Itoa(n + 1)
		}
		return jsonResp(body), nil
	}}
	p := newSource(paged, nil)
	for i := range 3 {
		res := p.poll(t, pd)
		if len(res.Pages) != 0 || len(res.Items) != 1 || !res.Primed || p.cur.Primed != (i == 2) {
			t.Fatalf("priming poll %d: %+v %+v", i, res, p.cur)
		}
	}
	versions["2"] = "b"
	var got []string
	for range 3 {
		res := p.poll(t, pd)
		if res.Primed {
			t.Fatalf("primed after the listing ended: %+v", res)
		}
		got = append(got, ids(t, res.Pages, "/items")...)
	}
	if !slices.Equal(got, []string{"2"}) {
		t.Fatalf("after priming delivered %v, want the change only", got)
	}
}

func TestStatusAndRefusalErrors(t *testing.T) {
	spec := sinceSpec()
	p := Poll{Spec: spec, Args: map[string]any{"project": 1}, Cursor: Start(spec)}
	d := &doerFunc{fn: func(Request) (Response, error) {
		return Response{Status: 429, Header: http.Header{"Retry-After": {"30"}}}, nil
	}}
	_, err := Run(context.Background(), d, p)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != 429 || se.Header.Get("Retry-After") != "30" {
		t.Fatalf("429: %v", err)
	}
	refused := errors.New("refused: fence_violation")
	d = &doerFunc{fn: func(Request) (Response, error) { return Response{}, refused }}
	if _, err := Run(context.Background(), d, p); !errors.Is(err, refused) {
		t.Fatalf("refusal: %v", err)
	}
	for _, body := range []string{`not json`, `"x"`, `{"a":{"b":1}}x`, `[1,2]x`, strings.Repeat("[", 200) + strings.Repeat("]", 200)} {
		d = &doerFunc{fn: func(Request) (Response, error) { return Response{Status: 200, Body: []byte(body)}, nil }}
		if _, err := Run(context.Background(), d, p); !errors.Is(err, ErrPage) {
			t.Fatalf("body %.20q: %v", body, err)
		}
	}
	p.Args = map[string]any{}
	if _, err := Run(context.Background(), d, p); !errors.Is(err, ErrTemplate) {
		t.Fatalf("missing argument: %v", err)
	}
	spec.Cursor.Kind = manifest.CursorStream
	if _, err := Run(context.Background(), d, Poll{Spec: spec}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("stream: %v", err)
	}
}

func TestBodyTemplate(t *testing.T) {
	spec := manifest.WatchSpec{Op: "x.issue.list@1",
		Request: manifest.PollRequest{Method: "POST", Path: "/graphql",
			Body: json.RawMessage(`{"query":"q","variables":{"team":"{args.team}","since":"{cursor.since}","after":"{cursor.page}","n":"{args.n}","s":"team {args.team}!"}}`)},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/data/issues/nodes/*/updatedAt"},
		Item:   manifest.PollItem{List: "/data/issues/nodes", ID: "/id", Version: "/updatedAt"},
		Pages:  manifest.PollPages{Style: manifest.PagesCursor, Max: 3, Next: "/data/issues/pageInfo/endCursor", Param: "unused"}}
	var bodies []map[string]any
	d := &doerFunc{fn: func(r Request) (Response, error) {
		var b map[string]any
		_ = json.Unmarshal(r.Body, &b)
		bodies = append(bodies, b)
		if len(bodies) == 1 {
			return Response{Status: 200, Body: []byte(`{"data":{"issues":{"nodes":[{"id":"a","updatedAt":"2026-01-01T00:00:00Z"}],"pageInfo":{"endCursor":"c1"}}}}`)}, nil
		}
		return Response{Status: 200, Body: []byte(`{"data":{"issues":{"nodes":[],"pageInfo":{}}}}`)}, nil
	}}
	res, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"team": "T1", "n": uint64(5)}, Cursor: Start(spec)})
	if err != nil {
		t.Fatal(err)
	}
	v := bodies[0]["variables"].(map[string]any)
	if v["team"] != "T1" || v["since"] != nil || v["after"] != nil || v["n"] != float64(5) || v["s"] != "team T1!" {
		t.Fatalf("first body %v", v)
	}
	if v := bodies[1]["variables"].(map[string]any); v["after"] != "c1" {
		t.Fatalf("second body %v", v)
	}
	if strings.Contains(d.reqs[1].Query, "unused") {
		t.Fatal("page token sent twice")
	}
	if res.Cursor.Value != "2026-01-01T00:00:00Z" {
		t.Fatalf("cursor %+v", res.Cursor)
	}
}

func TestSinceRequestFormats(t *testing.T) {
	tests := []struct {
		newest  string
		overlap time.Duration
		want    string
	}{
		{"2026-01-15T09:30:05Z", 5 * time.Second, "2026-01-15T09:30:00Z"},
		{"2026-01-15T10:30:05+01:00", time.Minute, "2026-01-15T09:29:05Z"},
		{"1700000005.000100", 5 * time.Second, "1700000000.000100"},
		{"12", 30 * time.Second, "0"},
		{"opaque", 5 * time.Second, "opaque"},
		{"2026-01-15T09:30:05Z", 0, "2026-01-15T09:30:05Z"},
		{"2026-01-15T09:30:05.120-0500", 5 * time.Second, "2026-01-15T09:30:00.120-0500"},
		{"2026-01-15T09:30:05-0500", time.Minute, "2026-01-15T09:29:05-0500"},
	}
	for _, tt := range tests {
		if got := sinceRequest(tt.newest, tt.overlap); got != tt.want {
			t.Errorf("sinceRequest(%q, %v) = %q, want %q", tt.newest, tt.overlap, got, tt.want)
		}
	}
	if compareSince("2026-01-15T10:00:00+01:00", "2026-01-15T09:30:00Z") >= 0 {
		t.Error("times compare as instants")
	}
	if compareSince("10.5", "9.75") <= 0 {
		t.Error("decimals compare as numbers")
	}
}

func TestNextLink(t *testing.T) {
	tests := map[string]string{
		`<https://a.example/x?page=2>; rel="next", <https://a.example/x?page=9>; rel="last"`: "https://a.example/x?page=2",
		`<https://a.example/x?page=9>; rel="last"`:                                           "",
		`<https://a.example/x?p=3>; rel="prev next"`:                                         "https://a.example/x?p=3",
		`garbage`:                 "",
		`<unterminated; rel=next`: "",
		// A comma inside the target or a quoted parameter doesn't split the value.
		`<https://a.example/x?ids=1,2&page=2>; rel="next"`:                                   "https://a.example/x?ids=1,2&page=2",
		`<https://a.example/y>; title="a, b"; rel="last", <https://a.example/z>; rel="next"`: "https://a.example/z",
		// Relative targets resolve against the answer's URL.
		`</api/x?page=2>; rel="next"`: "https://a.example/api/x?page=2",
		`<?page=3>; rel="next"`:       "https://a.example/api/x?page=3",
	}
	for in, want := range tests {
		if got := nextLink(http.Header{"Link": {in}}, "https://a.example/api/x?page=1"); got != want {
			t.Errorf("nextLink(%q) = %q, want %q", in, got, want)
		}
	}
	if got := nextLink(http.Header{"Link": {`</x>; rel="next"`}}, ""); got != "" {
		t.Errorf("a relative target without a base: %q", got)
	}
}

func TestCursorAndSeenEncoding(t *testing.T) {
	spec := sinceSpec()
	c := Cursor{V: 1, Kind: manifest.CursorSince, Value: ts(1), Full: true}
	b, err := c.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if got, err := DecodeCursor(b, spec); err != nil || got != c {
		t.Fatalf("round trip %+v %v", got, err)
	}
	for _, bad := range []string{`{}`, `{"v":1,"k":"token"}`, `{"v":1,"k":"since","x":1}`, `[]`, `{"v":2,"k":"since"}`} {
		if _, err := DecodeCursor([]byte(bad), spec); !errors.Is(err, ErrCursor) {
			t.Errorf("DecodeCursor(%s): %v", bad, err)
		}
	}
	off := spec
	off.Cursor.Kind = manifest.CursorOffset
	if _, err := DecodeCursor([]byte(`{"v":1,"k":"offset","val":"-1"}`), off); !errors.Is(err, ErrCursor) {
		t.Error("negative offset accepted")
	}
	if _, err := DecodeCursor([]byte(`{"v":1,"k":"offset","next":"x"}`), off); !errors.Is(err, ErrCursor) {
		t.Error("an offset cursor with a continuation accepted")
	}
	s := NewSeen(3)
	s.Add(Item{ID: "1", Version: "a"}, Item{ID: "2", Version: "a"}, Item{ID: "3", Version: "a"}, Item{ID: "4", Version: "a"}, Item{ID: "", Version: "x"}, Item{ID: strings.Repeat("x", 600), Version: "a"})
	if s.Len() != 3 || s.Has(Item{ID: "1", Version: "a"}) || !s.Has(Item{ID: "4", Version: "a"}) {
		t.Fatalf("bounded seen-set: %d", s.Len())
	}
	enc, _ := s.Encode()
	back, err := DecodeSeen(enc, 3)
	if err != nil || back.Len() != 3 || !back.Has(Item{ID: "2", Version: "a"}) {
		t.Fatalf("seen round trip: %v", err)
	}
	if _, err := DecodeSeen([]byte(`{"a":1}`), 3); !errors.Is(err, ErrSeen) {
		t.Fatal("bad seen-set accepted")
	}
}

// A token cursor with a start request gets its first token without a listing, and gets a new one (with a gap)
// when the token expires; nothing is delivered for either.
func TestTokenStartRequest(t *testing.T) {
	svc := &tokenService{epoch: 1}
	svc.log = append(svc.log, issue{ID: 1, Updated: ts(1)})
	d := &doerFunc{fn: func(r Request) (Response, error) {
		if r.Path == "/users/me/profile" {
			return jsonResp(map[string]any{"historyId": fmt.Sprintf("%d.%d", svc.epoch, len(svc.log))}), nil
		}
		return svc.do(r)
	}}
	p := newPoller(tokenSpec(), map[string]any{"calendar": "c"})
	st := &StartRequest{Request: manifest.PollRequest{Method: "GET", Path: "/users/me/profile"}, From: "/historyId"}
	poll := func() Result {
		res, err := Run(context.Background(), d, Poll{Spec: p.spec, Args: p.args, Cursor: p.cur, Seen: p.seen, Start: st})
		if err != nil {
			t.Fatal(err)
		}
		p.cur = res.Cursor
		return res
	}
	if res := poll(); !res.Empty() || !res.Primed || p.cur.Value != "1.1" || d.reqs[0].Path != "/users/me/profile" {
		t.Fatalf("start: %+v cursor %+v", res, p.cur)
	}
	svc.log = append(svc.log, issue{ID: 2, Updated: ts(2)})
	if got := ids(t, poll().Pages, "/items"); !slices.Equal(got, []string{"2"}) {
		t.Fatalf("after start %v", got)
	}
	svc.epoch = 2
	if res := poll(); !res.Gap || res.Primed || len(res.Pages) != 0 || p.cur.Value != "2.2" {
		t.Fatalf("expired: %+v cursor %+v", res, p.cur)
	}
	if q := d.reqs[1].Query; q != "syncToken=1.1" {
		t.Fatalf("token request %q", q)
	}
	if q := d.reqs[0].Query; q != "" {
		t.Fatalf("start request query %q", q)
	}
}

func TestCheckArgs(t *testing.T) {
	spec := sinceSpec()
	if err := CheckArgs(spec, map[string]any{"project": uint64(42)}); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]any{{}, {"project": ""}, {"project": map[string]any{"a": 1}}, {"project": []any{[]any{1}}}} {
		if err := CheckArgs(spec, args); !errors.Is(err, ErrTemplate) {
			t.Errorf("CheckArgs(%v) = %v", args, err)
		}
	}
}

// TestBodyEscaping checks that placeholders in a JSON body are filled as JSON string content: quotes, backslashes,
// control characters and placeholder-like text in a value stay inside their string and are never expanded again.
// Arguments reach a GraphQL document only as variables.
func TestBodyEscaping(t *testing.T) {
	spec := manifest.WatchSpec{Op: "x.issue.list@1",
		Request: manifest.PollRequest{Method: "POST", Path: "/graphql",
			Body: json.RawMessage(`{"query":"query($team: String!) { issues(filter: {team: {key: {eq: $team}}}) { id } }","variables":{"team":"{args.team}","since":"{cursor.since}"},"note":"team {args.team}!"}`)},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/data/*/updatedAt"},
		Item:   manifest.PollItem{List: "/data", ID: "/id", Version: "/updatedAt"},
		Pages:  manifest.PollPages{Style: manifest.PagesNone}}
	for _, team := range []string{`a"b`, `a\"}, "x": 1, "y": "`, "line\nbreak\u0000", `{args.team}{cursor.since}`, "</script>\u2028"} {
		d := &doerFunc{fn: func(Request) (Response, error) { return jsonResp(map[string]any{"data": []any{}}), nil }}
		if _, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"team": team}, Cursor: Start(spec)}); err != nil {
			t.Fatal(err)
		}
		var b struct {
			Query     string         `json:"query"`
			Variables map[string]any `json:"variables"`
			Note      string         `json:"note"`
		}
		dec := json.NewDecoder(bytes.NewReader(d.reqs[0].Body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&b); err != nil {
			t.Fatalf("%q: body %s: %v", team, d.reqs[0].Body, err)
		}
		// The first poll has no since value yet: the variable is left out, not sent as null.
		if _, has := b.Variables["since"]; b.Variables["team"] != team || len(b.Variables) != 1 || has || b.Note != "team "+team+"!" {
			t.Fatalf("%q: variables %v note %q", team, b.Variables, b.Note)
		}
		if !strings.HasPrefix(b.Query, "query($team") {
			t.Fatalf("%q: query %q", team, b.Query)
		}
	}
}

// TestBodyGraphQLDocument checks that no placeholder may appear in a GraphQL document, whole or inside its text,
// and that a typed argument is never an object.
func TestBodyGraphQLDocument(t *testing.T) {
	for _, body := range []string{
		`{"query":"{ issues(filter: {team: {eq: \"{args.team}\"}}) { id } }"}`,
		`{"query":"{args.team}"}`,
		`{"query":"{ issues(updatedAt: {gt: \"{cursor.since}\"}) { id } }"}`,
		`[{"query":"{ x(id: {args.team}) }"}]`,
	} {
		if err := BodyPlaceholderError([]byte(body)); !errors.Is(err, ErrTemplate) {
			t.Errorf("%s: %v", body, err)
		}
		spec := manifest.WatchSpec{Op: "x.issue.list@1",
			Request: manifest.PollRequest{Method: "POST", Path: "/graphql", Body: json.RawMessage(body)},
			Cursor:  manifest.PollCursor{Kind: manifest.CursorSince, From: "/data/*/u"},
			Item:    manifest.PollItem{List: "/data", ID: "/id", Version: "/u"},
			Pages:   manifest.PollPages{Style: manifest.PagesNone}}
		if err := CheckArgs(spec, map[string]any{"team": "T"}); !errors.Is(err, ErrTemplate) {
			t.Errorf("%s: CheckArgs %v", body, err)
		}
	}
	if err := BodyPlaceholderError([]byte(`{"query":"{ a { b } }","variables":{"t":"{args.team}"}}`)); err != nil {
		t.Fatal(err)
	}
	spec := manifest.WatchSpec{Op: "x.issue.list@1",
		Request: manifest.PollRequest{Method: "POST", Path: "/graphql", Body: json.RawMessage(`{"variables":{"t":"{args.team}"}}`)},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorSince, From: "/data/*/u"},
		Item:    manifest.PollItem{List: "/data", ID: "/id", Version: "/u"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone}}
	if err := CheckArgs(spec, map[string]any{"team": map[string]any{"x": 1}}); !errors.Is(err, ErrTemplate) {
		t.Fatalf("an object argument: %v", err)
	}
	if err := CheckArgs(spec, map[string]any{"team": []any{"a", "b"}}); err != nil {
		t.Fatalf("a list argument: %v", err)
	}
}

// TestPathArgs refuses path arguments a fence would never pass: dot segments and slashes.
func TestPathArgs(t *testing.T) {
	spec := manifest.WatchSpec{Op: "x.issue.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/projects/{args.p}/issues"},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorSince, From: "/*/u"},
		Item:    manifest.PollItem{ID: "/id", Version: "/u"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone}}
	for _, p := range []string{"..", ".", "a/b", `a\b`, ""} {
		if err := CheckArgs(spec, map[string]any{"p": p}); !errors.Is(err, ErrTemplate) {
			t.Errorf("%q: %v", p, err)
		}
	}
	if err := CheckArgs(spec, map[string]any{"p": "a b%"}); err != nil {
		t.Fatal(err)
	}
}

func TestCompareSinceAcrossOffsets(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"2026-01-15T09:30:05.000-0500", "2026-01-15T14:30:05Z", 0},
		{"2026-01-15T09:30:06.000-0500", "2026-01-15T10:30:05.000-0400", 1}, // later instant, smaller text
		{"2026-01-15T09:30:05-0500", "2026-01-15T09:30:05.001-0500", -1},
	} {
		if got := compareSince(tc.a, tc.b); got != tc.want {
			t.Errorf("compareSince(%s, %s) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
}

// TestSinceRender covers start_s and the relative rendering: a first poll reads start_s back, later polls send
// whole minutes from the newest value less the overlap, rounded up, so the window never starts late.
func TestSinceRender(t *testing.T) {
	now := time.Date(2026, 1, 15, 15, 0, 0, 0, time.UTC)
	base := func(render string, startS int) manifest.WatchSpec {
		return manifest.WatchSpec{Op: "x.issue.list@1",
			Request: manifest.PollRequest{Method: "GET", Path: "/search", Query: map[string]string{"jql": "updated >= {cursor.since}"}},
			Cursor:  manifest.PollCursor{Kind: manifest.CursorSince, From: "/issues/*/updated", OverlapS: 30, Render: render, StartS: startS},
			Item:    manifest.PollItem{List: "/issues", ID: "/id", Version: "/updated"},
			Pages:   manifest.PollPages{Style: manifest.PagesNone}}
	}
	for _, tc := range []struct {
		name   string
		spec   manifest.WatchSpec
		value  string
		want   string
		failed bool
	}{
		{"absolute start", base("", 0), "", "", false},
		{"absolute start_s", base(manifest.RenderAbsolute, 3600), "", "2026-01-15T14:00:00Z", false},
		{"relative start_s", base(manifest.RenderRelativeMinutes, 90), "", "-2m", false},
		{"relative newest", base(manifest.RenderRelativeMinutes, 60), "2026-01-15T09:55:00.000-0500", "-6m", false},
		{"relative rounds up", base(manifest.RenderRelativeMinutes, 60), "2026-01-15T14:58:31Z", "-2m", false},
		{"relative at least 1", base(manifest.RenderRelativeMinutes, 60), "2026-01-15T15:00:40Z", "-1m", false},
		{"relative non-time", base(manifest.RenderRelativeMinutes, 60), "1700000000", "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := &doerFunc{fn: func(Request) (Response, error) { return jsonResp(map[string]any{"issues": []any{}}), nil }}
			cur := Start(tc.spec)
			cur.Value = tc.value
			_, err := Run(context.Background(), d, Poll{Spec: tc.spec, Cursor: cur, Now: now})
			if tc.failed {
				if !errors.Is(err, ErrTemplate) || len(d.reqs) != 0 {
					t.Fatalf("err %v, %d requests", err, len(d.reqs))
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			q, _ := url.ParseQuery(d.reqs[0].Query)
			want := "updated >= " + tc.want
			if tc.want == "" {
				want = "updated >= "
			}
			if got := q.Get("jql"); got != want {
				t.Fatalf("jql %q, want %q", got, want)
			}
		})
	}
}

// TestDescendingListingGap: a since listing that goes newest first and stops at the page limit reports a gap (the
// older items on the unread pages are behind the next poll's since value); an ascending one doesn't.
func TestDescendingListingGap(t *testing.T) {
	for _, desc := range []bool{false, true} {
		svc := &issueService{perPage: 2, desc: desc}
		for i := 1; i <= 9; i++ {
			svc.put(i, i, "t")
		}
		spec := sinceSpec()
		spec.Pages.Max = 2
		p := newPoller(spec, map[string]any{"project": 7})
		res := p.poll(t, &doerFunc{fn: svc.do})
		if res.Gap != desc {
			t.Fatalf("desc %v: gap %v", desc, res.Gap)
		}
	}
	// Under the page limit the order doesn't matter: everything was read.
	svc := &issueService{perPage: 5, desc: true}
	for i := 1; i <= 4; i++ {
		svc.put(i, i, "t")
	}
	p := newPoller(sinceSpec(), map[string]any{"project": 7})
	if res := p.poll(t, &doerFunc{fn: svc.do}); res.Gap || len(res.Items) != 4 {
		t.Fatalf("a complete descending listing: gap %v, %d items", res.Gap, len(res.Items))
	}
}

// TestDeclaredDescending: a listing declared newest first (cursor order descending, no time filter) reads until it
// passes the floor, the committed value less the overlap: complete then, a gap when it stops at pages.max first
// (once per cursor value), and items below the floor are never delivered again, even after the seen-set is pruned.
func TestDeclaredDescending(t *testing.T) {
	svc := &issueService{perPage: 2, desc: true}
	for i := 1; i <= 9; i++ {
		svc.put(i, i*10, "t")
	}
	spec := sinceSpec() // overlap_s 5
	spec.Request.Query = map[string]string{"sort": "desc"}
	spec.Cursor.Order = manifest.OrderDescending
	spec.Pages.Max = 3
	p := newPoller(spec, map[string]any{"project": 7})
	d := &doerFunc{fn: svc.do}
	step := func(name string, wantIDs []string, wantGap bool, wantReqs int) {
		t.Helper()
		res := p.poll(t, d)
		PruneSeen(p.spec, p.cur, p.seen)
		got := ids(t, res.Pages, "")
		slices.Sort(got)
		slices.Sort(wantIDs)
		if !slices.Equal(got, wantIDs) || res.Gap != wantGap || res.Requests != wantReqs {
			t.Fatalf("%s: items %v gap %v after %d requests; want %v gap %v after %d", name, got, res.Gap,
				res.Requests, wantIDs, wantGap, wantReqs)
		}
	}
	// A new source without start_s doesn't replay history: it reads the newest page to seed its cursor and
	// delivers nothing; the items it read are seen, so the next poll's overlap doesn't deliver them.
	step("start", nil, false, 1)
	if p.cur.Value != ts(90) || p.cur.Full || p.cur.Next != "" || p.cur.Gapped {
		t.Fatalf("cursor %+v", p.cur)
	}
	// Three new items: the poll reads on past the committed value (90) until a value below the floor (85).
	for i := 10; i <= 12; i++ {
		svc.put(i, i*10, "t")
	}
	step("past the floor", []string{"12", "11", "10"}, false, 3)
	// One new item: the second page passes the floor (115).
	svc.put(13, 130, "t")
	step("two pages", []string{"13"}, false, 2)
	// A burst beyond pages.max: the poll stops above the floor, a gap.
	for i := 14; i <= 18; i++ {
		svc.put(i, i*10, "t")
	}
	step("burst", []string{"18", "17", "16", "15", "14"}, true, 3)
	if p.cur.Value != ts(180) || !p.cur.Gapped {
		t.Fatalf("cursor after the burst %+v", p.cur)
	}
	// Nothing new: no item again, though the seen-set was pruned.
	step("idle", nil, false, 1)
	if p.cur.Gapped {
		t.Fatal("a complete poll left the gap flag")
	}
	// An update moves an old item to the top: delivered once as its new version.
	svc.put(3, 190, "t")
	step("update", []string{"3"}, false, 2)
	// A row that became visible late, below the committed value (190) but inside the overlap, on the second page.
	svc.put(19, 200, "t")
	svc.put(22, 188, "t")
	step("late row in the overlap", []string{"19", "22"}, false, 2)
	// More items inside the overlap (floor 195) than pages.max pages hold: a gap, reported once for this value.
	for i, sec := range []int{196, 196, 197, 197, 198, 198, 199} {
		svc.put(30+i, sec, "t")
	}
	step("overlap beyond the pages", []string{"36", "35", "34", "33", "32"}, true, 3)
	step("same value again", nil, false, 3)
	step("and again", nil, false, 3)
	// A row that turns up late under the same value, within reach: delivered, and the gap is reported again, since
	// the listing moved under the window and more may be out of reach.
	svc.put(37, 199, "t")
	step("late row while short", []string{"37"}, true, 3)
	step("same value once more", nil, false, 3)
	// A newer item moves the cursor. Its poll still stops above the old floor (195), a gap for the new value; the
	// next poll passes the new floor (205) on its first page and is complete.
	svc.put(40, 210, "t")
	step("cursor moves", []string{"40"}, true, 3)
	step("past the new floor", nil, false, 1)
}

// TestFutureSinceValue: a value past the poll's time plus MaxFutureSkew never moves the cursor.
func TestFutureUnixSinceValue(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 31, 0, 0, time.UTC)
	spec := manifest.WatchSpec{Op: "c.m.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/m", Query: map[string]string{"oldest": "{cursor.since}"}},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorSince, From: "/messages/*/ts", Render: manifest.RenderUnix},
		Item:    manifest.PollItem{List: "/messages", ID: "/ts", Version: "/ts"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone, Max: 1}}
	ok := fmt.Sprintf("%d.000100", now.Unix()-60)
	d := &doerFunc{fn: func(Request) (Response, error) {
		return jsonResp(map[string]any{"messages": []map[string]string{{"ts": ok}, {"ts": "4102444800.000001"}}}), nil
	}}
	res, err := Run(context.Background(), d, Poll{Spec: spec, Cursor: Start(spec), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if res.Cursor.Value != ok || len(res.Items) != 2 {
		t.Fatalf("cursor %q, %d items", res.Cursor.Value, len(res.Items))
	}
}

func TestFutureSinceValue(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 31, 0, 0, time.UTC)
	svc := &issueService{}
	svc.put(1, 10, "t")
	svc.items = append(svc.items, issue{ID: 2, Updated: "2099-01-01T00:00:00Z"})
	spec := sinceSpec()
	res, err := Run(context.Background(), &doerFunc{fn: svc.do}, Poll{Spec: spec, Args: map[string]any{"project": 7}, Cursor: Start(spec), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	if res.Cursor.Value != ts(10) || len(res.Items) != 2 {
		t.Fatalf("cursor %q, %d items", res.Cursor.Value, len(res.Items))
	}
}

func TestRenderUnix(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 30, 0, 250000000, time.UTC)
	spec := manifest.WatchSpec{Op: "x.message.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/history", Query: map[string]string{"oldest": "{cursor.since}"}},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorSince, From: "/messages/*/ts", OverlapS: 2, Render: manifest.RenderUnix, StartS: 60},
		Item:    manifest.PollItem{List: "/messages", ID: "/ts", Version: "/ts"},
		Pages:   manifest.PollPages{Style: manifest.PagesNone}}
	for _, tc := range []struct{ value, want string }{
		{"", "1768469340.250000"},
		{"1768469390.000200", "1768469388.000200"},
	} {
		d := &doerFunc{fn: func(Request) (Response, error) { return jsonResp(map[string]any{"messages": []any{}}), nil }}
		cur := Start(spec)
		cur.Value = tc.value
		if _, err := Run(context.Background(), d, Poll{Spec: spec, Cursor: cur, Now: now}); err != nil {
			t.Fatal(err)
		}
		if q, _ := url.ParseQuery(d.reqs[0].Query); q.Get("oldest") != tc.want {
			t.Fatalf("value %q: oldest %q, want %q", tc.value, q.Get("oldest"), tc.want)
		}
	}
	cur := Start(spec)
	cur.Value = "2026-01-15T09:30:00Z"
	d := &doerFunc{fn: func(Request) (Response, error) { return jsonResp(map[string]any{}), nil }}
	if _, err := Run(context.Background(), d, Poll{Spec: spec, Cursor: cur, Now: now}); !errors.Is(err, ErrTemplate) {
		t.Fatalf("a non-decimal value under unix: %v", err)
	}
}

func TestPruneSeen(t *testing.T) {
	spec := sinceSpec() // overlap 5 s
	s := NewSeen(0)
	s.Add(Item{ID: "1", Version: "a", At: ts(10)}, Item{ID: "2", Version: "a", At: ts(94)},
		Item{ID: "3", Version: "a", At: ts(100)}, Item{ID: "4", Version: "a"})
	PruneSeen(spec, Cursor{V: 1, Kind: manifest.CursorSince, Value: ts(100)}, s)
	if s.Len() != 2 || s.Has(Item{ID: "1", Version: "a", At: ts(10)}) || s.Has(Item{ID: "2", Version: "a", At: ts(94)}) {
		t.Fatalf("pruned %+v", s.Items())
	}
	// Relative renderings round up to a minute: the window is a minute wider.
	spec.Cursor.Render = manifest.RenderRelativeMinutes
	s = NewSeen(0)
	s.Add(Item{ID: "2", Version: "a", At: ts(50)})
	if PruneSeen(spec, Cursor{V: 1, Kind: manifest.CursorSince, Value: ts(100)}, s); s.Len() != 1 {
		t.Fatal("pruned inside a relative window")
	}
}

func TestSeenByteBound(t *testing.T) {
	s := NewSeen(1 << 20)
	long := strings.Repeat("x", 500)
	for i := range 1000 {
		s.Add(Item{ID: strconv.Itoa(i) + long, Version: long})
	}
	enc, _ := s.Encode()
	if s.Len() >= 1000 || len(enc) > MaxSeenBytes+MaxSeenBytes/8 {
		t.Fatalf("%d entries, %d bytes", s.Len(), len(enc))
	}
	if !s.Has(Item{ID: "999" + long, Version: long}) || s.Has(Item{ID: "0" + long, Version: long}) {
		t.Fatal("the byte bound drops the oldest")
	}
}

// An answer object that leaves out the list's key has no items (a history list omits it when nothing changed); a
// list key holding a non-list, or a page that isn't an object, is still not the kind's page.
func TestMissingListIsEmpty(t *testing.T) {
	doc := func(s string) any {
		v, err := decodePage([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if items, ok := itemsOf(doc(`{"historyId":"7"}`), "/history"); !ok || len(items) != 0 {
		t.Fatalf("missing list: %v %v", items, ok)
	}
	for _, s := range []string{`{"history":"x"}`, `[1]`} {
		if _, ok := itemsOf(doc(s), "/history"); ok {
			t.Fatalf("%s accepted", s)
		}
	}
	if _, ok := itemsOf(doc(`{"a":1}`), "/a/items"); ok {
		t.Fatal("a list under a non-object accepted")
	}
}

// A listing paged by opaque tokens toward newer items may sort each page newest first (comments asked "last N,
// before the page's start"): the pages are still ascending as a whole, so a poll that stops at pages.max is no gap
// and its cursor is the newest value read. A token page older than an earlier page is a gap.
func TestTokenPagesNewestFirstWithinPage(t *testing.T) {
	spec := manifest.WatchSpec{Op: "x.c.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/c", Query: map[string]string{"since": "{cursor.since}"}},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorSince, From: "/nodes/*/at"},
		Item:    manifest.PollItem{List: "/nodes", ID: "/id", Version: "/at"},
		Pages:   manifest.PollPages{Style: manifest.PagesCursor, Max: 2, Next: "/next", Param: "before"}}
	run := func(pages map[string]string) Result {
		t.Helper()
		d := &doerFunc{fn: func(r Request) (Response, error) {
			q, _ := url.ParseQuery(r.Query)
			return Response{Status: 200, Body: []byte(pages[q.Get("before")])}, nil
		}}
		res, err := Run(context.Background(), d, Poll{Spec: spec, Cursor: Start(spec)})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	res := run(map[string]string{
		"":   `{"nodes":[{"id":"b","at":"` + ts(20) + `"},{"id":"a","at":"` + ts(10) + `"}],"next":"p2"}`,
		"p2": `{"nodes":[{"id":"d","at":"` + ts(40) + `"},{"id":"c","at":"` + ts(30) + `"}],"next":"p3"}`,
	})
	if res.Gap || res.Cursor.Value != ts(40) || !res.Cursor.Full || len(res.Items) != 4 {
		t.Fatalf("ascending pages, newest first within: gap %v cursor %+v items %d", res.Gap, res.Cursor, len(res.Items))
	}
	res = run(map[string]string{
		"":   `{"nodes":[{"id":"d","at":"` + ts(40) + `"},{"id":"c","at":"` + ts(30) + `"}],"next":"p2"}`,
		"p2": `{"nodes":[{"id":"b","at":"` + ts(20) + `"},{"id":"a","at":"` + ts(10) + `"}],"next":"p3"}`,
	})
	if !res.Gap {
		t.Fatal("descending pages cut at pages.max: no gap")
	}
}

// TestEmptyFirstPollKeepsStart: a first poll (start_s) that finds nothing keeps its start as the cursor, so an item
// that changes before the next poll, but more than start_s before it, is still listed.
func TestEmptyFirstPollKeepsStart(t *testing.T) {
	spec := sinceSpec()
	spec.Cursor.StartS = 60
	svc := &issueService{}
	res, err := Run(context.Background(), &doerFunc{fn: svc.do}, Poll{Spec: spec, Args: map[string]any{"project": 7},
		Cursor: Start(spec), Now: t0.Add(100 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if res.Cursor.Value != ts(40) || res.Gap {
		t.Fatalf("empty first poll: cursor %+v, gap %v", res.Cursor, res.Gap)
	}
	svc.put(1, 150, "changed between polls")
	res, err = Run(context.Background(), &doerFunc{fn: svc.do}, Poll{Spec: spec, Args: map[string]any{"project": 7},
		Cursor: res.Cursor, Now: t0.Add(400 * time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Items) != 1 || res.Cursor.Value != ts(150) {
		t.Fatalf("second poll: %d items, cursor %+v", len(res.Items), res.Cursor)
	}
}

// TestDeclaredDescendingStart: a new declared descending source with start_s (a Notion-like listing: newest first,
// no time filter, opaque page tokens, a continuation key left out of the first page's body because the service
// refuses a null one) reads down to now less start_s and delivers nothing older; one whose window
// holds more than pages.max pages reports a gap; the next poll goes on from the newest value.
func TestDeclaredDescendingStart(t *testing.T) {
	spec := manifest.WatchSpec{Op: "x.page.list@1",
		Request: manifest.PollRequest{Method: "POST", Path: "/search",
			Body: json.RawMessage(`{"sort":"descending","start_cursor":"{cursor.page}"}`)},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/results/*/edited", OverlapS: 5,
			Order: manifest.OrderDescending, StartS: 30},
		Item:  manifest.PollItem{List: "/results", ID: "/id", Version: "/edited"},
		Pages: manifest.PollPages{Style: manifest.PagesCursor, Max: 3, Next: "/next_cursor"}}
	type row struct {
		ID     string `json:"id"`
		Edited string `json:"edited"`
	}
	var rows []row // newest first
	put := func(id string, sec int) { rows = append([]row{{id, ts(sec)}}, rows...) }
	for i := 1; i <= 9; i++ {
		put(strconv.Itoa(i), i*10)
	}
	d := &doerFunc{fn: func(r Request) (Response, error) {
		var b map[string]json.RawMessage
		if err := json.Unmarshal(r.Body, &b); err != nil {
			return Response{}, err
		}
		// Like Notion, refuse a null or empty continuation: without a token the key is left out.
		from := 0
		if raw, ok := b["start_cursor"]; ok {
			var start string
			if err := json.Unmarshal(raw, &start); err != nil || start == "" {
				return Response{Status: 400, Body: []byte(`{"code":"validation_error"}`)}, nil
			}
			from, _ = strconv.Atoi(start)
		}
		to := min(from+2, len(rows))
		out := map[string]any{"results": rows[from:to], "next_cursor": nil}
		if to < len(rows) {
			out["next_cursor"] = strconv.Itoa(to)
		}
		return jsonResp(out), nil
	}}
	run := func(cur Cursor, seen *Seen, now time.Time) Result {
		t.Helper()
		res, err := Run(context.Background(), d, Poll{Spec: spec, Cursor: cur, Seen: seen, Now: now})
		if err != nil {
			t.Fatal(err)
		}
		seen.Add(res.Items...)
		return res
	}
	// now t0+95, start t0+65: rows 9, 8 and 7; the second page passes the start.
	seen := NewSeen(0)
	res := run(Start(spec), seen, t0.Add(95*time.Second))
	if got := ids(t, res.Pages, "/results"); !slices.Equal(got, []string{"9", "8", "7"}) || res.Gap || res.Requests != 2 {
		t.Fatalf("first poll: %v gap %v after %d requests", got, res.Gap, res.Requests)
	}
	if res.Cursor.Value != ts(90) {
		t.Fatalf("cursor %+v", res.Cursor)
	}
	put("10", 100)
	res = run(res.Cursor, seen, t0.Add(105*time.Second))
	if got := ids(t, res.Pages, "/results"); !slices.Equal(got, []string{"10"}) || res.Gap {
		t.Fatalf("second poll: %v gap %v", got, res.Gap)
	}
	// A wider start (t0+35 at t0+105): more rows in the window than three pages hold, a gap.
	spec.Cursor.StartS = 70
	res = run(Start(spec), NewSeen(0), t0.Add(105*time.Second))
	if got := ids(t, res.Pages, "/results"); len(got) != 6 || !res.Gap || res.Requests != 3 {
		t.Fatalf("wide start: %v gap %v after %d requests", got, res.Gap, res.Requests)
	}
}

// variantSpec is sinceSpec with two request variants: the account's assigned issues across projects, and those of
// one project.
func variantSpec() manifest.WatchSpec {
	spec := sinceSpec()
	spec.Variants = []manifest.PollVariant{
		{When: map[string]string{"involvement": "assignee"}, Request: manifest.PollRequest{Method: "GET", Path: "/api/issues",
			Query: map[string]string{"updated_after": "{cursor.since}", "scope": "assigned_to_me"}}},
		{When: map[string]string{"involvement": "assignee", "project": manifest.VariantAny}, Request: manifest.PollRequest{
			Method: "GET", Path: "/api/projects/{args.project}/issues",
			Query: map[string]string{"updated_after": "{cursor.since}", "scope": "assigned_to_me"}}},
	}
	return spec
}

// A source's request is the variant that names exactly its arguments, else the kind's own request when its
// arguments are exactly that request's; anything else fills no request, so a source is never polled with a request
// that drops one of its arguments.
func TestForArgsVariants(t *testing.T) {
	spec := variantSpec()
	cases := []struct {
		args map[string]any
		path string // "" means refused
	}{
		{map[string]any{"project": int64(42)}, "/api/projects/{args.project}/issues"},
		{map[string]any{"involvement": "assignee"}, "/api/issues"},
		{map[string]any{"involvement": "assignee", "project": "42"}, "/api/projects/{args.project}/issues"},
		{map[string]any{"involvement": "reviewer"}, ""},
		{map[string]any{"involvement": "assignee", "label": "x"}, ""},
		{map[string]any{"project": int64(42), "involvement": "reviewer"}, ""},
		{map[string]any{"project": int64(42), "extra": true}, ""},
		{map[string]any{"involvement": []any{"assignee"}}, ""},
		{map[string]any{"involvement": map[string]any{"a": "assignee"}}, ""},
		{map[string]any{}, ""},
	}
	for _, c := range cases {
		got, err := ForArgs(spec, c.args)
		if c.path == "" {
			if !errors.Is(err, ErrTemplate) {
				t.Errorf("ForArgs(%v) = %v, %v; want ErrTemplate", c.args, got.Request.Path, err)
			}
			if err := CheckArgs(spec, c.args); !errors.Is(err, ErrTemplate) {
				t.Errorf("CheckArgs(%v) = %v", c.args, err)
			}
			continue
		}
		if err != nil || got.Request.Path != c.path || got.Variants != nil {
			t.Errorf("ForArgs(%v) = %q, %v; want %q", c.args, got.Request.Path, err, c.path)
		}
	}
	// Without variants nothing changes: a spec whose request leaves an argument unused keeps its behaviour.
	plain := sinceSpec()
	if got, err := ForArgs(plain, map[string]any{"project": 1, "unused": "x"}); err != nil || got.Request.Path != plain.Request.Path {
		t.Errorf("no variants: %v, %v", got.Request.Path, err)
	}
	// A variant that takes any project but polls without it (a manifest that didn't pass lint) is refused at run
	// time too: the watch {project, involvement} would otherwise poll every project.
	leak := variantSpec()
	leak.Variants[1].Request.Path = "/api/issues"
	if _, err := ForArgs(leak, map[string]any{"involvement": "assignee", "project": "42"}); !errors.Is(err, ErrTemplate) {
		t.Errorf("a variant leaving project out: %v", err)
	}
	if err := CheckArgs(leak, map[string]any{"involvement": "assignee", "project": "42"}); !errors.Is(err, ErrTemplate) {
		t.Errorf("CheckArgs of a variant leaving project out: %v", err)
	}
	// A kind with a cursor start request takes no variants.
	started := variantSpec()
	started.Cursor.Start = &manifest.PollStart{Request: manifest.PollRequest{Method: "GET", Path: "/api/issues"}, From: "/token"}
	if _, err := ForArgs(started, map[string]any{"involvement": "assignee"}); !errors.Is(err, ErrTemplate) {
		t.Errorf("variants with a start request: %v", err)
	}
	// A variant whose method differs from the kind's (a manifest that didn't pass lint) is refused.
	bad := variantSpec()
	bad.Variants[0].Request.Method = "POST"
	if _, err := ForArgs(bad, map[string]any{"involvement": "assignee"}); !errors.Is(err, ErrTemplate) {
		t.Errorf("method mismatch: %v", err)
	}
}

// Run polls the variant's request.
func TestRunPollsVariant(t *testing.T) {
	d := &doerFunc{fn: func(Request) (Response, error) { return jsonResp([]issue{{ID: 1, Updated: ts(0)}}), nil }}
	spec := variantSpec()
	res, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"involvement": "assignee"}, Cursor: Start(spec), Seen: NewSeen(0)})
	if err != nil || len(res.Pages) != 1 {
		t.Fatalf("Run = %+v, %v", res, err)
	}
	if r := d.reqs[0]; r.Path != "/api/issues" || !strings.Contains(r.Query, "scope=assigned_to_me") {
		t.Errorf("request = %s?%s", r.Path, r.Query)
	}
	if _, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"involvement": "x"}, Cursor: Start(spec)}); !errors.Is(err, ErrTemplate) {
		t.Errorf("unmatched arguments: %v", err)
	}
}

// TestStartCountsFromBorn: a since cursor without a value starts start_s before the source's creation (Poll.Born),
// in every render; without a creation time, or with one after the poll, start_s before the poll.
func TestStartCountsFromBorn(t *testing.T) {
	now := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	born := now.Add(-time.Hour)
	for _, tc := range []struct {
		render string
		born   time.Time
		want   string
	}{
		{"", born, "2026-03-01T10:55:00Z"},
		{"", time.Time{}, "2026-03-01T11:55:00Z"},
		{"", now.Add(time.Minute), "2026-03-01T11:55:00Z"},
		{manifest.RenderUnixMs, born, strconv.FormatInt(born.Add(-5*time.Minute).UnixMilli(), 10)},
		{manifest.RenderRelativeMinutes, born, "-65m"},
	} {
		spec := sinceSpec()
		spec.Cursor.StartS, spec.Cursor.Render = 300, tc.render
		var got string
		d := &doerFunc{fn: func(r Request) (Response, error) {
			q, _ := url.ParseQuery(r.Query)
			got = q.Get("updated_after")
			return Response{Status: 200, Body: []byte(`[]`)}, nil
		}}
		res, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"project": 1}, Cursor: Start(spec),
			Seen: NewSeen(0), Now: now, Born: tc.born})
		if err != nil || got != tc.want {
			t.Errorf("render %q born %v: since %q %v, want %q", tc.render, tc.born, got, err, tc.want)
		}
		if tc.render == "" && res.Cursor.Value != tc.want {
			t.Errorf("born %v: an empty first poll keeps %q, want its start %q", tc.born, res.Cursor.Value, tc.want)
		}
	}
}
