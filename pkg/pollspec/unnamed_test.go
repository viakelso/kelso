package pollspec

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/manifest"
)

func testDigest(_ context.Context, b []byte) ([]byte, error) {
	h := sha256.Sum256(b)
	return h[:], nil
}

// unnamedSource polls a listing over and over as the broker does: cursor, seen-set and unnamed items of one poll go into
// the next, the last through their encoding.
type unnamedSource struct {
	t     *testing.T
	p     Poll
	now   time.Time
	items []any
}

func newUnnamedSource(t *testing.T, kind string) *unnamedSource {
	spec := manifest.WatchSpec{Op: "sample.issue.list@1", Request: manifest.PollRequest{Method: "GET", Path: "/issues"},
		Cursor: manifest.PollCursor{Kind: kind}, Item: manifest.PollItem{ID: "/id", Version: "/updated_at", VersionOrder: manifest.VersionTime}}
	switch kind {
	case manifest.CursorSince:
		spec.Cursor.From, spec.Cursor.OverlapS = "/*/updated_at", 60
		spec.Request.Query = map[string]string{"updated_after": "{cursor.since}"}
	case manifest.CursorOffset:
		spec.Cursor.From = "/*/id"
	}
	return &unnamedSource{t: t, now: t0, p: Poll{Spec: spec, Cursor: Start(spec), Seen: NewSeen(0), Digest: testDigest}}
}

// poll returns the number of items delivered, and whether the poll says gap itself.
func (s *unnamedSource) poll() (int, bool) {
	s.t.Helper()
	s.now = s.now.Add(20 * time.Second)
	s.p.Now = s.now
	res, err := Run(context.Background(), &doerFunc{fn: func(Request) (Response, error) { return jsonResp(s.items), nil }}, s.p)
	if err != nil {
		s.t.Fatal(err)
	}
	n := 0
	for _, pg := range res.Pages {
		doc, err := decodePage(pg)
		if err != nil {
			s.t.Fatal(err)
		}
		n += len(doc.([]any))
	}
	enc, err := res.Unnamed.Encode()
	if err != nil {
		s.t.Fatal(err)
	}
	s.p.Cursor, s.p.Unnamed = res.Cursor, DecodeUnnamed(enc)
	s.p.Unnamed.Owed = res.Unnamed.Owed // stored apart
	if s.p.Spec.Cursor.Kind != manifest.CursorOffset {
		s.p.Seen.Add(res.Items...)
		PruneSeen(s.p.Spec, s.p.Cursor, s.p.Seen)
	}
	return n, res.Gap
}

func (s *unnamedSource) want(items int, gap bool, when string) {
	s.t.Helper()
	if n, g := s.poll(); n != items || g != gap {
		s.t.Fatalf("%s: %d items, gap %v; want %d, %v", when, n, g, items, gap)
	}
}

// TestUnnamedDeliveredOnce: an item the seen-set can't hold is delivered at one poll and not at every one that lists it,
// whatever the cursor; when its content changes it is delivered again.
func TestUnnamedDeliveredOnce(t *testing.T) {
	long := strings.Repeat("x", MaxSeenIDBytes+1)
	for _, kind := range []string{manifest.CursorSince, manifest.CursorETag, manifest.CursorOffset} {
		for name, bad := range map[string]func(title string) any{
			"no id":        func(s string) any { return map[string]any{"title": s, "updated_at": ts(0)} },
			"long id":      func(s string) any { return map[string]any{"id": long, "title": s, "updated_at": ts(0)} },
			"long version": func(s string) any { return map[string]any{"id": 1, "title": s, "updated_at": long} },
			"no version":   func(s string) any { return map[string]any{"id": 1, "title": s} },
			"bad version":  func(s string) any { return map[string]any{"id": 1, "title": s, "updated_at": "soon"} },
		} {
			t.Run(kind+"/"+name, func(t *testing.T) {
				s := newUnnamedSource(t, kind)
				s.items = []any{bad("one"), bad("one")}
				s.want(1, false, "first poll")
				for range 400 { // longer than UnnamedGapEvery
					s.want(0, false, "listed again")
				}
				s.items = []any{bad("two")}
				s.want(1, false, "changed")
				s.want(0, false, "listed again after the change")
			})
		}
	}
}

// TestUnnamedFull: more items without an id than a source remembers give one gap an hour, also when each poll lists
// other ones, and none once they are gone. Items with an id are delivered meanwhile.
func TestUnnamedFull(t *testing.T) {
	for _, changing := range []bool{false, true} {
		t.Run(fmt.Sprintf("changing=%v", changing), func(t *testing.T) {
			s := newUnnamedSource(t, manifest.CursorETag)
			list := func(poll int) {
				s.items = nil
				for i := range MaxUnnamed + 10 {
					title := fmt.Sprint(i)
					if changing {
						title = fmt.Sprint(poll, "/", i)
					}
					s.items = append(s.items, map[string]any{"title": title})
				}
			}
			list(0)
			s.want(MaxUnnamed, true, "first poll")
			var gaps []time.Time
			for i := 1; i <= 3*180+1; i++ { // three hours
				list(i)
				n, gap := s.poll()
				if n != 0 {
					t.Fatalf("poll %d delivers %d items of a full list", i, n)
				}
				if gap {
					gaps = append(gaps, s.now)
				}
			}
			if len(gaps) != 3 {
				t.Fatalf("%d gaps in three hours: %v", len(gaps), gaps)
			}
			s.items = append(s.items, map[string]any{"id": 1, "updated_at": ts(0)})
			s.want(1, false, "an item with an id")
			s.items = nil
			quiet := 0
			for range 3 * 180 {
				if _, gap := s.poll(); gap {
					quiet++
				}
			}
			if quiet > 1 { // what was left out before they went
				t.Fatalf("%d gaps after the items are gone", quiet)
			}
			s.items = []any{map[string]any{"title": "new"}}
			s.want(1, false, "a new item later")
		})
	}
}

// TestUnnamedLeftOutIsReported: an item left out while the list is full is reported within the hour even if the service
// lists it only once.
func TestUnnamedLeftOutIsReported(t *testing.T) {
	s := newUnnamedSource(t, manifest.CursorETag)
	for i := range MaxUnnamed + 1 {
		s.items = append(s.items, map[string]any{"title": fmt.Sprint(i)})
	}
	s.want(MaxUnnamed, true, "first poll")
	kept := s.items[:MaxUnnamed-1]
	s.items = append(kept[:len(kept):len(kept)], map[string]any{"title": "once"})
	s.want(0, false, "within the hour")
	s.items = kept
	gaps := 0
	for range 200 {
		if _, gap := s.poll(); gap {
			gaps++
		}
	}
	if gaps != 1 {
		t.Fatalf("%d gaps for an item left out, want 1", gaps)
	}
}

// TestUnnamedPrime: a source that only takes its start delivers no item without an id either, and not at the next poll.
func TestUnnamedPrime(t *testing.T) {
	s := newUnnamedSource(t, manifest.CursorETag)
	s.p.Born = t0
	s.items = []any{map[string]any{"title": "history"}}
	s.want(0, false, "priming")
	s.want(0, false, "listed again")
	s.items = append(s.items, map[string]any{"title": "news"})
	s.want(1, false, "a new one")
}

// TestUnnamedDigestFails: without a digest nothing says whether the item is new, so the poll fails and keeps its place.
func TestUnnamedDigestFails(t *testing.T) {
	s := newUnnamedSource(t, manifest.CursorETag)
	broken := errors.New("no key")
	s.p.Digest = func(context.Context, []byte) ([]byte, error) { return nil, broken }
	res, err := Run(context.Background(), &doerFunc{fn: func(Request) (Response, error) {
		return jsonResp([]any{map[string]any{"title": "x"}}), nil
	}}, s.p)
	if !errors.Is(err, broken) || len(res.Pages) != 0 {
		t.Fatalf("%v, %d pages", err, len(res.Pages))
	}
}

// TestSinceValueOfAnotherForm: an item whose time isn't one doesn't move the cursor to a value no request can ask from,
// and is delivered once, though as text it sorts before the overlap's start.
func TestSinceValueOfAnotherForm(t *testing.T) {
	for _, bad := range []string{"01/15/2026", "yesterday"} {
		s := newUnnamedSource(t, manifest.CursorSince)
		s.items = []any{issue{ID: 1, Updated: ts(0)}}
		s.want(1, false, "a good item")
		s.items = append(s.items, issue{ID: 2, Updated: bad})
		s.want(1, false, "a bad time")
		s.want(0, false, "listed again")
		if s.p.Cursor.Value != ts(0) {
			t.Fatalf("cursor %q", s.p.Cursor.Value)
		}
		for _, items := range [][]any{{issue{ID: 2, Updated: bad}, issue{ID: 1, Updated: ts(0)}}, {issue{ID: 1, Updated: ts(0)}, issue{ID: 2, Updated: bad}}} {
			s = newUnnamedSource(t, manifest.CursorSince)
			s.items = items
			s.want(2, false, "both at the first poll")
			if s.p.Cursor.Value != ts(0) {
				t.Fatalf("cursor after the first poll %q", s.p.Cursor.Value)
			}
		}
	}
}

func TestDecodeUnnamed(t *testing.T) {
	for _, b := range []string{"", "x", `{"d":[""]}`, `{"d":["` + strings.Repeat("AAAA", 40) + `"]}`,
		`{"d":[` + strings.Repeat(`"AAAA",`, MaxUnnamed) + `"AAAA"]}`} {
		if u := DecodeUnnamed([]byte(b)); len(u.Digests) != 0 || u.Full != 0 {
			t.Errorf("%.40s: %v", b, u)
		}
	}
}

// TestUnnamedInAFanOut: the same item without an id in two containers is two items, and one in an answer that wasn't
// delivered isn't taken for delivered.
func TestUnnamedInAFanOut(t *testing.T) {
	bad := `{"ok":true,"messages":[{"text":"x"}]}`
	s := &chatService{convs: []string{"D1", "D2"}, histPer: 10, msgs: map[string][]string{},
		broken: map[string]any{"D1": bad, "D2": bad}}
	p := Poll{Spec: eachSpec(8), Cursor: Start(eachSpec(8)), Seen: NewSeen(0), Now: now0, Digest: testDigest}
	poll := func() Result {
		t.Helper()
		res, err := Run(context.Background(), &doerFunc{fn: s.do}, p)
		if err != nil {
			t.Fatal(err)
		}
		p.Cursor, p.Unnamed, p.Now = res.Cursor, res.Unnamed, p.Now.Add(20*time.Second)
		return res
	}
	if res := poll(); len(res.Pages) != 2 || res.Gap {
		t.Fatalf("first poll: %d pages, gap %v", len(res.Pages), res.Gap)
	}
	for range 5 {
		if res := poll(); len(res.Pages) != 0 || res.Gap {
			t.Fatalf("listed again: %d pages, gap %v", len(res.Pages), res.Gap)
		}
	}
	// D1's first page holds a new item, its second page isn't one: nothing of D1 is delivered.
	calls := 0
	do := func(r Request) (Response, error) {
		if r.Path == "/conversations.history" && strings.Contains(r.Query, "channel=D1") {
			if calls++; calls == 2 {
				return Response{Status: 200, Body: []byte("oops")}, nil
			}
			next := ""
			if calls == 1 {
				next = "2"
			}
			return jsonResp(map[string]any{"messages": []any{map[string]any{"text": "new"}},
				"response_metadata": map[string]any{"next_cursor": next}}), nil
		}
		return s.do(r)
	}
	res, err := Run(context.Background(), &doerFunc{fn: do}, p)
	if err != nil || len(res.Pages) != 0 || !res.Gap {
		t.Fatalf("a faulty container: %v, %d pages, gap %v", err, len(res.Pages), res.Gap)
	}
	p.Unnamed = res.Unnamed
	if res, err = Run(context.Background(), &doerFunc{fn: do}, p); err != nil || len(res.Pages) != 1 {
		t.Fatalf("the container again: %v, %d pages, want the item", err, len(res.Pages))
	}
}

// TestKindWithoutVersions: where the spec names no version, an id alone is enough: a change isn't one.
func TestKindWithoutVersions(t *testing.T) {
	s := newUnnamedSource(t, manifest.CursorETag)
	s.p.Spec.Item.Version, s.p.Spec.Item.VersionOrder = "", ""
	s.items = []any{map[string]any{"id": 1, "title": "one"}}
	s.want(1, false, "first poll")
	s.items = []any{map[string]any{"id": 1, "title": "two"}}
	s.want(0, false, "changed")
	if len(s.p.Unnamed.Digests) != 0 {
		t.Fatal("remembered by its content")
	}
}

// TestVersionlessItemAlreadySeen: a stored seen-set may hold an item without its version; its next state still arrives.
func TestVersionlessItemAlreadySeen(t *testing.T) {
	s := newUnnamedSource(t, manifest.CursorETag)
	s.p.Seen.Add(Item{ID: "1"})
	s.items = []any{map[string]any{"id": 1, "title": "one"}}
	s.want(1, false, "first poll")
	s.want(0, false, "listed again")
}

// TestNumberVersions: a version that should be a number and isn't doesn't stand for the item's state.
func TestNumberVersions(t *testing.T) {
	spec := manifest.WatchSpec{Item: manifest.PollItem{ID: "/ts", Version: "/ts", VersionOrder: manifest.VersionNumber}}
	for v, want := range map[string]bool{"1768470120.000100": true, "7": true, "": false, "soon": false} {
		if got := (Item{ID: "x", Version: v}).fits(spec, ""); got != want {
			t.Errorf("%q: %v", v, got)
		}
	}
}
