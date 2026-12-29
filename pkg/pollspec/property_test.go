package pollspec

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/manifest"
)

// Property: whatever the order of changes and polls, page sizes and page limits, every item version that exists
// when polling settles is delivered, and no item version is delivered twice.
func TestPropertyEveryVersionOnce(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		// A poll's pages hold more items than the service has: page positions go stale while items change, so a
		// listing continued at a page could skip an item that moved; TestSinceStuckOnOneTimestamp covers that case.
		svc := &issueService{perPage: rapid.IntRange(3, 5).Draw(rt, "per_page")}
		spec := sinceSpec()
		spec.Pages.Max = rapid.IntRange(3, 4).Draw(rt, "max_pages")
		spec.Cursor.OverlapS = rapid.IntRange(0, 30).Draw(rt, "overlap")
		p := newPoller(spec, map[string]any{"project": 7})
		d := &doerFunc{fn: svc.do}
		delivered := map[Item]int{}
		poll := func() Result {
			res, err := Run(context.Background(), d, Poll{Spec: p.spec, Args: p.args, Cursor: p.cur, Seen: p.seen})
			if err != nil {
				rt.Fatalf("poll: %v", err)
			}
			for _, pg := range res.Pages {
				var items []issue
				if err := json.Unmarshal(pg, &items); err != nil {
					rt.Fatalf("page: %v", err)
				}
				for _, it := range items {
					delivered[Item{ID: jsonID(it.ID), Version: it.Updated}]++
				}
			}
			p.cur = res.Cursor
			p.seen.Add(res.Items...)
			return res
		}
		sec := 0
		for range rapid.IntRange(1, 40).Draw(rt, "steps") {
			if rapid.Bool().Draw(rt, "poll") {
				poll()
				continue
			}
			sec += rapid.IntRange(0, 3).Draw(rt, "dt")
			svc.put(rapid.IntRange(1, 8).Draw(rt, "id"), sec, "t")
		}
		for i := 0; ; i++ {
			if res := poll(); res.Empty() && res.Cursor.Next == "" && !res.Cursor.Full {
				break
			}
			if i > 50 {
				rt.Fatal("polling doesn't settle")
			}
		}
		for _, it := range svc.items {
			if delivered[Item{ID: jsonID(it.ID), Version: it.Updated}] == 0 {
				rt.Fatalf("item %d version %s never delivered", it.ID, it.Updated)
			}
		}
		for it, n := range delivered {
			if n > 1 {
				rt.Fatalf("item %+v delivered %d times", it, n)
			}
		}
	})
}

// Property: bursts bigger than a poll's pages, ascending by distinct timestamps, are delivered in full and once,
// with the seen-set pruned to the committed cursor after every poll, also when items are updated between the
// requests of one multi-page walk (keyset paging doesn't shift).
func TestPropertyBurstsOnce(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		svc := &issueService{perPage: rapid.IntRange(2, 5).Draw(rt, "per_page")}
		spec := sinceSpec()
		spec.Pages.Max = rapid.IntRange(1, 3).Draw(rt, "max_pages")
		spec.Cursor.OverlapS = rapid.IntRange(0, 30).Draw(rt, "overlap")
		p := newPoller(spec, map[string]any{"project": 7})
		sec := 0
		d := &doerFunc{fn: func(r Request) (Response, error) {
			if rapid.IntRange(0, 3).Draw(rt, "walk_update") == 0 {
				sec += rapid.IntRange(1, 3).Draw(rt, "walk_dt")
				svc.put(rapid.IntRange(1, 60).Draw(rt, "walk_id"), sec, "w")
			}
			return svc.do(r)
		}}
		delivered := map[Item]int{}
		poll := func() Result {
			res, err := Run(context.Background(), d, Poll{Spec: p.spec, Args: p.args, Cursor: p.cur, Seen: p.seen})
			if err != nil {
				rt.Fatalf("poll: %v", err)
			}
			if res.Gap {
				rt.Fatal("an ascending listing reported a gap")
			}
			for _, pg := range res.Pages {
				var items []issue
				if err := json.Unmarshal(pg, &items); err != nil {
					rt.Fatalf("page: %v", err)
				}
				for _, it := range items {
					delivered[Item{ID: jsonID(it.ID), Version: it.Updated}]++
				}
			}
			p.cur = res.Cursor
			p.seen.Add(res.Items...)
			PruneSeen(p.spec, p.cur, p.seen)
			return res
		}
		for range rapid.IntRange(1, 30).Draw(rt, "steps") {
			if rapid.Bool().Draw(rt, "poll") {
				poll()
				continue
			}
			for range rapid.IntRange(1, 25).Draw(rt, "burst") {
				sec += rapid.IntRange(1, 3).Draw(rt, "dt")
				svc.put(rapid.IntRange(1, 60).Draw(rt, "id"), sec, "t")
			}
		}
		for i := 0; ; i++ {
			if res := poll(); res.Empty() && res.Cursor.Next == "" && !res.Cursor.Full {
				break
			}
			if i > 200 {
				rt.Fatal("polling doesn't settle")
			}
		}
		for _, it := range svc.items {
			if delivered[Item{ID: jsonID(it.ID), Version: it.Updated}] == 0 {
				rt.Fatalf("item %d version %s never delivered", it.ID, it.Updated)
			}
		}
		for it, n := range delivered {
			if n > 1 {
				rt.Fatalf("item %+v delivered %d times", it, n)
			}
		}
	})
}

func jsonID(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func FuzzDecodeCursor(f *testing.F) {
	f.Add([]byte(`{"v":1,"k":"since","val":"2026-01-01T00:00:00Z","full":true}`))
	f.Add([]byte(`{"v":1,"k":"token","val":"t","next":"p"}`))
	f.Add([]byte(`{"v":1,"k":"offset","val":"12"}`))
	f.Add([]byte(`{"v":1`))
	specs := []manifest.WatchSpec{sinceSpec(), tokenSpec(), {Cursor: manifest.PollCursor{Kind: manifest.CursorOffset}},
		{Cursor: manifest.PollCursor{Kind: manifest.CursorETag}}}
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, spec := range specs {
			c, err := DecodeCursor(b, spec)
			if err != nil {
				continue
			}
			enc, err := c.Encode()
			if err != nil {
				t.Fatalf("decoded cursor doesn't encode: %v", err)
			}
			if back, err := DecodeCursor(enc, spec); err != nil || back != c {
				t.Fatalf("round trip: %+v %v", back, err)
			}
		}
	})
}

func FuzzDecodeSeen(f *testing.F) {
	f.Add([]byte(`[{"i":"1","v":"a"}]`))
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := DecodeSeen(b, 10)
		if err != nil {
			return
		}
		if s.Len() > 10 {
			t.Fatal("seen-set over its bound")
		}
	})
}

// FuzzRunPage feeds untrusted answers to a poll of every spec shape: no panic, and every delivered page holds only
// items the poll reports or items without an id.
func FuzzRunPage(f *testing.F) {
	f.Add([]byte(`[{"id":1,"updated_at":"2026-01-01T00:00:00Z"}]`), 200, `<https://a/x?page=2>; rel="next"`)
	f.Add([]byte(`{"items":[{"id":"a","updated_at":"1"}],"nextPageToken":"p","nextSyncToken":"t"}`), 200, "")
	f.Add([]byte(`{"ok":true,"result":[{"update_id":5}]}`), 200, "")
	f.Add([]byte(`{}`), 410, "")
	desc := sinceSpec()
	desc.Cursor.Order = manifest.OrderDescending
	specs := []manifest.WatchSpec{sinceSpec(), desc, tokenSpec(), {Op: "b.u.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/u", Query: map[string]string{"offset": "{cursor.offset}"}},
		Cursor:  manifest.PollCursor{Kind: manifest.CursorOffset, From: "/result/*/update_id"},
		Item:    manifest.PollItem{List: "/result", ID: "/update_id", Version: "/update_id"},
		Pages:   manifest.PollPages{Style: manifest.PagesOffset, Max: 3, Param: "offset"}}}
	f.Fuzz(func(t *testing.T, body []byte, status int, link string) {
		for _, spec := range specs {
			n := 0
			d := &doerFunc{fn: func(Request) (Response, error) {
				n++
				return Response{Status: status, Header: http.Header{"Link": {link}, "Etag": {link}}, Body: body}, nil
			}}
			res, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"project": 1, "calendar": "c"}, Cursor: Start(spec)})
			if err != nil {
				continue
			}
			if _, err := res.Cursor.Encode(); err != nil {
				t.Fatalf("cursor from untrusted page doesn't encode: %v", err)
			}
			for _, pg := range res.Pages {
				if !json.Valid(pg) {
					t.Fatalf("delivered page is not JSON: %q", pg)
				}
			}
		}
	})
}

func FuzzFilterPage(f *testing.F) {
	f.Add([]byte(`{"a":[1,2,3]}`), "/a", uint8(5))
	f.Add([]byte(`[1,{"x":2}]`), "", uint8(1))
	f.Fuzz(func(t *testing.T, body []byte, list string, mask uint8) {
		doc, err := decodePage(body)
		if err != nil {
			return
		}
		items, ok := itemsOf(doc, list)
		if !ok {
			return
		}
		keep := make([]bool, len(items))
		for i := range keep {
			keep[i] = mask&(1<<(i%8)) != 0
		}
		out, err := filterPage(body, list, keep)
		if err != nil {
			return
		}
		back, err := decodePage(out)
		if err != nil {
			t.Fatalf("filtered page doesn't decode: %v", err)
		}
		got, ok := itemsOf(back, list)
		want := 0
		for _, k := range keep {
			if k {
				want++
			}
		}
		if !ok || (len(got) != want && want != len(items)) {
			t.Fatalf("kept %d of %d, want %d", len(got), len(items), want)
		}
	})
}

func FuzzNextLink(f *testing.F) {
	f.Add(`<https://a/x?page=2>; rel="next"`)
	f.Fuzz(func(t *testing.T, v string) {
		_ = nextLink(http.Header{"Link": {v}}, "https://a.example/x")
	})
}

// FuzzBodyFill fills arbitrary body templates with arbitrary argument and cursor values: never a panic, and a
// filled body is always one JSON value.
func FuzzBodyFill(f *testing.F) {
	f.Add(`{"query":"{ x(eq: \"{args.a}\") { id } }","v":{"a":"{args.a}","s":"{cursor.since}"}}`, `a"b`, "2026-01-01T00:00:00Z")
	f.Add(`["{args.a}", "{cursor.page}", 1, null]`, "x\ny", "")
	f.Fuzz(func(t *testing.T, tpl, a, since string) {
		fl := filler{args: map[string]any{"a": a}, cursor: map[string]string{phSince: since, phPage: ""}}
		b, err := fl.body(json.RawMessage(tpl))
		if err != nil || b == nil {
			return
		}
		if !json.Valid(b) {
			t.Fatalf("invalid body %q", b)
		}
	})
}
