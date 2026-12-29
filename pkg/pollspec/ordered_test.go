package pollspec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/manifest"
)

// The poll contract's additions for services that count in milliseconds and list items as an object's members
// (render unix_ms, item.order): Mattermost's post lists, {"order": [ids, newest first], "posts": {id: post}}, with
// update_at and since in integer unix milliseconds.

// post is an item of the post service.
type post struct {
	ID       string `json:"id"`
	CreateAt int64  `json:"create_at"`
	UpdateAt int64  `json:"update_at"`
	Message  string `json:"message"`
}

// postService answers GET /posts?since=ms: every post updated after since, newest first in "order".
type postService struct {
	posts []post
}

func (s *postService) do(r Request) (Response, error) {
	q, _ := url.ParseQuery(r.Query)
	since, err := strconv.ParseInt(q.Get("since"), 10, 64)
	if q.Get("since") != "" && err != nil {
		return Response{Status: 400}, nil
	}
	var out []post
	for _, p := range s.posts {
		if p.UpdateAt > since {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b post) int { return -cmpInt(a.CreateAt, b.CreateAt) })
	order := []string{}
	byID := map[string]post{}
	for _, p := range out {
		order = append(order, p.ID)
		byID[p.ID] = p
	}
	return jsonResp(map[string]any{"order": order, "posts": byID, "next_post_id": "", "prev_post_id": ""}), nil
}

func cmpInt(a, b int64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

func (s *postService) put(id string, at time.Time, msg string) {
	ms := at.UnixMilli()
	for i := range s.posts {
		if s.posts[i].ID == id {
			s.posts[i].UpdateAt, s.posts[i].Message = ms, msg
			return
		}
	}
	s.posts = append(s.posts, post{ID: id, CreateAt: ms, UpdateAt: ms, Message: msg})
}

func postSpec() manifest.WatchSpec {
	return manifest.WatchSpec{Op: "x.post.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/channels/{args.channel_id}/posts",
			Query: map[string]string{"since": "{cursor.since}"}},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/posts/*/update_at", OverlapS: 5,
			Render: manifest.RenderUnixMs, StartS: 300},
		Item:  manifest.PollItem{List: "/posts", Order: "/order", ID: "/id", Version: "/create_at"},
		Pages: manifest.PollPages{Style: manifest.PagesNone, Max: 1}}
}

// orderedIDs returns the ids of ordered pages, in page order.
func orderedIDs(t *testing.T, pages [][]byte) []string {
	t.Helper()
	var out []string
	for _, pg := range pages {
		got, err := manifest.ItemIDsOf(pg, postSpec().Item)
		if err != nil {
			t.Fatalf("page %s: %v", pg, err)
		}
		out = append(out, got...)
	}
	return out
}

func TestRenderUnixMs(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 30, 0, 250000000, time.UTC)
	spec := postSpec()
	for _, tc := range []struct{ value, want string }{
		{"", strconv.FormatInt(now.Add(-300*time.Second).UnixMilli(), 10)},
		{"1768469390123", "1768469385123"},
		{"3000", "0"}, // never below zero
	} {
		d := &doerFunc{fn: func(Request) (Response, error) {
			return jsonResp(map[string]any{"order": []any{}, "posts": map[string]any{}}), nil
		}}
		cur := Start(spec)
		cur.Value = tc.value
		if _, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"channel_id": "c"}, Cursor: cur, Now: now}); err != nil {
			t.Fatal(err)
		}
		if q, _ := url.ParseQuery(d.reqs[0].Query); q.Get("since") != tc.want {
			t.Fatalf("value %q: since %q, want %q", tc.value, q.Get("since"), tc.want)
		}
	}
	// A value that isn't integer milliseconds is refused, never sent.
	for _, v := range []string{"1768469390.5", "2026-01-15T09:30:00Z", "-5", "abc"} {
		cur := Start(spec)
		cur.Value = v
		d := &doerFunc{fn: func(Request) (Response, error) { return jsonResp(map[string]any{}), nil }}
		if _, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"channel_id": "c"}, Cursor: cur, Now: now}); !errors.Is(err, ErrTemplate) || len(d.reqs) != 0 {
			t.Fatalf("value %q under unix_ms: %v, %d requests", v, err, len(d.reqs))
		}
	}
}

func TestOrderedItemsSincePolls(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)
	svc := &postService{}
	svc.put("old", now.Add(-time.Hour), "before the source")
	svc.put("p1", now.Add(-time.Minute), "one")
	svc.put("p2", now.Add(-30*time.Second), "two")
	p := newPoller(postSpec(), map[string]any{"channel_id": "c"})
	run := func(at time.Time) Result {
		t.Helper()
		res, err := Run(context.Background(), &doerFunc{fn: svc.do}, Poll{Spec: p.spec, Args: p.args, Cursor: p.cur, Seen: p.seen, Now: at})
		if err != nil {
			t.Fatalf("poll: %v", err)
		}
		enc, err := res.Cursor.Encode()
		if err != nil {
			t.Fatal(err)
		}
		if p.cur, err = DecodeCursor(enc, p.spec); err != nil {
			t.Fatal(err)
		}
		p.seen.Add(res.Items...)
		return res
	}
	res := run(now)
	if got := orderedIDs(t, res.Pages); !slices.Equal(got, []string{"p2", "p1"}) {
		t.Fatalf("first poll: %v (start_s keeps the older post out)", got)
	}
	if want := strconv.FormatInt(now.Add(-30*time.Second).UnixMilli(), 10); p.cur.Value != want {
		t.Fatalf("cursor %q, want %q", p.cur.Value, want)
	}
	// Within the overlap: p2 is listed again and dropped by the seen-set; p3 is new. The page is filtered: p2's key
	// leaves "order" and its member leaves "posts".
	svc.put("p3", now.Add(-28*time.Second), "three")
	res = run(now.Add(10 * time.Second))
	if got := orderedIDs(t, res.Pages); !slices.Equal(got, []string{"p3"}) {
		t.Fatalf("second poll: %v", got)
	}
	var page struct {
		Order []string                   `json:"order"`
		Posts map[string]json.RawMessage `json:"posts"`
	}
	if err := json.Unmarshal(res.Pages[0], &page); err != nil || len(page.Posts) != 1 || len(page.Order) != 1 || page.Order[0] != "p3" {
		t.Fatalf("filtered page %s: %v", res.Pages[0], err)
	}
	// Nothing new: no page, the cursor holds.
	before := p.cur.Value
	res = run(now.Add(20 * time.Second))
	if len(res.Pages) != 0 || p.cur.Value != before {
		t.Fatalf("idle poll: %d pages, cursor %q → %q", len(res.Pages), before, p.cur.Value)
	}
}

func TestOrderedItemsMalformed(t *testing.T) {
	spec := postSpec()
	for name, body := range map[string]string{
		"posts an array":    `{"order":["a"],"posts":[{"id":"a"}]}`,
		"order an object":   `{"order":{"a":1},"posts":{}}`,
		"posts a string":    `{"order":[],"posts":"x"}`,
		"not json":          `{"order":`,
		"order not present": `[]`,
	} {
		d := &doerFunc{fn: func(Request) (Response, error) { return Response{Status: 200, Body: []byte(body)}, nil }}
		if _, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"channel_id": "c"}, Cursor: Start(spec), Now: t0}); !errors.Is(err, ErrPage) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Keys without members, repeated keys and non-string keys are skipped; members no key names are not items;
	// a missing order or posts key is no items.
	for name, tc := range map[string]struct {
		body string
		want []string
	}{
		"skips":         {`{"order":["a","x",1,"a","b"],"posts":{"a":{"id":"a","update_at":1},"b":{"id":"b","update_at":2},"c":{"id":"c","update_at":3}}}`, []string{"a", "b"}},
		"null order":    {`{"order":null,"posts":{"a":{"id":"a"}}}`, nil},
		"no posts key":  {`{"order":["a"]}`, nil},
		"empty listing": {`{"order":[],"posts":{}}`, nil},
	} {
		got, err := manifest.ItemIDsOf([]byte(tc.body), spec.Item)
		if err != nil || !slices.Equal(got, tc.want) && (len(got) != 0 || len(tc.want) != 0) {
			t.Errorf("%s: %v %v", name, got, err)
		}
		d := &doerFunc{fn: func(Request) (Response, error) { return Response{Status: 200, Body: []byte(tc.body)}, nil }}
		cur := Start(spec)
		cur.Value = "0"
		res, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"channel_id": "c"}, Cursor: cur, Now: t0})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := orderedIDs(t, res.Pages); !slices.Equal(got, tc.want) && (len(got) != 0 || len(tc.want) != 0) {
			t.Errorf("%s: poll ids %v", name, got)
		}
	}
}

func TestUnixMsFutureAndNonIntegerValues(t *testing.T) {
	now := time.Date(2026, 1, 15, 9, 31, 0, 0, time.UTC)
	spec := postSpec()
	ok := now.Add(-time.Minute).UnixMilli()
	body := fmt.Sprintf(`{"order":["a","b","c","d"],"posts":{"a":{"id":"a","create_at":1,"update_at":%d},`+
		`"b":{"id":"b","create_at":2,"update_at":4102444800000},"c":{"id":"c","create_at":3,"update_at":"soon"},`+
		`"d":{"id":"d","create_at":4,"update_at":1.5}}}`, ok)
	d := &doerFunc{fn: func(Request) (Response, error) { return Response{Status: 200, Body: []byte(body)}, nil }}
	res, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"channel_id": "c"}, Cursor: Start(spec), Now: now})
	if err != nil {
		t.Fatal(err)
	}
	// A value in the future, a string and a fraction never move the cursor; every item is still delivered.
	if res.Cursor.Value != strconv.FormatInt(ok, 10) || len(res.Items) != 4 {
		t.Fatalf("cursor %q, %d items", res.Cursor.Value, len(res.Items))
	}
}

// FuzzOrderedPage: no page makes the ordered listing panic, and a delivered page holds only the poll's items.
func FuzzOrderedPage(f *testing.F) {
	f.Add([]byte(`{"order":["a","b"],"posts":{"a":{"id":"a","create_at":1,"update_at":5},"b":{"id":"b","create_at":2,"update_at":6}}}`))
	f.Add([]byte(`{"order":["a","a",null],"posts":{"a":{"id":"a"}}}`))
	f.Add([]byte(`{"order":null}`))
	spec := postSpec()
	f.Fuzz(func(t *testing.T, body []byte) {
		seen := NewSeen(0)
		d := &doerFunc{fn: func(Request) (Response, error) { return Response{Status: 200, Body: body}, nil }}
		cur := Start(spec)
		cur.Value = "1"
		res, err := Run(context.Background(), d, Poll{Spec: spec, Args: map[string]any{"channel_id": "c"}, Cursor: cur, Seen: seen, Now: t0})
		if err != nil {
			return
		}
		for _, pg := range res.Pages {
			ids, err := manifest.ItemIDsOf(pg, spec.Item)
			if err != nil {
				t.Fatalf("a delivered page isn't an ordered page: %s", pg)
			}
			for _, id := range ids {
				if id != "" && !slices.ContainsFunc(res.Items, func(it Item) bool { return it.ID == id }) {
					t.Fatalf("a delivered item %q isn't among the poll's items", id)
				}
			}
		}
	})
}
