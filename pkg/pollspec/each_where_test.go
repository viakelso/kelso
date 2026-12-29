package pollspec

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/watchwire"
)

// each.where leaves the listed containers that aren't the kind's unread, and they are no gap (chat actors: a
// Mattermost account's direct conversations among all of its channels).
func TestEachWhere(t *testing.T) {
	s := &chatService{convs: []string{"C1", "D1", "D2", "X1"}, histPer: 10, listPer: 10,
		types: map[string]string{"C1": "channel", "D1": "im", "D2": "mpim"},
		msgs:  map[string][]string{"C1": {unixAt(-10)}, "D1": {unixAt(-10)}, "D2": {unixAt(-20)}, "X1": {unixAt(-5)}}}
	spec := eachSpec(8)
	spec.Each.Where = &manifest.StreamEvents{Pointer: "/type", Types: []string{"im", "mpim"}}
	d := &doerFunc{fn: s.do}
	p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
	res := p.poll(t, d, now0)
	if got, want := delivered(t, res.Pages), []string{"D1/" + unixAt(-10), "D2/" + unixAt(-20)}; !slices.Equal(got, want) {
		t.Fatalf("delivered %v, want %v", got, want)
	}
	if res.Gap || res.Requests != 3 {
		t.Fatalf("gap %v, requests %d: a filtered container is neither read nor a gap", res.Gap, res.Requests)
	}
}

// each.at reads a container whose listed latest activity is newer than what the source delivered in this poll, out
// of its turn and at no extra request, and only once: the next poll reads it only at its turn.
func TestEachAt(t *testing.T) {
	convs := []string{"D0", "D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9"}
	s := &chatService{convs: convs, histPer: 10, listPer: 20, last: true, msgs: map[string][]string{}}
	for _, c := range convs {
		s.msgs[c] = []string{unixAt(-3600)} // older than start_s: nothing to deliver
	}
	spec := eachSpec(2)
	spec.Each.At = "/last"
	d := &doerFunc{fn: s.do}
	p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
	if res := p.poll(t, d, now0); len(res.Pages) != 0 || res.Requests != 3 {
		t.Fatalf("first poll: %v, %d requests", delivered(t, res.Pages), res.Requests)
	}
	s.msgs["D7"] = append(s.msgs["D7"], unixAt(30))
	res := p.poll(t, d, now0.Add(40*time.Second))
	if got, want := delivered(t, res.Pages), []string{"D7/" + unixAt(30)}; !slices.Equal(got, want) {
		t.Fatalf("delivered %v, want %v: D7 has news and is read out of its turn", got, want)
	}
	if res.Requests != 3 {
		t.Fatalf("%d requests: the listing, one turn and D7", res.Requests)
	}
	n := len(d.reqs)
	p.poll(t, d, now0.Add(60*time.Second))
	for _, r := range d.reqs[n:] {
		if q, _ := url.ParseQuery(r.Query); q.Get("channel") == "D7" {
			t.Fatal("D7 was read again out of its turn after its news was delivered")
		}
	}
}

// item.scope qualifies a search's matches by their channel: two channels' messages with one ts are both delivered,
// and neither comes again.
func TestItemScope(t *testing.T) {
	s := &chatService{msgs: map[string][]string{"C1": {unixAt(-10)}, "C2": {unixAt(-10)}, "C3": {unixAt(-20)}}}
	spec := manifest.WatchSpec{Op: "chat.search@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/search.messages", Query: map[string]string{"query": "<@U1>"}},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/messages/matches/*/ts", OverlapS: 5,
			Render: manifest.RenderUnix, StartS: 300, Order: manifest.OrderDescending},
		Item:  manifest.PollItem{List: "/messages/matches", ID: "/ts", Version: "/ts", Scope: "/channel/id"},
		Pages: manifest.PollPages{Style: manifest.PagesNone, Max: 1}}
	d := &doerFunc{fn: s.do}
	p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
	res := p.poll(t, d, now0)
	var ids []string
	for _, it := range res.Items {
		ids = append(ids, it.ID)
	}
	slices.Sort(ids)
	if want := []string{"C1/" + unixAt(-10), "C2/" + unixAt(-10), "C3/" + unixAt(-20)}; !slices.Equal(ids, want) {
		t.Fatalf("seen ids %v, want %v", ids, want)
	}
	s.msgs["C3"] = append(s.msgs["C3"], unixAt(15))
	res = p.poll(t, d, now0.Add(20*time.Second))
	if len(res.Items) != 1 || res.Items[0].ID != "C3/"+unixAt(15) {
		t.Fatalf("second poll %+v: only the new match", res.Items)
	}
}

// A listing over the size cap (Mattermost's /users/me/channels for an account in very many channels) is no failed
// poll: the Doer answers it in part (Response.Truncated, or a body past watchwire.MaxPageBytes), the containers its
// first bytes hold whole are read, the one the cut falls in and the rest are unlisted, and the poll is a gap. Only
// the listing request may be answered in part (Request.Partial). Any other answer over the cap (a listing in an
// object, which can't be read in part, or a body that is no array) fails the poll with ErrPage rather than passing
// for a gap every poll.
func TestEachListingOverTheCap(t *testing.T) {
	s := &chatService{msgs: map[string][]string{"D1": {unixAt(-10)}, "D2": {unixAt(-20)}, "D3": {unixAt(-30)}}}
	whole := []byte(`[{"id":"D1"},{"id":"D2"},{"id":"D3","name":"` + strings.Repeat("x", 64) + `"}]`)
	cutAt := bytes.Index(whole, []byte(`{"id":"D3"`)) + 12 // inside D3's element
	cases := []struct {
		name string
		list string
		resp func() Response
		want []string
	}{
		{"truncated", "", func() Response {
			return Response{Status: 200, Header: http.Header{}, Body: whole[:cutAt], Truncated: true}
		}, []string{"D1/" + unixAt(-10), "D2/" + unixAt(-20)}},
		{"over the cap", "", func() Response {
			body := append([]byte(`[{"id":"D1"},{"id":"D2"},{"id":"D3","name":"`), bytes.Repeat([]byte("x"), watchwire.MaxPageBytes)...)
			return Response{Status: 200, Header: http.Header{}, Body: append(body, `"}]`...)}
		}, []string{"D1/" + unixAt(-10), "D2/" + unixAt(-20)}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			spec := eachSpec(8)
			spec.Each.List, spec.Each.Pages = c.list, manifest.PollPages{Style: manifest.PagesNone, Max: 1}
			d := &doerFunc{fn: func(r Request) (Response, error) {
				if r.Path == "/conversations.list" {
					if !r.Partial {
						t.Error("the listing request isn't Partial")
					}
					return c.resp(), nil
				}
				if r.Partial {
					t.Errorf("%s is Partial: only the listing may be answered in part", r.Path)
				}
				return s.do(r)
			}}
			p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
			res := p.poll(t, d, now0)
			if got := delivered(t, res.Pages); !slices.Equal(got, c.want) {
				t.Errorf("delivered %v, want %v", got, c.want)
			}
			if !res.Gap {
				t.Error("no gap: the containers past the cut are never read")
			}
			if res.Requests != 1+len(c.want) {
				t.Errorf("%d requests: the listing and one read a whole container", res.Requests)
			}
		})
	}
}

// TestEachListingOverTheCapNotAnArray: a 2xx listing over the cap that isn't the array itself
// (a listing in an object, an error page) fails the poll with ErrPage, as a listing naming no list does.
func TestEachListingOverTheCapNotAnArray(t *testing.T) {
	huge := append([]byte(`<html>`), bytes.Repeat([]byte("x"), watchwire.MaxPageBytes)...)
	for _, c := range []struct {
		name, list string
		resp       Response
	}{
		{"object listing", "/channels", Response{Status: 200, Header: http.Header{},
			Body: []byte(`{"channels":[{"id":"D1"},{"id":"D2"},{"id":`), Truncated: true}},
		{"not json", "", Response{Status: 200, Header: http.Header{}, Body: huge}},
		{"an object where the array should be", "", Response{Status: 200, Header: http.Header{},
			Body: []byte(`{"error":"too many"`), Truncated: true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			spec := eachSpec(8)
			spec.Each.List, spec.Each.Pages = c.list, manifest.PollPages{Style: manifest.PagesNone, Max: 1}
			d := &doerFunc{fn: func(r Request) (Response, error) { return c.resp, nil }}
			if _, err := Run(context.Background(), d, Poll{Spec: spec, Cursor: Start(spec), Seen: NewSeen(0), Now: now0}); !errors.Is(err, ErrPage) {
				t.Fatalf("%v, want ErrPage", err)
			}
		})
	}
}
