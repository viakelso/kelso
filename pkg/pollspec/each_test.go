package pollspec

import (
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
	"unicode/utf8"

	"pgregory.net/rapid"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/watchwire"
)

// chatService is a chat service with conversations: a listing of conversation ids (cursor pages of listPer), and a
// history per conversation answering messages with ts after oldest (exclusive), oldest first, in cursor pages of
// histPer. Threads answer their parent first on every page, whatever oldest says.
type chatService struct {
	convs    []string
	msgs     map[string][]string // conversation → message ts, ascending
	listPer  int
	histPer  int
	parent   string // thread mode: the parent ts listed first on every page
	spoof    string // a "channel" member every history page carries
	badIDs   []any  // extra listing entries
	requests int
	// afterRead, when set, runs after each history page is answered: the service changing while a poll runs.
	afterRead func(channel string)
	// broken answers a container's history with a status (an int) or a body (a string) instead.
	broken map[string]any
	// listError answers the listing as Slack answers an error: 200, ok false, no list.
	listError bool
	// search answers the recency request (/search.messages): nil answers every message, newest first; else a status
	// (an int), a body (a string), or a func choosing the matches it lists (a lagging or partial index).
	search   any
	searches int
	// types, when set, lists each conversation with its type ("type"); last lists each one's newest ts ("last").
	types map[string]string
	last  bool
}

func (s *chatService) do(r Request) (Response, error) {
	s.requests++
	q, _ := url.ParseQuery(r.Query)
	switch r.Path {
	case "/conversations.list":
		if s.listError {
			return jsonResp(map[string]any{"ok": false, "error": "missing_scope"}), nil
		}
		start, _ := strconv.Atoi(q.Get("cursor"))
		per := max(s.listPer, 1)
		var list []any
		for _, c := range s.convs {
			e := map[string]any{"id": c}
			if t, ok := s.types[c]; ok {
				e["type"] = t
			}
			if ms := s.msgs[c]; s.last && len(ms) > 0 {
				e["last"] = ms[len(ms)-1]
			}
			list = append(list, e)
		}
		list = append(list, s.badIDs...)
		end := min(start+per, len(list))
		next := ""
		if end < len(list) {
			next = strconv.Itoa(end)
		}
		return jsonResp(map[string]any{"ok": true, "channels": list[start:end],
			"response_metadata": map[string]any{"next_cursor": next}}), nil
	case "/search.messages":
		s.searches++
		var keep func(c, ts string) bool
		switch b := s.search.(type) {
		case Response:
			return b, nil
		case int:
			return Response{Status: b, Header: http.Header{}}, nil
		case string:
			return Response{Status: 200, Header: http.Header{}, Body: []byte(b)}, nil
		case error:
			return Response{}, b
		case func(c, ts string) bool:
			keep = b
		}
		type match struct{ c, ts string }
		var all []match
		for c, ms := range s.msgs {
			for _, m := range ms {
				if keep == nil || keep(c, m) {
					all = append(all, match{c, m})
				}
			}
		}
		slices.SortFunc(all, func(a, b match) int { return compareSince(b.ts, a.ts) })
		var out []any
		for _, m := range all[:min(len(all), 20)] {
			out = append(out, map[string]any{"channel": map[string]any{"id": m.c}, "ts": m.ts})
		}
		return jsonResp(map[string]any{"ok": true, "messages": map[string]any{"matches": out}}), nil
	case "/conversations.history", "/conversations.replies":
		ch := q.Get("channel")
		switch b := s.broken[ch].(type) {
		case int:
			return Response{Status: b, Header: http.Header{}}, nil
		case string:
			return Response{Status: 200, Header: http.Header{}, Body: []byte(b)}, nil
		}
		oldest := q.Get("oldest")
		var out []any
		for _, m := range s.msgs[ch] {
			if oldest == "" || compareSince(m, oldest) > 0 {
				out = append(out, map[string]any{"ts": m, "thread_ts": s.parent})
			}
		}
		start, _ := strconv.Atoi(q.Get("cursor"))
		per := max(s.histPer, 1)
		end := min(start+per, len(out))
		next := ""
		if end < len(out) {
			next = strconv.Itoa(end)
		}
		page := out[start:end]
		if s.parent != "" {
			page = append([]any{map[string]any{"ts": s.parent, "thread_ts": s.parent}}, page...)
		}
		body := map[string]any{"ok": true, "messages": page, "response_metadata": map[string]any{"next_cursor": next}}
		if s.spoof != "" {
			body["channel"] = s.spoof
		}
		resp := jsonResp(body)
		if s.afterRead != nil {
			s.afterRead(ch)
		}
		return resp, nil
	}
	return Response{Status: 404}, nil
}

func eachSpec(max int) manifest.WatchSpec {
	return manifest.WatchSpec{Op: "chat.dm.message.list@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/conversations.history",
			Query: map[string]string{"channel": "{args.channel}", "oldest": "{cursor.since}"}},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/messages/*/ts", OverlapS: 5,
			Render: manifest.RenderUnix, StartS: 300, Exclusive: true},
		Item:  manifest.PollItem{List: "/messages", ID: "/ts", Version: "/ts"},
		Pages: manifest.PollPages{Style: manifest.PagesCursor, Max: 3, Next: "/response_metadata/next_cursor", Param: "cursor"},
		Each: &manifest.PollEach{
			Request: manifest.PollRequest{Method: "GET", Path: "/conversations.list", Query: map[string]string{"types": "im,mpim"}},
			List:    "/channels", ID: "/id", Arg: "channel", Into: "/channel", Max: max,
			Pages: manifest.PollPages{Style: manifest.PagesCursor, Max: 4, Next: "/response_metadata/next_cursor", Param: "cursor"},
		}}
}

// eachFirstSpec is eachSpec with a recency request (each.first) on a search route.
func eachFirstSpec(max int) manifest.WatchSpec {
	spec := eachSpec(max)
	spec.Each.First = &manifest.PollEachFirst{Op: "chat.search@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/search.messages",
			Query: map[string]string{"query": "to:me", "sort": "timestamp"}},
		List: "/messages/matches", ID: "/channel/id", Item: "/ts", At: "/ts"}
	return spec
}

// unixAt is a unix ts sec seconds after now0.
var now0 = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

func unixAt(sec int) string { return fmt.Sprintf("%d.%06d", now0.Unix()+int64(sec), 100) }

// chatPoller keeps a source's state like the broker: commit at once, prune to the committed cursor.
type chatPoller struct {
	spec manifest.WatchSpec
	args map[string]any
	cur  Cursor
	seen *Seen
}

func (p *chatPoller) poll(t *testing.T, d Doer, now time.Time) Result {
	t.Helper()
	res, err := Run(context.Background(), d, Poll{Spec: p.spec, Args: p.args, Cursor: p.cur, Seen: p.seen, Now: now})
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
	PruneSeen(p.spec, p.cur, p.seen)
	return res
}

// delivered returns "<channel>/<ts>" of every message on the pages, by the page's channel member.
func delivered(t *testing.T, pages [][]byte) []string {
	t.Helper()
	var out []string
	for _, pg := range pages {
		var p struct {
			Channel  string `json:"channel"`
			Messages []struct {
				TS string `json:"ts"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(pg, &p); err != nil {
			t.Fatalf("page %s: %v", pg, err)
		}
		for _, m := range p.Messages {
			out = append(out, p.Channel+"/"+m.TS)
		}
	}
	return out
}

func TestEachFanOut(t *testing.T) {
	s := &chatService{convs: []string{"D1", "D2"}, histPer: 10, listPer: 10, msgs: map[string][]string{
		"D1": {unixAt(-3600), unixAt(-10)}, // an old message, and one inside start_s
		"D2": {unixAt(-20)},
	}}
	d := &doerFunc{fn: s.do}
	p := &chatPoller{spec: eachSpec(8), args: map[string]any{"team": "T1"}, cur: Start(eachSpec(8)), seen: NewSeen(0)}
	res := p.poll(t, d, now0)
	if got, want := delivered(t, res.Pages), []string{"D1/" + unixAt(-10), "D2/" + unixAt(-20)}; !slices.Equal(got, want) {
		t.Fatalf("first poll %v, want %v (no history before start_s)", got, want)
	}
	if res.Gap || res.Requests != 3 {
		t.Fatalf("gap %v requests %d", res.Gap, res.Requests)
	}
	for _, it := range res.Items {
		if !strings.HasPrefix(it.ID, "D1/") && !strings.HasPrefix(it.ID, "D2/") {
			t.Fatalf("seen id %q not qualified by its container", it.ID)
		}
	}
	for _, r := range d.reqs[1:] {
		if q, _ := url.ParseQuery(r.Query); q.Get("oldest") != fmt.Sprintf("%d.000000", now0.Unix()-300) {
			t.Fatalf("first poll oldest %q", q.Get("oldest"))
		}
	}
	// Nothing new: an empty poll. Then a new conversation joins with a message.
	if res := p.poll(t, d, now0.Add(20*time.Second)); len(res.Pages) != 0 {
		t.Fatalf("an idle poll delivered %v", delivered(t, res.Pages))
	}
	s.convs = append(s.convs, "D3")
	s.msgs["D3"] = []string{unixAt(30)}
	s.msgs["D1"] = append(s.msgs["D1"], unixAt(31))
	res = p.poll(t, d, now0.Add(40*time.Second))
	if got, want := delivered(t, res.Pages), []string{"D1/" + unixAt(31), "D3/" + unixAt(30)}; !slices.Equal(got, want) {
		t.Fatalf("after a new conversation %v, want %v", got, want)
	}
	if want := fmt.Sprintf("%d.000000", now0.Unix()+40-eachMarginS); p.cur.Value != want {
		t.Fatalf("cursor %q, want the last cycle's start less the margin (%s)", p.cur.Value, want)
	}
}

// TestEachSlowPoll: a message that lands in a container after the poll read it, while the poll reads
// later containers with newer messages (a poll longer than the overlap), arrives at the next poll.
func TestEachSlowPoll(t *testing.T) {
	s := &chatService{convs: []string{"D1", "D2"}, histPer: 10, msgs: map[string][]string{}}
	p := &chatPoller{spec: eachSpec(8), cur: Start(eachSpec(8)), seen: NewSeen(0)}
	p.poll(t, &doerFunc{fn: s.do}, now0)
	s.afterRead = func(ch string) {
		if ch == "D1" { // D1 is read at t=40; a message lands there at t=50, and D2's read finds one at t=60
			s.msgs["D1"] = append(s.msgs["D1"], unixAt(50))
			s.msgs["D2"] = append(s.msgs["D2"], unixAt(60))
			s.afterRead = nil
		}
	}
	res := p.poll(t, &doerFunc{fn: s.do}, now0.Add(40*time.Second))
	got := delivered(t, res.Pages)
	for _, at := range []int{70, 100, 130} {
		got = append(got, delivered(t, p.poll(t, &doerFunc{fn: s.do}, now0.Add(time.Duration(at)*time.Second)).Pages)...)
	}
	if slices.Sort(got); !slices.Equal(got, []string{"D1/" + unixAt(50), "D2/" + unixAt(60)}) {
		t.Fatalf("delivered %v, want both messages once", got)
	}
}

// TestEachBatchPages: 32 containers with 3 new messages each, one message a page, are 96 pages; no
// batch holds more than watchwire.MaxPages, the cycle goes on where the batch filled, and every message arrives
// once.
func TestEachBatchPages(t *testing.T) {
	s := &chatService{histPer: 1, listPer: 100, msgs: map[string][]string{}}
	want := map[string]bool{}
	for i := range 32 {
		c := fmt.Sprintf("D%02d", i)
		s.convs = append(s.convs, c)
		for j := range 3 {
			s.msgs[c] = append(s.msgs[c], unixAt(-30+j))
			want[c+"/"+unixAt(-30+j)] = true
		}
	}
	spec := eachSpec(32)
	p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
	got := map[string]int{}
	for i := range 3 {
		res := p.poll(t, &doerFunc{fn: s.do}, now0.Add(time.Duration(i)*time.Second))
		enc, _ := res.Cursor.Encode()
		if err := watchwire.CheckBatch(enc, res.Pages); err != nil || res.Gap {
			t.Fatalf("poll %d: %d pages: %v (gap %v)", i, len(res.Pages), err, res.Gap)
		}
		for _, k := range delivered(t, res.Pages) {
			got[k]++
		}
	}
	for k := range want {
		if got[k] != 1 {
			t.Fatalf("%s delivered %d times", k, got[k])
		}
	}
	if len(got) != len(want) {
		t.Fatalf("delivered %d of %d", len(got), len(want))
	}
}

func TestEachSameIDsInTwoContainers(t *testing.T) {
	same := unixAt(-5)
	s := &chatService{convs: []string{"D1", "D2"}, histPer: 10, msgs: map[string][]string{"D1": {same}, "D2": {same}}}
	p := &chatPoller{spec: eachSpec(8), cur: Start(eachSpec(8)), seen: NewSeen(0)}
	res := p.poll(t, &doerFunc{fn: s.do}, now0)
	if got := delivered(t, res.Pages); len(got) != 2 {
		t.Fatalf("equal ids in two containers: %v", got)
	}
	s.msgs["D2"] = append(s.msgs["D2"], unixAt(1))
	res = p.poll(t, &doerFunc{fn: s.do}, now0.Add(10*time.Second))
	if got, want := delivered(t, res.Pages), []string{"D2/" + unixAt(1)}; !slices.Equal(got, want) {
		t.Fatalf("second poll %v, want %v", got, want)
	}
}

// TestEachRotation: more containers than max are read in turns, max a poll in id order, without a
// gap; a message that lands in a container between its turns arrives at its next turn.
func TestEachRotation(t *testing.T) {
	s := &chatService{convs: []string{"D3", "D1", "D2"}, listPer: 1, histPer: 10, msgs: map[string][]string{
		"D1": {unixAt(-1)}, "D2": {unixAt(-1)}, "D3": {unixAt(-1)}}}
	d := &doerFunc{fn: s.do}
	p := &chatPoller{spec: eachSpec(2), cur: Start(eachSpec(2)), seen: NewSeen(0)}
	res := p.poll(t, d, now0)
	if got := delivered(t, res.Pages); res.Gap || !slices.Equal(got, []string{"D1/" + unixAt(-1), "D2/" + unixAt(-1)}) {
		t.Fatalf("first turn %v gap %v, want D1 and D2 (id order) and no gap", got, res.Gap)
	}
	histories := 0
	for _, r := range d.reqs {
		if r.Path == "/conversations.history" {
			histories++
		}
	}
	if histories != 2 {
		t.Fatalf("%d history requests, want at most max", histories)
	}
	s.msgs["D1"] = append(s.msgs["D1"], unixAt(15)) // D1 changes while D3 has its turn
	res = p.poll(t, &doerFunc{fn: s.do}, now0.Add(10*time.Second))
	if got := delivered(t, res.Pages); res.Gap || !slices.Equal(got, []string{"D3/" + unixAt(-1)}) {
		t.Fatalf("second turn %v gap %v", got, res.Gap)
	}
	res = p.poll(t, &doerFunc{fn: s.do}, now0.Add(20*time.Second))
	if got := delivered(t, res.Pages); res.Gap || !slices.Equal(got, []string{"D1/" + unixAt(15)}) {
		t.Fatalf("third turn %v gap %v", got, res.Gap)
	}
}

// TestEachIncompleteListingGap: a listing still paged at its page limit is a gap at every poll
// while it lasts (the containers past it are never read), and none once it is complete.
func TestEachIncompleteListingGap(t *testing.T) {
	s := &chatService{convs: []string{"D1", "D2", "D3", "D4", "D5"}, listPer: 1, histPer: 10, msgs: map[string][]string{}}
	spec := eachSpec(8)
	spec.Each.Pages.Max = 2
	p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
	var gaps []bool
	for i := range 3 {
		gaps = append(gaps, p.poll(t, &doerFunc{fn: s.do}, now0.Add(time.Duration(10*i)*time.Second)).Gap)
	}
	s.convs = s.convs[:2]
	gaps = append(gaps, p.poll(t, &doerFunc{fn: s.do}, now0.Add(30*time.Second)).Gap)
	s.convs = append(s.convs, "D6", "D7")
	gaps = append(gaps, p.poll(t, &doerFunc{fn: s.do}, now0.Add(40*time.Second)).Gap)
	if !slices.Equal(gaps, []bool{true, true, true, false, true}) {
		t.Fatalf("gaps %v", gaps)
	}
}

func TestEachBadContainerIDIsGap(t *testing.T) {
	s := &chatService{convs: []string{"D1"}, histPer: 10, msgs: map[string][]string{"D1": {unixAt(-1)}},
		badIDs: []any{map[string]any{"id": "../x"}, map[string]any{"id": true}, map[string]any{"id": strings.Repeat("x", 200)}, map[string]any{}, "D9"}}
	d := &doerFunc{fn: s.do}
	p := &chatPoller{spec: eachSpec(8), cur: Start(eachSpec(8)), seen: NewSeen(0)}
	res := p.poll(t, d, now0)
	if !res.Gap {
		t.Fatal("unusable container ids are a gap")
	}
	if res := p.poll(t, d, now0.Add(10*time.Second)); !res.Gap {
		t.Fatal("unusable ids are a gap at every poll: their containers are never read")
	}
	for _, r := range d.reqs {
		if q, _ := url.ParseQuery(r.Query); r.Path == "/conversations.history" && q.Get("channel") != "D1" {
			t.Fatalf("asked for container %q", q.Get("channel"))
		}
	}
}

func TestEachIntoNotSpoofable(t *testing.T) {
	s := &chatService{convs: []string{"D1"}, histPer: 10, msgs: map[string][]string{"D1": {unixAt(-1)}}, spoof: "CEVIL"}
	p := &chatPoller{spec: eachSpec(8), cur: Start(eachSpec(8)), seen: NewSeen(0)}
	res := p.poll(t, &doerFunc{fn: s.do}, now0)
	if got := delivered(t, res.Pages); len(got) != 1 || !strings.HasPrefix(got[0], "D1/") {
		t.Fatalf("pages %v: the executor's container must replace the service's member", got)
	}
	// An escaped spelling of the member name, and a duplicate member, are replaced too.
	for _, body := range []string{
		`{"channel":"CEVIL","messages":[]}`,
		`{"channel":"CEVIL","channel":"CEVIL2","messages":[]}`,
	} {
		out, err := annotate([]byte(body), "/channel", "D1")
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(out, &m); err != nil || m["channel"] != "D1" || strings.Contains(string(out), "EVIL") {
			t.Fatalf("annotate(%s) = %s", body, out)
		}
	}
	for _, body := range []string{`[]`, `null`, `"x"`, `{"a":1} {}`, `{`} {
		if _, err := annotate([]byte(body), "/channel", "D1"); !errors.Is(err, ErrPage) {
			t.Fatalf("annotate(%s): %v", body, err)
		}
	}
}

func TestEachContainerCutIsGap(t *testing.T) {
	var many []string
	for i := range 20 {
		many = append(many, unixAt(-100+i))
	}
	s := &chatService{convs: []string{"D1"}, histPer: 2, msgs: map[string][]string{"D1": many}}
	p := &chatPoller{spec: eachSpec(8), cur: Start(eachSpec(8)), seen: NewSeen(0)}
	if res := p.poll(t, &doerFunc{fn: s.do}, now0); !res.Gap {
		t.Fatal("a container cut at its page limit is a gap")
	}
}

func TestEachCheckArgs(t *testing.T) {
	spec := eachSpec(8)
	if err := CheckArgs(spec, map[string]any{"team": "T1"}); err != nil {
		t.Fatalf("source without the container: %v", err)
	}
	if err := CheckArgs(spec, map[string]any{"channel": "D1"}); err == nil {
		t.Fatal("a source naming the container argument is refused: it comes from the listing")
	}
}

func TestFloorDropsThreadParent(t *testing.T) {
	parent := unixAt(-86400)
	spec := manifest.WatchSpec{Op: "chat.thread.get@1",
		Request: manifest.PollRequest{Method: "GET", Path: "/conversations.replies",
			Query: map[string]string{"channel": "{args.channel}", "ts": "{args.ts}", "oldest": "{cursor.since}"}},
		Cursor: manifest.PollCursor{Kind: manifest.CursorSince, From: "/messages/*/ts", OverlapS: 5,
			Render: manifest.RenderUnix, StartS: 300, Exclusive: true, Floor: true},
		Item:  manifest.PollItem{List: "/messages", ID: "/thread_ts", Version: "/ts"},
		Pages: manifest.PollPages{Style: manifest.PagesCursor, Max: 3, Next: "/response_metadata/next_cursor", Param: "cursor"}}
	s := &chatService{histPer: 2, parent: parent, msgs: map[string][]string{"C1": {unixAt(-3600)}}}
	p := &chatPoller{spec: spec, args: map[string]any{"channel": "C1", "ts": parent}, cur: Start(spec), seen: NewSeen(0)}
	if res := p.poll(t, &doerFunc{fn: s.do}, now0); len(res.Pages) != 0 {
		t.Fatalf("first poll delivered %s: no parent, no history", res.Pages)
	}
	if p.cur.Value != fmt.Sprintf("%d.000000", now0.Unix()-300) {
		t.Fatalf("cursor %q: the parent must not set it back", p.cur.Value)
	}
	s.msgs["C1"] = append(s.msgs["C1"], unixAt(10), unixAt(11), unixAt(12))
	res := p.poll(t, &doerFunc{fn: s.do}, now0.Add(30*time.Second))
	if got := delivered(t, res.Pages); len(got) != 3 || res.Gap {
		t.Fatalf("replies %v gap %v, want the three replies over pages that each list the parent first", got, res.Gap)
	}
	for i := range 5 {
		if res := p.poll(t, &doerFunc{fn: s.do}, now0.Add(time.Duration(60+30*i)*time.Second)); len(res.Pages) != 0 {
			t.Fatalf("idle poll %d delivered %s", i, res.Pages)
		}
	}
}

// TestPropertyEachOnce: for random conversations joining over time and random messages, some of them landing
// while a poll is reading other conversations (polls longer than the overlap), and more conversations than max,
// every message is delivered exactly once, on a page naming its conversation, without a gap.
func TestPropertyEachOnce(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		maxC := rapid.IntRange(1, 5).Draw(rt, "max")
		s := &chatService{msgs: map[string][]string{}, listPer: rapid.IntRange(1, 3).Draw(rt, "list_per"),
			histPer: rapid.IntRange(1, 4).Draw(rt, "hist_per")}
		spec := eachSpec(maxC)
		// With a recency request whose answers may be right, refused, rate-limited, garbled or partial: the turns
		// alone must still deliver everything once.
		first := rapid.Bool().Draw(rt, "first")
		if first {
			spec = eachFirstSpec(maxC)
		}
		searchMode := func() any {
			switch rapid.IntRange(0, 5).Draw(rt, "search") {
			case 1:
				return 403
			case 2:
				return 429
			case 3:
				return `{"ok":false,"error":"ratelimited"}`
			case 4:
				return func(_, _ string) bool { return rapid.Bool().Draw(rt, "indexed") }
			case 5:
				return `<html>`
			}
			return nil
		}
		spec.Each.Pages.Max = 64
		spec.Pages.Max = 64
		p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
		want := map[string]int{}
		got := map[string]int{}
		clock := 0
		post := func() {
			if len(s.convs) == 0 {
				return
			}
			c := s.convs[rapid.IntRange(0, len(s.convs)-1).Draw(rt, "conv")]
			clock++
			m := unixAt(clock)
			s.msgs[c] = append(s.msgs[c], m)
			want[c+"/"+m]++
		}
		during := 0 // messages that land while a poll runs, at most 3 a poll (more could outrun its pages)
		s.afterRead = func(string) {
			if during < 3 && rapid.IntRange(0, 1).Draw(rt, "during") == 1 {
				during++
				post()
			}
		}
		pollAt := func(poll int) {
			clock += rapid.IntRange(1, 20).Draw(rt, "pause")
			during = 0
			if first {
				s.search = searchMode()
			}
			res := p.poll(t, &doerFunc{fn: s.do}, now0.Add(time.Duration(clock)*time.Second))
			if res.Gap {
				rt.Fatalf("poll %d: gap with %d containers (max %d)", poll, len(s.convs), maxC)
			}
			for _, k := range delivered(t, res.Pages) {
				got[k]++
			}
		}
		for poll := range 30 {
			if rapid.IntRange(0, 2).Draw(rt, "join") == 0 && len(s.convs) < 9 {
				s.convs = append(s.convs, "D"+strconv.Itoa(len(s.convs)))
			}
			for range rapid.IntRange(0, 3).Draw(rt, "messages") {
				post()
			}
			pollAt(poll)
		}
		s.afterRead = nil
		for poll := range 2*(9/maxC+1) + 1 { // two full cycles drain what the last polls added
			pollAt(30 + poll)
		}
		for k, n := range got {
			if n != 1 || want[k] != 1 {
				rt.Fatalf("%s delivered %d times (wanted %d)", k, n, want[k])
			}
		}
		if len(got) != len(want) {
			rt.Fatalf("delivered %d of %d", len(got), len(want))
		}
	})
}

func FuzzAnnotate(f *testing.F) {
	f.Add([]byte(`{"messages":[{"ts":"1.000001"}],"channel":"X"}`), "D1")
	f.Add([]byte(`{"channel":1}`), "C0")
	f.Fuzz(func(t *testing.T, body []byte, c string) {
		out, err := annotate(body, "/channel", c)
		if err != nil {
			return
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(out, &m); err != nil {
			t.Fatalf("annotate produced invalid JSON %q: %v", out, err)
		}
		var got string
		if err := json.Unmarshal(m["channel"], &got); err != nil || (utf8.ValidString(c) && got != c) {
			t.Fatalf("channel %q, want %q", got, c)
		}
	})
}

// TestEachContainerFaultIsolated: a container whose answer is too large, not a page, or gone is
// skipped with a gap until its next turn; the other containers are read and delivered at every poll. A listing
// that answers an error with 200 and no list fails the poll; a 5xx or 429 of a container fails it too.
func TestEachContainerFaultIsolated(t *testing.T) {
	huge := `{"ok":true,"messages":[{"ts":"` + unixAt(1) + `","text":"` + strings.Repeat("x", watchwire.MaxPageBytes) + `"}]}`
	for name, bad := range map[string]any{"too large": huge, "not a page": `<html>`, "gone": 404} {
		t.Run(name, func(t *testing.T) {
			s := &chatService{convs: []string{"D1", "D2", "D3"}, histPer: 10, msgs: map[string][]string{
				"D1": {unixAt(-5)}, "D3": {unixAt(-4)}}, broken: map[string]any{"D2": bad}}
			p := &chatPoller{spec: eachSpec(8), cur: Start(eachSpec(8)), seen: NewSeen(0)}
			res := p.poll(t, &doerFunc{fn: s.do}, now0)
			if got := delivered(t, res.Pages); !res.Gap || !slices.Equal(got, []string{"D1/" + unixAt(-5), "D3/" + unixAt(-4)}) {
				t.Fatalf("first poll %v gap %v: want D1 and D3 and a gap", got, res.Gap)
			}
			s.msgs["D3"] = append(s.msgs["D3"], unixAt(15))
			res = p.poll(t, &doerFunc{fn: s.do}, now0.Add(20*time.Second))
			if got := delivered(t, res.Pages); !res.Gap || !slices.Equal(got, []string{"D3/" + unixAt(15)}) {
				t.Fatalf("second poll %v gap %v", got, res.Gap)
			}
			delete(s.broken, "D2")
			s.msgs["D2"] = []string{unixAt(30)}
			res = p.poll(t, &doerFunc{fn: s.do}, now0.Add(40*time.Second))
			if got := delivered(t, res.Pages); res.Gap || !slices.Equal(got, []string{"D2/" + unixAt(30)}) {
				t.Fatalf("after the fault cleared %v gap %v", got, res.Gap)
			}
		})
	}
	for name, status := range map[string]int{"5xx": 503, "rate limited": 429, "unauthorized": 401} {
		s := &chatService{convs: []string{"D1", "D2"}, histPer: 10, msgs: map[string][]string{}, broken: map[string]any{"D2": status}}
		_, err := Run(context.Background(), &doerFunc{fn: s.do}, Poll{Spec: eachSpec(8), Cursor: Start(eachSpec(8)), Seen: NewSeen(0), Now: now0})
		var se *StatusError
		if !errors.As(err, &se) || se.Status != status {
			t.Fatalf("%s: %v, want the poll to fail", name, err)
		}
	}
	s := &chatService{convs: []string{"D1"}, listError: true, msgs: map[string][]string{}}
	if _, err := Run(context.Background(), &doerFunc{fn: s.do}, Poll{Spec: eachSpec(8), Cursor: Start(eachSpec(8)), Seen: NewSeen(0), Now: now0}); !errors.Is(err, ErrPage) {
		t.Fatalf("a listing answering ok:false without a list: %v, want ErrPage", err)
	}
}

// TestEachRecentFirst: a conversation with a new message is read at the next poll, out of its turn, when the
// recency request lists it; the turns go on (at least one container a poll), and the message is delivered once.
func TestEachRecentFirst(t *testing.T) {
	var convs []string
	for i := range 20 {
		convs = append(convs, fmt.Sprintf("D%02d", i))
	}
	// D19's message is older than the cycle's since value (start_s): the recency answer lists it, but a read
	// couldn't deliver it, so it is not news and takes no read.
	s := &chatService{convs: convs, listPer: 100, histPer: 10, msgs: map[string][]string{"D19": {unixAt(-1000)}}}
	spec := eachFirstSpec(5)
	p := &chatPoller{spec: spec, cur: Start(spec), seen: NewSeen(0)}
	if res := p.poll(t, &doerFunc{fn: s.do}, now0); len(res.Pages) != 0 || p.cur.After != "D04" {
		t.Fatalf("first poll after %q: want the cycle's first 5 turns (D04) and nothing old", p.cur.After)
	}
	s.msgs["D17"] = []string{unixAt(10)}
	res := p.poll(t, &doerFunc{fn: s.do}, now0.Add(30*time.Second))
	if got := delivered(t, res.Pages); !slices.Equal(got, []string{"D17/" + unixAt(10)}) {
		t.Fatalf("second poll delivered %v, want D17's message out of its turn", got)
	}
	if p.cur.After != "D08" {
		t.Fatalf("turns after %q, want D08 (4 turns beside one recent container)", p.cur.After)
	}
	// Delivered: the recency answer still lists it, but the seen-set holds it, so the turns take every read.
	res = p.poll(t, &doerFunc{fn: s.do}, now0.Add(60*time.Second))
	if got := delivered(t, res.Pages); len(got) != 0 || p.cur.After != "D13" {
		t.Fatalf("third poll delivered %v, after %q; want nothing again and 5 turns (D13)", got, p.cur.After)
	}
	if s.searches != 3 {
		t.Fatalf("%d recency requests, want one a poll", s.searches)
	}
}

// TestEachRecentHonoursRetryAfter: a recency search answered 429 isn't sent again until its
// Retry-After has passed (the cursor's Hush); the turns carry the polls meanwhile.
func TestEachRecentHonoursRetryAfter(t *testing.T) {
	s := &chatService{convs: []string{"D1", "D2", "D3", "D4", "D5", "D6", "D7"}, listPer: 100, histPer: 10,
		msgs:   map[string][]string{"D6": {unixAt(-5)}},
		search: Response{Status: 429, Header: http.Header{"Retry-After": {"120"}}}}
	spec := eachFirstSpec(3)
	poll := func(cur Cursor, at time.Duration) Cursor {
		t.Helper()
		res, err := Run(context.Background(), &doerFunc{fn: s.do}, Poll{Spec: spec, Cursor: cur, Seen: NewSeen(0), Now: now0.Add(at)})
		if err != nil || res.Gap {
			t.Fatalf("at +%v: err %v gap %v", at, err, res.Gap)
		}
		return res.Cursor
	}
	cur := poll(Start(spec), 0)
	if s.searches != 1 || cur.Hush != strconv.FormatInt(now0.Add(120*time.Second).Unix(), 10) {
		t.Fatalf("after the 429: %d searches, hush %q", s.searches, cur.Hush)
	}
	if _, err := cur.Encode(); err != nil {
		t.Fatalf("the hushed cursor doesn't encode: %v", err)
	}
	cur = poll(cur, 30*time.Second)
	if s.searches != 1 || cur.Hush == "" {
		t.Fatalf("inside the Retry-After: %d searches, hush %q", s.searches, cur.Hush)
	}
	s.search = nil
	cur = poll(cur, 121*time.Second)
	if s.searches != 2 || cur.Hush != "" {
		t.Fatalf("past the Retry-After: %d searches, hush %q", s.searches, cur.Hush)
	}
}

// TestEachRecentHushSurvivesAFailedPoll: a poll that fails after its search was answered 429
// still returns the hush in its cursor (its own cursor otherwise), for the scheduler to keep in its head cursor.
func TestEachRecentHushSurvivesAFailedPoll(t *testing.T) {
	s := &chatService{convs: []string{"D1", "D2", "D3"}, listPer: 100, histPer: 10,
		search: Response{Status: 429, Header: http.Header{"Retry-After": {"90"}}}, broken: map[string]any{"D1": 503}}
	spec := eachFirstSpec(3)
	start := Start(spec)
	res, err := Run(context.Background(), &doerFunc{fn: s.do}, Poll{Spec: spec, Cursor: start, Seen: NewSeen(0), Now: now0})
	if err == nil {
		t.Fatal("the poll didn't fail")
	}
	want := start
	want.Hush = strconv.FormatInt(now0.Add(90*time.Second).Unix(), 10)
	if res.Cursor != want {
		t.Fatalf("cursor %+v, want %+v", res.Cursor, want)
	}
}

// TestEachRecentRefused: a recency request that is refused, rate-limited or garbled leaves the poll to the
// turns: no error, no gap, and the turns read max containers.
func TestEachRecentRefused(t *testing.T) {
	for name, mode := range map[string]any{"forbidden": 403, "rate limited": 429, "ok false": `{"ok":false}`, "not json": "<html>"} {
		t.Run(name, func(t *testing.T) {
			s := &chatService{convs: []string{"D1", "D2", "D3", "D4", "D5", "D6", "D7"}, listPer: 100, histPer: 10,
				msgs: map[string][]string{"D6": {unixAt(-5)}}, search: mode}
			spec := eachFirstSpec(3)
			res, err := Run(context.Background(), &doerFunc{fn: s.do}, Poll{Spec: spec, Cursor: Start(spec), Seen: NewSeen(0), Now: now0})
			if err != nil || res.Gap || res.Cursor.After != "D3" {
				t.Fatalf("err %v gap %v after %q: want the 3 turns (D3) and no gap", err, res.Gap, res.Cursor.After)
			}
		})
	}
}

// TestEachRecentNotSentNotCounted: a recency request the Doer refused before sending it
// (pollspec.ErrNotSent: the scheduler had no budget for it) is not counted in Result.Requests; one the service
// refused is.
func TestEachRecentNotSentNotCounted(t *testing.T) {
	count := func(search any) int {
		t.Helper()
		s := &chatService{convs: []string{"D1", "D2", "D3"}, listPer: 100, histPer: 10, msgs: map[string][]string{},
			search: search}
		spec := eachFirstSpec(3)
		res, err := Run(context.Background(), &doerFunc{fn: s.do}, Poll{Spec: spec, Cursor: Start(spec), Seen: NewSeen(0), Now: now0})
		if err != nil {
			t.Fatalf("poll: %v", err)
		}
		return res.Requests
	}
	sent, refused := count(403), count(fmt.Errorf("no budget: %w", ErrNotSent))
	if sent != refused+1 {
		t.Fatalf("requests: %d with the search answered, %d with it refused before sending; want one fewer", sent, refused)
	}
	if other := count(errors.New("transport failed")); other != sent {
		t.Fatalf("requests: %d with a failure after sending, want %d", other, sent)
	}
}
