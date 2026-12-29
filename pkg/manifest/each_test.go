package manifest

import (
	"math"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/latency"
)

// eachManifest is the sample manifest with sample.message.created as a fan-out over the channel listing.
func eachManifest(t *testing.T) Manifest {
	t.Helper()
	m := load(t, "watches")
	for i, op := range m.Ops {
		if op.ID == "sample.message.list" {
			m.Ops[i].Routes = append(m.Ops[i].Routes, Route{Method: "GET", Path: "/api/channels"})
		}
	}
	w := m.Watches["sample.message.created"]
	w.Stream = ""
	w.Each = &PollEach{Request: PollRequest{Method: "GET", Path: "/api/channels", Query: map[string]string{"kind": "direct"}},
		List: "/channels", ID: "/id", Arg: "channel", Into: "/channel", Max: 8,
		Pages: PollPages{Style: PagesCursor, Max: 2, Next: "/next", Param: "cursor"}}
	w.RequestsPerPoll = 9
	m.Watches["sample.message.created"] = w
	return m
}

func eachCodes(m Manifest) []string {
	var out []string
	for _, f := range Lint(m) {
		if strings.HasPrefix(f.Code, "watch_each") || f.Code == "watch_cursor_floor" || f.Code == "watch_request_route" {
			out = append(out, f.Code)
		}
	}
	return out
}

func TestEachLint(t *testing.T) {
	if got := eachCodes(eachManifest(t)); len(got) != 0 {
		t.Fatalf("the sample fan-out lints with %v", got)
	}
	msg := "sample.message.created"
	cases := []struct {
		code string
		mut  func(w *WatchSpec)
	}{
		{"watch_request_route", func(w *WatchSpec) { w.Each.Request.Path = "/api/teams" }},
		{"watch_each_request", func(w *WatchSpec) { w.Each.Request.Query["since"] = "{cursor.since}" }},
		{"watch_each_list", func(w *WatchSpec) { w.Each.List = "channels" }},
		{"watch_each_where", func(w *WatchSpec) { w.Each.Where = &StreamEvents{Pointer: "/type"} }},
		{"watch_each_at", func(w *WatchSpec) { w.Each.At = "last" }},
		{"watch_each_at", func(w *WatchSpec) {
			w.Each.At, w.Each.First = "/last", &PollEachFirst{Op: w.Op, Request: w.Each.Request, List: "/m", ID: "/c", Item: "/ts", At: "/ts"}
		}},
		{"watch_each_list", func(w *WatchSpec) { w.Each.ID = "id" }},
		{"watch_each_arg", func(w *WatchSpec) { w.Each.Arg = "Channel" }},
		{"watch_each_arg", func(w *WatchSpec) { w.Each.Arg = "team" }},
		{"watch_each_arg", func(w *WatchSpec) { w.Each.Request.Query["c"] = "{args.channel}" }},
		{"watch_each_into", func(w *WatchSpec) { w.Each.Into = "channel" }},
		{"watch_each_into", func(w *WatchSpec) { w.Each.Into = "/messages" }},
		{"watch_each_into", func(w *WatchSpec) { w.Each.Into = "/a/b" }},
		{"watch_each_into", func(w *WatchSpec) { w.Item.List = "" }},
		{"watch_each_max", func(w *WatchSpec) { w.Each.Max = 0 }},
		{"watch_each_max", func(w *WatchSpec) { w.Each.Max = MaxEach + 1 }},
		{"watch_each_budget", func(w *WatchSpec) { w.RequestsPerPoll = 8 }},
		{"watch_each_pages", func(w *WatchSpec) { w.Each.Pages.Style = PagesLinkHeader }},
		{"watch_each_cursor", func(w *WatchSpec) { w.Cursor.Order = OrderDescending }},
		{"watch_each_stream", func(w *WatchSpec) { w.Stream = "sample.websocket" }},
		{"watch_each_stream", func(w *WatchSpec) { w.Stream, w.StreamMatch = "sample.websocket", nil }},
		{"watch_each_variants", func(w *WatchSpec) {
			w.Variants = []PollVariant{{When: map[string]string{}, Request: w.Request}}
		}},
		{"watch_cursor_floor", func(w *WatchSpec) { w.Cursor.Floor, w.Cursor.From = true, "/next_ts" }},
		{"watch_cursor_floor", func(w *WatchSpec) { w.Cursor.Floor, w.Cursor.Order = true, OrderDescending }},
	}
	for _, c := range cases {
		m := eachManifest(t)
		w := m.Watches[msg]
		e := *w.Each
		e.Request.Query = map[string]string{"kind": "direct"}
		w.Each = &e
		c.mut(&w)
		m.Watches[msg] = w
		got := eachCodes(m)
		found := false
		for _, g := range got {
			found = found || g == c.code
		}
		if !found {
			t.Errorf("%s: lint gave %v", c.code, got)
		}
	}
	// A fan-out fed by a stream with a stream match of its own lints clean (slack.dm.message.created, 1.10.0).
	m0 := eachManifest(t)
	w0 := m0.Watches[msg]
	w0.Stream = "sample.websocket"
	w0.StreamMatch = &WatchStreamMatch{Targets: map[string]string{"team": "/team"}, Where: &StreamEvents{Pointer: "/kind", Types: []string{"direct"}}, KeepCadence: true}
	m0.Watches[msg] = w0
	for _, f := range Lint(m0) {
		if strings.HasPrefix(f.Code, "watch_each") || strings.HasPrefix(f.Code, "watch_stream") {
			t.Errorf("a fan-out with a stream match: %v", f)
		}
	}
	// A floor on an ascending per-item since cursor lints clean.
	m := load(t, "watches")
	w := m.Watches[msg]
	w.Cursor.Floor = true
	m.Watches[msg] = w
	if got := eachCodes(m); len(got) != 0 {
		t.Fatalf("floor lints with %v", got)
	}
}

// A stream match without targets (chat actors, account-wide kinds) lints clean only on a stream of the connection's
// own, which the lint allow-lists (OwnStream: websocket, long_poll): on a shared socket-mode socket, whose messages
// are every installation's, it must name targets even with an account match, so a targetless source never takes
// another connection's messages; and so must it on any mechanism the list doesn't name (a shared mechanism added
// later fails closed).
func TestEachUntargetedStreamMatch(t *testing.T) {
	targetless := func(t *testing.T, mechanism string) []Finding {
		t.Helper()
		m := eachManifest(t)
		m.Streams[0].Mechanism = mechanism
		w := m.Watches["sample.message.created"]
		w.Stream = "sample.websocket"
		w.StreamMatch = &WatchStreamMatch{Targets: map[string]string{}, Account: "/account"}
		m.Watches["sample.message.created"] = w
		var out []Finding
		for _, f := range Lint(m) {
			if f.Code == "watch_stream_match" && strings.HasSuffix(f.Path, ".targets") {
				out = append(out, f)
			}
		}
		return out
	}
	for _, mech := range []string{StreamWebSocket, StreamLongPoll} {
		if got := targetless(t, mech); len(got) != 0 || !OwnStream(mech) {
			t.Errorf("the connection's own %s stream: %v", mech, got)
		}
	}
	for _, mech := range []string{StreamSocketMode, "shared_hub", ""} {
		if got := targetless(t, mech); len(got) != 1 || OwnStream(mech) {
			t.Errorf("mechanism %q: %v, want the targets refused", mech, got)
		}
	}
}

// A fan-out's recency request with a rate group of its own (each.first.rate_group) is charged there, one request a
// poll, and the rest of the poll to the kind's group: GroupRequests and GroupPollRate split the poll, and
// SourcesAtCapFits weighs the kind in both groups. An undeclared group is refused.
func TestEachFirstRateGroup(t *testing.T) {
	m := eachManifest(t)
	m.RateGroups["search"] = RateGroup{RPS: 0.33, Assumption: "a search tier", PollShare: 0.5, SourcesAtCap: 3}
	w := m.Watches["sample.message.created"]
	w.RateGroup = "rest"
	w.RequestsPerPoll = 10
	w.Each.First = &PollEachFirst{Op: w.Op, Request: w.Each.Request, List: "/m", ID: "/c", Item: "/ts", At: "/ts", RateGroup: "search"}
	m.Watches["sample.message.created"] = w
	for _, f := range Lint(m) {
		if strings.HasPrefix(f.Code, "watch_each") || f.Code == "watch_rate_group_unknown" || strings.HasPrefix(f.Path, "rate_groups.search") {
			t.Errorf("lint: %v", f)
		}
	}
	if got := FirstRateGroup(w); got != "search" {
		t.Fatalf("FirstRateGroup %q", got)
	}
	if r, s, o := GroupRequests(w, "rest"), GroupRequests(w, "search"), GroupRequests(w, "other"); r != 9 || s != 1 || o != 0 {
		t.Errorf("GroupRequests rest %d search %d other %d, want 9 1 0", r, s, o)
	}
	c, maxS := 30*time.Second, time.Duration(w.Cadence.MaxS)*time.Second
	all := latency.SourcePollRate(w.RequestsPerPoll, c, maxS)
	if r, s := GroupPollRate(w, "rest", c, maxS), GroupPollRate(w, "search", c, maxS); math.Abs(r+s-all) > 1e-12 || math.Abs(s-all/10) > 1e-12 {
		t.Errorf("GroupPollRate rest %v search %v, poll %v", r, s, all)
	}
	// The search group weighs the fan-out's one request a poll: as many sources as fit in its share, and no more.
	fit := int(0.5 * 0.33 / GroupPollRate(w, "search", c, maxS))
	g := m.RateGroups["search"]
	g.SourcesAtCap = fit
	m.RateGroups["search"] = g
	if !SourcesAtCapFits(m, "search") {
		t.Errorf("%d sources don't fit the search group", fit)
	}
	g.SourcesAtCap = fit + 1
	m.RateGroups["search"] = g
	if SourcesAtCapFits(m, "search") {
		t.Errorf("%d sources fit the search group: the recency requests aren't counted", fit+1)
	}
	// Without a group of its own the recency request is the kind's.
	w.Each.First.RateGroup = ""
	if FirstRateGroup(w) != "" || GroupRequests(w, "rest") != 10 || GroupRequests(w, "search") != 0 {
		t.Errorf("no first group: rest %d search %d", GroupRequests(w, "rest"), GroupRequests(w, "search"))
	}
	w.Each.First.RateGroup = "nope"
	m.Watches["sample.message.created"] = w
	found := false
	for _, f := range Lint(m) {
		found = found || (f.Code == "watch_rate_group_unknown" && strings.HasSuffix(f.Path, ".first.rate_group"))
	}
	if !found {
		t.Error("an undeclared first rate group lints clean")
	}
	// The kind's own group named again, or "default" for a kind without one, is refused: the gateway reads a kind
	// without a group as "default" and the broker as none, so they would charge the request differently.
	m.RateGroups["default"] = RateGroup{RPS: 1, Assumption: "a default group", PollShare: 0.5, SourcesAtCap: 1}
	for _, tc := range []struct{ kind, first string }{{"rest", "rest"}, {"", "default"}} {
		w.RateGroup, w.Each.First.RateGroup = tc.kind, tc.first
		m.Watches["sample.message.created"] = w
		found = false
		for _, f := range Lint(m) {
			found = found || (f.Code == "watch_each_first_rate_group" && strings.HasSuffix(f.Path, ".first.rate_group"))
		}
		if !found {
			t.Errorf("kind group %q, first rate group %q lints clean", tc.kind, tc.first)
		}
	}
}
