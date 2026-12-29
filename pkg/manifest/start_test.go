package manifest

import (
	"encoding/json"
	"slices"
	"testing"
)

// A mail-history-shaped watch: a token cursor whose first token comes from a start request.
func startManifest() Manifest {
	m := twoRootManifest()
	m.Ops[0].Routes = append(m.Ops[0].Routes, Route{Method: "GET", Path: "/users/me/history"}, Route{Method: "GET", Path: "/users/me/profile"})
	m.Ops[0].Identity = &ItemIdentity{Type: "chat.message", List: "/items", ID: "/id"}
	m.Watches = map[string]WatchSpec{"chat.message.received": {
		Op:      "chat.message.list@1",
		Request: PollRequest{Method: "GET", Path: "/users/me/history", Query: map[string]string{"startHistoryId": "{cursor.token}"}},
		Cursor: PollCursor{Kind: CursorToken, From: "/historyId", Expired: []int{404},
			Start: &PollStart{Request: PollRequest{Method: "GET", Path: "/users/me/profile"}, From: "/historyId"}},
		Item:    PollItem{List: "/history", ID: "/id", Version: "/id", VersionOrder: VersionNumber},
		Pages:   PollPages{Style: PagesCursor, Max: 5, Next: "/nextPageToken", Param: "pageToken"},
		Cadence: PollCadence{MinS: 30, DefaultS: 30, MaxS: 50},
		Events:  map[string]EventClass{"mail.received": {Class: "mail"}},
	}}
	return m
}

func TestLintCursorStart(t *testing.T) {
	if fs := Lint(startManifest()); len(fs) > 0 {
		t.Fatalf("lint = %v", fs)
	}
	cases := map[string]func(w *WatchSpec){
		"not a route of the op": func(w *WatchSpec) { w.Cursor.Start.Request.Path = "/users/me/settings" },
		"bad pointer":           func(w *WatchSpec) { w.Cursor.Start.From = "historyId" },
		"no pointer":            func(w *WatchSpec) { w.Cursor.Start.From = "" },
		"uses the cursor":       func(w *WatchSpec) { w.Cursor.Start.Request.Query = map[string]string{"x": "{cursor.token}"} },
		"not a token cursor": func(w *WatchSpec) {
			w.Cursor.Kind, w.Cursor.Expired = CursorSince, nil
		},
	}
	for name, mut := range cases {
		m := startManifest()
		w := m.Watches["chat.message.received"]
		st := *w.Cursor.Start
		w.Cursor.Start = &st
		mut(&w)
		m.Watches["chat.message.received"] = w
		fs := codes(Lint(m))
		if !slices.Contains(fs, "watch_cursor_start") && !slices.Contains(fs, "watch_request_route") {
			t.Errorf("%s: lint = %v", name, fs)
		}
	}
}

func TestCursorStartJSON(t *testing.T) {
	var c PollCursor
	in := `{"kind":"token","from":"/historyId","start":{"request":{"method":"GET","path":"/users/me/profile"},"from":"/historyId"}}`
	if err := json.Unmarshal([]byte(in), &c); err != nil || c.Start == nil || c.Start.From != "/historyId" || c.Start.Request.Path != "/users/me/profile" {
		t.Fatalf("decode = %+v, %v", c, err)
	}
	out, _ := json.Marshal(PollCursor{Kind: CursorSince, From: "/x"})
	if string(out) != `{"kind":"since","from":"/x"}` {
		t.Errorf("an absent start must not encode: %s", out)
	}
}
