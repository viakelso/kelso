package manifest

import (
	"errors"
	"slices"
	"testing"
)

// A mail- and calendar-shaped manifest: two API roots under one credential, the second named by its routes.
func twoRootManifest() Manifest {
	m := baseManifest()
	m.Fence["default"] = []string{"https://mail.example/mail/v1/", "https://www.example/calendar/v3/", "https://id.example/v1/userinfo"}
	m.Raw = nil
	m.Account.Probe = Probe{Method: "GET", Path: "/users/me/profile"}
	m.Ops = []Op{
		{ID: "chat.message.list", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "GET", Path: "/users/me/messages"}}},
		{ID: "chat.event.list", Version: 1, Kind: KindRead, Risk: 1,
			Routes: []Route{{Method: "GET", Path: "/calendars/{calendar}/events", Base: "https://www.example/calendar/v3/"}}},
	}
	return m
}

func TestRouteBaseURLAndMatch(t *testing.T) {
	b := bind(t, twoRootManifest())
	u, err := b.URLAt("default", "https://www.example/calendar/v3/", "/calendars/primary/events", "syncToken=x")
	if err != nil || u.String() != "https://www.example/calendar/v3/calendars/primary/events?syncToken=x" {
		t.Fatalf("URLAt = %s, %v", u, err)
	}
	if u0, err := b.URLAt("default", "", "/users/me/messages", ""); err != nil || u0.String() != "https://mail.example/mail/v1/users/me/messages" {
		t.Fatalf("URLAt without a base = %s, %v", u0, err)
	}
	if _, err := b.URLAt("default", "https://other.example/", "/x", ""); !errors.Is(err, ErrOutsideBase) {
		t.Errorf("a base that is not a prefix entry: %v", err)
	}
	if _, err := b.URLAt("default", "https://id.example/v1/userinfo", "/x", ""); !errors.Is(err, ErrOutsideBase) {
		t.Errorf("an exact entry is no base: %v", err)
	}
	cases := []struct {
		op, url string
		ok      bool
	}{
		{"chat.event.list@1", "https://www.example/calendar/v3/calendars/primary/events", true},
		{"chat.message.list@1", "https://mail.example/mail/v1/users/me/messages", true},
		// Once a slot names bases, each route matches only under its own.
		{"chat.event.list@1", "https://mail.example/mail/v1/calendars/primary/events", false},
		{"chat.message.list@1", "https://www.example/calendar/v3/users/me/messages", false},
	}
	for _, c := range cases {
		_, err := b.MatchOp(c.op, "GET", mustURL(t, c.url))
		if (err == nil) != c.ok {
			t.Errorf("MatchOp(%s, %s) = %v, want ok %v", c.op, c.url, err, c.ok)
		}
	}
}

// Without any named base a slot keeps the plain rule: a route matches under any prefix entry of its slot.
func TestRouteWithoutBaseMatchesAnyPrefix(t *testing.T) {
	m := twoRootManifest()
	m.Ops[1].Routes[0].Base = ""
	b := bind(t, m)
	if _, err := b.MatchOp("chat.message.list@1", "GET", mustURL(t, "https://www.example/calendar/v3/users/me/messages")); err != nil {
		t.Errorf("matching without a named base: %v", err)
	}
}

func TestResolveBase(t *testing.T) {
	m := twoRootManifest()
	e, err := ResolveBase(m, nil, "", "https://www.example/calendar/v3/")
	if err != nil || e.Host != "www.example" || e.PathPrefix != "/calendar/v3/" {
		t.Fatalf("ResolveBase = %+v, %v", e, err)
	}
	if e, err := ResolveBase(m, nil, "default", ""); err != nil || e.Host != "mail.example" {
		t.Fatalf("ResolveBase first = %+v, %v", e, err)
	}
	if _, err := ResolveBase(m, nil, "default", "https://www.example/calendar/"); err == nil {
		t.Error("a base must be written exactly as in the fence")
	}
	if _, err := ResolveBase(m, nil, "oauth", ""); err == nil {
		t.Error("a slot without prefix entries has no base")
	}
}

func TestLintRouteBase(t *testing.T) {
	m := twoRootManifest()
	m.Ops[1].Routes[0].Base = "https://www.example/calendar/"
	if fs := Lint(m); !slices.Contains(codes(fs), "route_base") {
		t.Errorf("lint = %v, want route_base", codes(fs))
	}
	m = twoRootManifest()
	m.Ops[1].Routes[0].Base = "https://id.example/v1/userinfo"
	if fs := Lint(m); !slices.Contains(codes(fs), "route_base") {
		t.Errorf("an exact entry as base: lint = %v", codes(fs))
	}
}

func TestLintWatchRequestBase(t *testing.T) {
	m := twoRootManifest()
	m.Ops[1].Identity = &ItemIdentity{Type: "chat.event", List: "/items", ID: "/id"}
	w := WatchSpec{
		Op:      "chat.event.list@1",
		Request: PollRequest{Method: "GET", Path: "/calendars/{args.calendar}/events", Query: map[string]string{"syncToken": "{cursor.token}"}},
		Cursor:  PollCursor{Kind: CursorToken, From: "/nextSyncToken", Expired: []int{410}},
		Item:    PollItem{List: "/items", ID: "/id", Version: "/etag", VersionOrder: VersionEquality},
		Pages:   PollPages{Style: PagesCursor, Max: 5, Next: "/nextPageToken", Param: "pageToken"},
		Cadence: PollCadence{MinS: 60, DefaultS: 120, MaxS: 240},
		Events:  map[string]EventClass{"calendar.event.updated": {Class: "activity"}},
	}
	m.Watches = map[string]WatchSpec{"chat.event.changed": w}
	if fs := Lint(m); !slices.Contains(codes(fs), "watch_request_route") {
		t.Errorf("a request without the route's base: lint = %v", codes(fs))
	}
	w.Request.Base = "https://www.example/calendar/v3/"
	m.Watches = map[string]WatchSpec{"chat.event.changed": w}
	if fs := Lint(m); len(fs) > 0 {
		t.Errorf("lint = %v", fs)
	}
}

// A REST root and a GraphQL endpoint beside it that the fence names exactly (GitLab's /api/v4/ and /api/graphql):
// a route reaches the endpoint through a base beside the exact entry, and only that URL.
func besideManifest() Manifest {
	m := baseManifest()
	m.Fence["default"] = []string{"https://git.example/api/v4/", "https://git.example/api/graphql"}
	m.Raw = nil
	m.Account.Probe = Probe{Method: "GET", Path: "/user"}
	m.Ops = []Op{
		{ID: "chat.project.get", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "GET", Path: "/projects/{project}"}}},
		{ID: "chat.item.children", Version: 1, Kind: KindRead, Risk: 1,
			Routes: []Route{{Method: "POST", Path: "/graphql", Base: "https://git.example/api", ReadPost: true,
				Documents: []string{DocumentHash("query Q { x }")}}}},
	}
	return m
}

func TestRouteBaseBesideExactEntry(t *testing.T) {
	m := besideManifest()
	if fs := Lint(m); len(fs) > 0 {
		t.Fatalf("lint = %v", fs)
	}
	b := bind(t, m)
	u, err := b.URLAt("default", "https://git.example/api", "/graphql", "")
	if err != nil || u.String() != "https://git.example/api/graphql" {
		t.Fatalf("URLAt = %s, %v", u, err)
	}
	if e, err := ResolveBase(m, nil, "default", "https://git.example/api"); err != nil || e.PathPrefix != "/api/" {
		t.Fatalf("ResolveBase = %+v, %v", e, err)
	}
	cases := []struct {
		op, method, url string
		ok              bool
	}{
		{"chat.item.children@1", "POST", "https://git.example/api/graphql", true},
		{"chat.project.get@1", "GET", "https://git.example/api/v4/projects/1", true},
		// The base beside the entry is no prefix for other routes, and the GraphQL route is not under /api/v4/.
		{"chat.project.get@1", "GET", "https://git.example/api/projects/1", false},
		{"chat.item.children@1", "POST", "https://git.example/api/v4/graphql", false},
		{"chat.item.children@1", "POST", "https://git.example/api/graphql/x", false},
	}
	for _, c := range cases {
		_, err := b.MatchOp(c.op, c.method, mustURL(t, c.url))
		if (err == nil) != c.ok {
			t.Errorf("MatchOp(%s, %s) = %v, want ok %v", c.op, c.url, err, c.ok)
		}
	}
}

func TestLintRouteBaseBeside(t *testing.T) {
	m := besideManifest()
	m.Ops[1].Routes[0].Path = "/other"
	if fs := Lint(m); !slices.Contains(codes(fs), "route_base") {
		t.Errorf("a path that doesn't spell the exact entry: lint = %v", codes(fs))
	}
	m = besideManifest()
	m.Ops[1].Routes[0].Path = "/v4/"
	if fs := Lint(m); !slices.Contains(codes(fs), "route_base") {
		t.Errorf("a path that spells the prefix entry: lint = %v", codes(fs))
	}
	m = besideManifest()
	m.Ops[1].Routes[0].Base = "https://git.example"
	if fs := Lint(m); !slices.Contains(codes(fs), "route_base") {
		t.Errorf("a base two segments above the entry: lint = %v", codes(fs))
	}
}

// The broker doesn't lint what it loads: the router refuses a route on a base beside an exact entry that lint
// refuses, so such a route can't match anywhere under the base but at the entry, nor carry an unpinned document.
func TestRouterRefusesUnlintedBesideRoute(t *testing.T) {
	if _, err := NewRouter(besideManifest()); err != nil {
		t.Fatalf("NewRouter = %v", err)
	}
	for name, edit := range map[string]func(*Route){
		"a template path":         func(rt *Route) { rt.Path = "/{x}" },
		"a path under the entry":  func(rt *Route) { rt.Path = "/graphql/x" },
		"a path beside the entry": func(rt *Route) { rt.Path = "/v4/projects" },
		"a trailing slash":        func(rt *Route) { rt.Path = "/graphql/" },
		"no documents":            func(rt *Route) { rt.Documents = nil },
		"a GET":                   func(rt *Route) { rt.Method, rt.ReadPost, rt.Documents = "GET", false, nil },
	} {
		m := besideManifest()
		edit(&m.Ops[1].Routes[0])
		if _, err := NewRouter(m); !errors.Is(err, ErrInvalidRoutes) {
			t.Errorf("%s: NewRouter = %v, want ErrInvalidRoutes", name, err)
		}
		if fs := Lint(m); !slices.Contains(codes(fs), "route_base") && !slices.Contains(codes(fs), "route_documents") {
			t.Errorf("%s: lint = %v", name, codes(fs))
		}
	}
}
