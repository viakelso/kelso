package kit_test

import (
	"errors"
	"net/url"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

var (
	readOp = manifest.Op{ID: "demo.issue.get", Version: 1, Kind: manifest.KindRead, Routes: []manifest.Route{
		{Method: "GET", Path: "/repos/{owner}/{repo}/issues/{number}"},
		{Method: "POST", Path: "/search", ReadPost: true},
		{Method: "POST", Path: "/graphql"},
		{Method: "GET", Path: "/files/{name}.json"},
		{Method: "GET", Path: "/user", Slot: "alt"},
	}}
	writeOp = manifest.Op{ID: "demo.issue.comment.create", Version: 1, Kind: manifest.KindWrite, Routes: []manifest.Route{
		{Method: "POST", Path: "/repos/{owner}/{repo}/issues/{number}/comments"},
		{Method: "GET", Path: "/repos/{owner}/{repo}/issues/{number}"},
	}}
	allowAccept = &manifest.Headers{Request: []string{"accept", "X-GitHub-Api-Version", "Authorization"}}
)

func issueReq(opts ...kit.RequestOption) *kit.Request {
	return kit.NewRequest("get", "/repos/{owner}/{repo}/issues/{number}", opts...)
}

func TestPrepare(t *testing.T) {
	p, err := kit.Prepare(readOp, allowAccept, nil, issueReq(kit.Path("kelso test", "wid,gets", 7), kit.Query("b", 2), kit.Query("a", "x y"),
		kit.QueryIf("empty", ""), kit.QueryIf("zero", 0), kit.Header("accept", "application/json")))
	if err != nil {
		t.Fatal(err)
	}
	if p.Method != "GET" || p.Slot != "default" || p.Path != "/repos/kelso%20test/wid%2Cgets/issues/7" || p.RawQuery != "a=x+y&b=2" {
		t.Fatalf("prepared = %+v", p)
	}
	if p.Header.Get("Accept") != "application/json" || p.URL("https://api.github.com/") != "https://api.github.com/repos/kelso%20test/wid%2Cgets/issues/7?a=x+y&b=2" {
		t.Fatalf("prepared = %+v url %s", p, p.URL("https://api.github.com/"))
	}
	p, err = kit.Prepare(readOp, nil, nil, kit.NewRequest("GET", "/repos/{owner}/{repo}/issues/{number}",
		kit.PathParam("number", uint8(3)), kit.PathParam("repo", true), kit.PathParam("owner", int64(-1))))
	if err != nil || p.Path != "/repos/-1/true/issues/3" {
		t.Fatalf("named params: %+v %v", p, err)
	}
}

// Route templates match one segment per placeholder, and a placeholder takes exactly one plain segment,
// never a slash or dot segment. Here the request names its template, so the checks are on the values.
func TestPreparePathValues(t *testing.T) {
	ok := map[string]string{
		"abc123":      "abc123",
		"a b":         "a%20b",
		".github":     ".github",
		".well-known": ".well-known",
		"...":         "...",
		"100%":        "100%25",
		"%zz":         "%25zz",
		"a=1":         "a=1",
		"a@b:c":       "a@b:c",
		"a!*()":       "a%21%2A%28%29",
		"q?x=1":       "q%3Fx=1",
		"frag#x":      "frag%23x",
		"ünïcødé":     url.PathEscape("ünïcødé"),
		"a\u202eb":    url.PathEscape("a\u202eb"),
		"x..y":        "x..y",
		"label:value": "label:value",
	}
	for v, want := range ok {
		p, err := kit.Prepare(readOp, nil, nil, issueReq(kit.Path("o", v, 1)))
		if err != nil {
			t.Errorf("%q: %v", v, err)
			continue
		}
		if got := strings.Split(p.Path, "/")[3]; got != want {
			t.Errorf("%q → %q, want %q", v, got, want)
		}
		if n := strings.Count(p.Path, "/"); n != 5 {
			t.Errorf("%q: path %s has %d segments", v, p.Path, n)
		}
	}
	// Refused as the broker's path check (netguard.CheckPath) refuses them: dot segments, ";" (path parameters),
	// "%" followed by two hex digits (an escape that survives one decoding), separators and controls.
	for _, v := range []string{"a;x=1", ";", "", ".", "..", "%2e%2e", "a%2Fb", "%E0%A4%A", "%41", "a/b", "/", "a\\b", "a\x00b", "a\nb", "a\x7fb", strings.Repeat("x", 1025)} {
		_, err := kit.Prepare(readOp, nil, nil, issueReq(kit.Path("o", v, 1)))
		wantCode(t, err, "invalid_input")
		if strings.Contains(err.Error(), v) && v != "" && v != "." && v != "/" {
			t.Errorf("error echoes the value %q: %v", v, err)
		}
	}
}

func TestPrepareRefuses(t *testing.T) {
	tests := []struct {
		name string
		op   manifest.Op
		req  *kit.Request
		want error // nil: any internal CallError
	}{
		{"undeclared path", readOp, kit.NewRequest("GET", "/repos/{owner}/{repo}", kit.Path("a", "b")), kit.ErrRouteNotDeclared},
		{"other method", readOp, kit.NewRequest("DELETE", "/repos/{owner}/{repo}/issues/{number}", kit.Path("a", "b", 1)), kit.ErrRouteNotDeclared},
		{"unknown method", readOp, kit.NewRequest("TRACE", "/search"), kit.ErrRouteNotDeclared},
		{"read op POST without read_post", readOp, kit.NewRequest("POST", "/graphql", kit.JSON(map[string]string{"query": "{}"})), kit.ErrRouteNotDeclared},
		{"wrong slot", readOp, kit.NewRequest("GET", "/user"), kit.ErrRouteNotDeclared},
		{"partial placeholder", readOp, kit.NewRequest("GET", "/files/{name}.json", kit.PathParam("name", "x")), nil},
		{"missing value", readOp, issueReq(kit.PathParam("owner", "a"), kit.PathParam("repo", "b")), nil},
		{"extra value", readOp, issueReq(kit.Path("a", "b", 1), kit.PathParam("x", "y")), nil},
		{"arity", readOp, issueReq(kit.Path("a", "b")), nil},
		{"value type", readOp, issueReq(kit.Path("a", "b", 1.5)), nil},
		{"query type", readOp, issueReq(kit.Path("a", "b", 1), kit.Query("x", []string{"y"})), nil},
		{"json body", writeOp, kit.NewRequest("POST", "/repos/{owner}/{repo}/issues/{number}/comments", kit.Path("a", "b", 1), kit.JSON(make(chan int))), nil},
		{"authorization", readOp, issueReq(kit.Path("a", "b", 1), kit.Header("Authorization", "Bearer x")), nil},
		{"cookie", readOp, issueReq(kit.Path("a", "b", 1), kit.Header("Cookie", "a=b")), nil},
		{"method override", readOp, issueReq(kit.Path("a", "b", 1), kit.Header("X-HTTP-Method-Override", "DELETE")), nil},
		{"not allow-listed", readOp, issueReq(kit.Path("a", "b", 1), kit.Header("X-Other", "1")), nil},
		{"content-type header", writeOp, kit.NewRequest("POST", "/repos/{owner}/{repo}/issues/{number}/comments", kit.Path("a", "b", 1), kit.Header("Accept", "x"), kit.Header("Content-Type", "text/plain")), nil},
		{"header injection", readOp, issueReq(kit.Path("a", "b", 1), kit.Header("Accept", "x\r\nAuthorization: y")), nil},
		{"GET with body", readOp, issueReq(kit.Path("a", "b", 1), kit.Body("text/plain", []byte("x"))), nil},
		{"body without type", writeOp, kit.NewRequest("POST", "/repos/{owner}/{repo}/issues/{number}/comments", kit.Path("a", "b", 1), kit.Body("", []byte("x"))), nil},
		{"nil", readOp, nil, nil},
	}
	hdr := &manifest.Headers{Request: []string{"Accept", "Content-Type", "X-HTTP-Method-Override", "Cookie", "Authorization"}}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := kit.Prepare(tt.op, hdr, nil, tt.req)
			if tt.want != nil {
				if !errors.Is(err, tt.want) {
					t.Fatalf("err = %v, want %v", err, tt.want)
				}
				return
			}
			wantCode(t, err, "internal")
		})
	}
	// Body size cap.
	big := kit.NewRequest("POST", "/repos/{owner}/{repo}/issues/{number}/comments", kit.Path("a", "b", 1), kit.Body("text/plain", make([]byte, 11)))
	_, err := kit.Prepare(writeOp, nil, &manifest.Limits{MaxRequestBytes: 10}, big)
	wantCode(t, err, "invalid_input")
	if p, err := kit.Prepare(writeOp, nil, &manifest.Limits{MaxRequestBytes: 11}, big); err != nil || p.Header.Get("Content-Type") != "text/plain" {
		t.Fatalf("at the cap: %v", err)
	}
	// A write op may read through its own routes; a read op may POST a read_post route.
	if _, err := kit.Prepare(writeOp, nil, nil, kit.NewRequest("GET", "/repos/{owner}/{repo}/issues/{number}", kit.Path("a", "b", 1))); err != nil {
		t.Fatal(err)
	}
	if _, err := kit.Prepare(readOp, nil, nil, kit.NewRequest("POST", "/search", kit.Form(url.Values{"q": {"x"}}))); err != nil {
		t.Fatal(err)
	}
	if _, err := kit.Prepare(readOp, nil, nil, kit.NewRequest("GET", "/user", kit.Slot("alt"))); err != nil {
		t.Fatal(err)
	}
}

func TestBaseURL(t *testing.T) {
	m := manifest.Manifest{
		Config: []manifest.ConfigField{{Name: "site", Pattern: "[a-z0-9-]+"}},
		Fence: map[string][]string{
			"default": {"https://openidconnect.googleapis.com/v1/userinfo", "https://gmail.googleapis.com/gmail/v1/"},
			"oauth":   {"https://auth.example/token"},
			"tpl":     {"https://{config.site}.atlassian.net/"},
			"port":    {"https://api.example:8443/v2/"},
		},
	}
	cfg := map[string]string{"site": "acme"}
	for slot, want := range map[string]string{
		"":        "https://gmail.googleapis.com/gmail/v1",
		"default": "https://gmail.googleapis.com/gmail/v1",
		"tpl":     "https://acme.atlassian.net",
		"port":    "https://api.example:8443/v2",
	} {
		if b, err := kit.BaseURL(m, cfg, slot); err != nil || b != want {
			t.Errorf("slot %q = %q %v, want %q", slot, b, err, want)
		}
	}
	for _, slot := range []string{"oauth", "none"} {
		if _, err := kit.BaseURL(m, cfg, slot); err == nil {
			t.Errorf("slot %s has a base", slot)
		}
	}
	for _, bad := range []map[string]string{nil, {"site": "a.b/c"}, {"site": "acme", "other": "x"}} {
		if _, err := kit.BaseURL(m, bad, "tpl"); err == nil {
			t.Errorf("config %v resolves", bad)
		}
	}
}

// BaseURL is the base manifest.Bound.URL builds with: base + path is the URL the broker matches and hashes.
func TestBaseURLMatchesBound(t *testing.T) {
	m := manifest.Manifest{
		ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Config: []manifest.ConfigField{{Name: "site", Pattern: "[a-z0-9-]+"}},
		Fence:  map[string][]string{"default": {"https://{config.site}.example.com/rest/api/3/", "https://other.example/"}},
		Ops: []manifest.Op{{ID: "demo.thing.get", Version: 1, Kind: manifest.KindRead, Risk: 1,
			Routes: []manifest.Route{{Method: "GET", Path: "/things/{id}"}}}},
	}
	r, err := manifest.NewRouter(m)
	if err != nil {
		t.Fatalf("router: %v", err)
	}
	cfg := map[string]string{"site": "acme"}
	bound, err := r.Bind(cfg)
	if err != nil {
		t.Fatal(err)
	}
	base, err := kit.BaseURL(m, cfg, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/repos/o/.github/issues/1", "/search", "/a%20b"} {
		want, err := bound.URL("default", path, "")
		if err != nil {
			t.Fatal(err)
		}
		if got := base + path; got != want.String() {
			t.Errorf("%s: kit %q, broker %q", path, got, want.String())
		}
	}
}

func FuzzPreparePath(f *testing.F) {
	for _, s := range []string{"a", "..", "%2e", "a/b", "\\", "ü", "a;b", "?#", "\u202e"} {
		f.Add(s, s)
	}
	f.Fuzz(func(t *testing.T, a, b string) {
		p, err := kit.Prepare(readOp, nil, nil, issueReq(kit.Path(a, b, 1)))
		if err != nil {
			wantCode(t, err, "invalid_input")
			return
		}
		segs := strings.Split(p.Path, "/")
		if len(segs) != 6 || segs[1] != "repos" || segs[4] != "issues" || segs[5] != "1" {
			t.Fatalf("path %q escapes its template", p.Path)
		}
		for _, s := range segs[2:4] {
			u, err := url.PathUnescape(s)
			if err != nil || u == "" || u == "." || u == ".." || strings.ContainsAny(u, "/\\;") {
				t.Fatalf("segment %q of %q", s, p.Path)
			}
		}
		if err := netguard.CheckPath(p.Path); err != nil {
			t.Fatalf("path %q would be refused by the broker: %v", p.Path, err)
		}
		u, err := url.Parse(p.URL("https://api.example"))
		if err != nil || u.Host != "api.example" || u.RawQuery != "" || u.Fragment != "" {
			t.Fatalf("url of %q: %v", p.Path, err)
		}
	})
}

// PlainSegment accepts exactly the values that, escaped, pass the broker's path check.
func FuzzPlainSegment(f *testing.F) {
	for _, s := range []string{"a", ".", "..", ".github", "%2e", "%zz", "100%", "a/b", "\\", "ü", "a;b", "\x7f", "\u202e", "\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		broker := len(v) <= 1024 && netguard.CheckPath("/"+url.PathEscape(v)) == nil && v != ""
		if got := kit.PlainSegment(v); got != broker {
			t.Fatalf("PlainSegment(%q) = %v, broker accepts %v", v, got, broker)
		}
	})
}

// Method-override query parameters and repeated placeholders are refused.
func TestPrepareOverridesAndRepeats(t *testing.T) {
	for _, k := range []string{"_method", "_METHOD", "X-HTTP-Method-Override"} {
		_, err := kit.Prepare(readOp, nil, nil, issueReq(kit.Path("a", "b", 1), kit.Query(k, "DELETE")))
		wantCode(t, err, "internal")
	}
	op := manifest.Op{ID: "demo.x.get", Version: 1, Kind: manifest.KindRead, Routes: []manifest.Route{{Method: "GET", Path: "/x/{id}/y/{id}"}}}
	_, err := kit.Prepare(op, nil, nil, kit.NewRequest("GET", "/x/{id}/y/{id}", kit.PathParam("id", "a")))
	if err == nil || !strings.Contains(err.Error(), "repeats the placeholder") {
		t.Fatalf("err = %v", err)
	}
}

// TestPrepareDeleteBody: a DELETE carries a body only on a route that declares delete_body; every other DELETE (and
// GET or HEAD) still refuses one, and a delete_body route still sends without a body.
func TestPrepareDeleteBody(t *testing.T) {
	op := manifest.Op{ID: "demo.issue.assignee.remove", Version: 1, Kind: manifest.KindWrite, Routes: []manifest.Route{
		{Method: "DELETE", Path: "/repos/{owner}/{repo}/issues/{number}/assignees", DeleteBody: true},
		{Method: "DELETE", Path: "/repos/{owner}/{repo}/issues/{number}/labels/{label}"},
	}}
	body := kit.JSON(map[string][]string{"assignees": {"octo"}})
	p, err := kit.Prepare(op, nil, nil, kit.NewRequest("DELETE", "/repos/{owner}/{repo}/issues/{number}/assignees", kit.Path("a", "b", 1), body))
	if err != nil || string(p.Body) != `{"assignees":["octo"]}` || p.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("delete_body route: %v %+v", err, p)
	}
	if _, err := kit.Prepare(op, nil, nil, kit.NewRequest("DELETE", "/repos/{owner}/{repo}/issues/{number}/assignees", kit.Path("a", "b", 1))); err != nil {
		t.Fatalf("delete_body route without a body: %v", err)
	}
	_, err = kit.Prepare(op, nil, nil, kit.NewRequest("DELETE", "/repos/{owner}/{repo}/issues/{number}/labels/{label}", kit.Path("a", "b", 1, "bug"), body))
	wantCode(t, err, "internal")
	for _, rt := range []manifest.Route{{Method: "GET", DeleteBody: true}, {Method: "HEAD"}, {Method: "DELETE"}} {
		if manifest.BodyAllowed(rt) {
			t.Errorf("BodyAllowed(%+v) = true", rt)
		}
	}
	for _, rt := range []manifest.Route{{Method: "DELETE", DeleteBody: true}, {Method: "POST"}, {Method: "PATCH"}, {Method: "PUT"}} {
		if !manifest.BodyAllowed(rt) {
			t.Errorf("BodyAllowed(%+v) = false", rt)
		}
	}
}

// A route that names its base is built from that base, and the URL agrees with manifest.Bound.URLAt.
func TestRouteBaseURLMatchesBound(t *testing.T) {
	const cal = "https://www.{config.site}.example/calendar/v3/"
	m := manifest.Manifest{
		ID: "demo", Version: "1.0.0", Contract: manifest.ContractVersion,
		Config: []manifest.ConfigField{{Name: "site", Pattern: "[a-z0-9-]+"}},
		Fence:  map[string][]string{"default": {"https://mail.example/mail/v1/", cal}},
		Ops: []manifest.Op{{ID: "demo.event.get", Version: 1, Kind: manifest.KindRead, Risk: 1,
			Routes: []manifest.Route{{Method: "GET", Path: "/calendars/{id}/events", Base: cal}}}},
	}
	cfg := map[string]string{"site": "acme"}
	p, err := kit.Prepare(m.Ops[0], nil, nil, kit.NewRequest("GET", "/calendars/{id}/events", kit.Path("primary")))
	if err != nil {
		t.Fatal(err)
	}
	base, err := p.BaseURL(m, cfg)
	if err != nil || base != "https://www.acme.example/calendar/v3" {
		t.Fatalf("base = %q %v", base, err)
	}
	r, err := manifest.NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.Bind(cfg)
	if err != nil {
		t.Fatal(err)
	}
	u, err := b.URLAt("default", cal, p.Path, p.RawQuery)
	if err != nil || u.String() != p.URL(base) {
		t.Fatalf("Bound.URLAt = %s %v, kit = %s", u, err, p.URL(base))
	}
	if _, err := b.MatchOp("demo.event.get@1", "GET", u); err != nil {
		t.Errorf("MatchOp: %v", err)
	}
	if _, err := kit.RouteBaseURL(m, cfg, "default", "https://elsewhere.example/"); err == nil {
		t.Error("a base outside the fence resolved")
	}
	if b0, err := kit.RouteBaseURL(m, cfg, "", ""); err != nil || b0 != "https://mail.example/mail/v1" {
		t.Errorf("no base = %q %v", b0, err)
	}
}
