package manifest

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func load(t testing.TB, name string) Manifest {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	m, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode %s: %v", name, err)
	}
	return m
}

func router(t testing.TB, name string) *Router {
	t.Helper()
	r, err := NewRouter(load(t, name))
	if err != nil {
		t.Fatalf("NewRouter %s: %v", name, err)
	}
	return r
}

// Route templates match one segment per placeholder.
func TestRouteTemplates(t *testing.T) {
	tpl, err := ParsePathTemplate("/rest/api/3/issue/{key}")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tpl.Match("/rest/api/3/issue/CAM-1", false); !ok {
		t.Error("CAM-1 must match")
	}
	for _, p := range []string{"/rest/api/3/issue/CAM-1/comment", "/rest/api/3/issueXCAM-1", "/rest/api/3/issue/", "/rest/api/3/issue"} {
		if _, ok := tpl.Match(p, false); ok {
			t.Errorf("%s matched", p)
		}
	}
	params, _ := tpl.Match("/rest/api/3/issue/CAM-1", false)
	if params["key"] != "CAM-1" {
		t.Errorf("params %v", params)
	}
	for _, bad := range []string{"rest/{x}", "/a/v{n}", "/a/{n}{m}", "/a/{N}", "/a/{n}/{n}", "/a/{}", "/a/../b", "/a//b", "/a/{n", "/a;b"} {
		if _, err := ParsePathTemplate(bad); err == nil {
			t.Errorf("ParsePathTemplate(%q) accepted", bad)
		}
	}
}

// Templated read POSTs: a placeholder takes exactly one plain segment, never a slash or dot segment, and
// a read POST is never the GraphQL path, however it is spelled: MatchOp and Classify of read_post routes.
func TestReadPostTemplates(t *testing.T) {
	m := Manifest{
		ID: "mm", Version: "1.0.0", Contract: 1,
		Fence: map[string][]string{"default": {"https://mm.example/"}},
		Raw:   &Raw{Base: "https://mm.example", Prefixes: []string{"/api/v4/", "/rest/api/3/"}},
		Ops: []Op{
			{ID: "mm.post.search", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "POST", Path: "/api/v4/teams/{team_id}/posts/search", ReadPost: true}}},
			{ID: "mm.issue.search", Version: 1, Kind: KindRead, Risk: 1, Routes: []Route{{Method: "POST", Path: "/rest/api/3/search/jql", ReadPost: true}}},
		},
	}
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.MatchOp("mm.post.search@1", "POST", "/api/v4/teams/abc123/posts/search"); err != nil {
		t.Errorf("team search: %v", err)
	}
	if c, err := r.Classify("POST", "/rest/api/3/search/jql"); err != nil || c.Kind != KindRead || !c.Known {
		t.Errorf("jql search: %+v %v", c, err)
	}
	for _, p := range []string{
		"/api/v4/teams/a/b/posts/search", "/api/v4/teams//posts/search", "/api/v4/teams/../posts/search",
		"/api/v4/teams/%2e%2e/posts/search", "/api/v4/teams/%2E%2E/posts/search", "/api/v4/teams/./posts/search", "/api/v4/teams/a%2Fb/posts/search",
		"/api/v4/teams/a%5Cb/posts/search", "/api/v4/teams/a;x=1/posts/search", "/api/v4/teams/%E0%A4%A/posts/search",
		"/api/v4/teams/abc/posts/search?x=1", "/api/v4/teams/abc/posts",
	} {
		if _, err := r.MatchOp("mm.post.search@1", "POST", p); err == nil {
			t.Errorf("MatchOp accepted %s", p)
		}
		if c, err := r.Classify("POST", p); err == nil && c.Kind == KindRead {
			t.Errorf("Classify read for %s", p)
		}
	}
	// A value that merely starts with a dot is a plain segment.
	if _, err := r.MatchOp("mm.post.search@1", "POST", "/api/v4/teams/.hidden/posts/search"); err != nil {
		t.Errorf("dot-led team id: %v", err)
	}
	if c, _ := r.Classify("POST", "/rest/api/3/search/jql/x"); c.Kind != KindWrite || c.Known {
		t.Errorf("below a read POST template must be an unknown write: %+v", c)
	}
	// The GraphQL path is never a raw request, in any spelling.
	g := m
	g.Raw = &Raw{Base: "https://mm.example", Prefixes: []string{"/graphql", "/search", "/api/v4/"}}
	g.GraphQL = &GraphQL{Path: "/graphql"}
	gr, err := NewRouter(g)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/graphql", "/graphql/", "/graphql/x", "/GraphQL"} {
		if _, err := gr.Classify("POST", p); !errors.Is(err, ErrGraphQLPath) {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, p := range []string{"/%67raphql", "/%zz"} {
		if _, err := gr.Classify("POST", p); !errors.Is(err, ErrBadPath) {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestMatchOp(t *testing.T) {
	r := router(t, "github")
	m, err := r.MatchOp("github.issue.comment.create@1", "POST", "/repos/acme/web/issues/7/comments")
	if err != nil || m.Slot != "default" || m.Params["number"] != "7" || m.Op.ID != "github.issue.comment.create" {
		t.Fatalf("match: %+v %v", m, err)
	}
	cases := []struct {
		ref, method, path string
		want              error
	}{
		{"github.issue.comment.create@2", "POST", "/repos/a/b/issues/1/comments", ErrUnknownOp},
		{"github.issue.comment.create", "POST", "/repos/a/b/issues/1/comments", ErrInvalidOpRef},
		{"github.issue.comment.create@01", "POST", "/repos/a/b/issues/1/comments", ErrInvalidOpRef},
		{"github.issue.comment.create@1", "PUT", "/repos/a/b/issues/1/comments", ErrNoRoute},
		{"github.issue.comment.create@1", "POST", "/repos/a/b/issues/1/comments/", ErrNoRoute},
		{"github.issue.comment.create@1", "POST", "/Repos/a/b/issues/1/comments", ErrNoRoute},
		{"github.issue.comment.create@1", "POST", "/repos/a/../issues/1/comments", ErrBadPath},
		{"github.issue.comment.create@1", "TRACE", "/repos/a/b/issues/1/comments", ErrBadMethod},
		{"github.issue.get@1", "DELETE", "/repos/a/b/issues/1", ErrNoRoute},
		{"github.issue.get@1", "GET", "/repos/a/b/issues/1/comments", ErrNoRoute},
	}
	for _, c := range cases {
		if _, err := r.MatchOp(c.ref, c.method, c.path); !errors.Is(err, c.want) {
			t.Errorf("MatchOp(%s %s %s) = %v, want %v", c.ref, c.method, c.path, err, c.want)
		}
	}
}

func TestClassifyRaw(t *testing.T) {
	r := router(t, "github")
	cases := []struct {
		method, path string
		kind         string
		known, crit  bool
		ops          []string
		err          error
	}{
		{"GET", "/repos/acme/web", KindRead, true, false, []string{"github.repo.get@1"}, nil},
		{"HEAD", "/repos/acme/web/issues/3", KindRead, true, false, []string{"github.issue.get@1"}, nil},
		{"DELETE", "/repos/acme/web", KindWrite, true, true, []string{"github.repo.delete@1"}, nil},
		// Raw prefixes compare exactly; below them, case folding only makes the class stricter.
		{"DELETE", "/Repos/acme/web", "", false, false, nil, ErrOutsideRaw},
		{"POST", "/repos/acme/web/ISSUES/3/Comments", KindWrite, true, false, []string{"github.issue.comment.create@1"}, nil},
		{"POST", "/repos/acme/web/issues/3/comments", KindWrite, true, false, []string{"github.issue.comment.create@1"}, nil},
		{"POST", "/search/issues", KindRead, true, false, []string{"github.search.issues@1"}, nil},
		{"GET", "/user", KindRead, false, false, nil, nil},
		{"GET", "/user/repos", KindRead, false, false, nil, nil},
		{"PUT", "/user/following/x", KindWrite, false, false, nil, nil},
		{"DELETE", "/repos/acme/web/hooks/1", KindWrite, false, false, nil, nil},
		{"GET", "/users/x", "", false, false, nil, ErrOutsideRaw},
		{"GET", "/repos", "", false, false, nil, ErrOutsideRaw},
		{"GET", "/https:/evil.example/repos/", "", false, false, nil, ErrBadPath},
		{"POST", "/graphql", "", false, false, nil, ErrGraphQLPath},
		{"PUT", "/repos/a/b/pulls/1/merge", KindWrite, true, false, []string{"github.pull.merge@1"}, ErrTypedOnly},
		{"OPTIONS", "/repos/a/b", "", false, false, nil, ErrBadMethod},
	}
	for _, c := range cases {
		got, err := r.Classify(c.method, c.path)
		if !errors.Is(err, c.err) {
			t.Errorf("Classify(%s %s) err = %v, want %v", c.method, c.path, err, c.err)
			continue
		}
		if c.err != nil && !errors.Is(c.err, ErrTypedOnly) {
			continue
		}
		if got.Kind != c.kind || got.Known != c.known || got.Critical != c.crit || !slices.Equal(got.Ops, c.ops) {
			t.Errorf("Classify(%s %s) = %+v", c.method, c.path, got)
		}
	}
	if c, _ := r.Classify("DELETE", "/repos/acme/web"); !slices.Equal(c.Effects, []string{"destructive", "irreversible"}) || c.Risk != 4 {
		t.Errorf("effects %v risk %d", c.Effects, c.Risk)
	}
	if c, _ := r.Classify("GET", "/repos/acme/web"); len(c.Matches) != 1 || c.Matches[0].Route.Account != "/owner/id" {
		t.Errorf("account pointer of the matched route: %+v", c.Matches)
	}
	noRaw := load(t, "github")
	noRaw.Raw = nil
	nr, _ := NewRouter(noRaw)
	if _, err := nr.Classify("GET", "/repos/a/b"); !errors.Is(err, ErrRawDisabled) {
		t.Errorf("no raw tier: %v", err)
	}
}

func TestNotWeaker(t *testing.T) {
	r := router(t, "github")
	del, _ := r.Op("github.repo.delete@1")
	c := OpClass(del)
	if err := NotWeaker(c, KindWrite, []string{"destructive", "irreversible"}, true); err != nil {
		t.Errorf("equal class: %v", err)
	}
	if err := NotWeaker(c, KindWrite, []string{"destructive", "irreversible", "outward"}, true); err != nil {
		t.Errorf("stronger class: %v", err)
	}
	for _, bad := range []struct {
		kind string
		eff  []string
		crit bool
	}{
		{KindRead, []string{"destructive", "irreversible"}, true},
		{KindWrite, []string{"destructive"}, true},
		{KindWrite, []string{"destructive", "irreversible"}, false},
		{"other", []string{"destructive", "irreversible"}, true},
	} {
		if err := NotWeaker(c, bad.kind, bad.eff, bad.crit); !errors.Is(err, ErrWeakerClass) {
			t.Errorf("weaker %+v accepted", bad)
		}
	}
	get, _ := r.Op("github.issue.get@1")
	if err := NotWeaker(OpClass(get), KindWrite, nil, false); err != nil {
		t.Errorf("a read presented as a write is stricter: %v", err)
	}
}

func TestNewRouterRefuses(t *testing.T) {
	mut := []func(m *Manifest){
		func(m *Manifest) { m.Ops = append(m.Ops, m.Ops[0]) },
		func(m *Manifest) { m.Ops[0].Routes[0].Method = "get" },
		func(m *Manifest) { m.Ops[0].Routes[0].Path = "/repos/{owner}/../x" },
		func(m *Manifest) { m.Ops[0].Routes[0].Method = "DELETE" },
		func(m *Manifest) { m.Ops[0].Kind = "admin" },
		func(m *Manifest) { m.Ops[0].ID = "Github.Issue.Get" },
	}
	for i, f := range mut {
		m := load(t, "github")
		f(&m)
		if _, err := NewRouter(m); err == nil {
			t.Errorf("mutation %d accepted", i)
		}
	}
}

// The raw tier's path refusals.
func TestCheckRawPath(t *testing.T) {
	pre := []string{"/rest/api/3/", "/rest/agile/1.0/"}
	for _, p := range []string{"/rest/api/3/myself", "/rest/api/3/.hidden", "/rest/api/3/project/.github"} {
		if err := CheckRawPath(p, pre); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	for _, bad := range []string{
		"/rest/api/3/%2e%2e/x", "/rest/api/3/a%2Fb", "//evil.example/rest/api/3/", "/rest/api/3/a\\b", "/secure/admin",
		"rest/api/3/x", "/https://evil/rest/api/3/", "/https:/evil/rest/api/3/", "/rest/api/3/../x", "/rest/api/3/%70ulls",
		"/rest/api/2/myself", "/rest/api/3/issue/..;/..;/..;/secure/Dashboard.jspa", "/rest/api/3/issue/ABC-1;x=1",
		"/rest/api/3/.;/myself", "/rest/api/3/%2e%2e;/x", "/rest/api/3/%2E%2E/x", "/rest/api/3/./x", "/rest/api/3/a%00",
	} {
		if err := CheckRawPath(bad, pre); err == nil {
			t.Errorf("CheckRawPath(%q) accepted", bad)
		}
	}
	if !RawPrefixHolds("/user", "/user") || !RawPrefixHolds("/user", "/user/repos") || RawPrefixHolds("/user", "/users") {
		t.Error("RawPrefixHolds boundary")
	}
}

// Raw refuses a _method parameter, also behind ";" in the query, and a _method field in a form body.
func TestOverridesMethod(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	cases := []struct {
		query, ctype, body string
	}{
		{"_method=DELETE", "", ""},
		{"?_method=DELETE", "", ""},
		{"", form, "_method=DELETE"},
		{"", form, "a=1&%5Fmethod=DELETE"},
		{"", form, "a=1;_METHOD=DELETE"},
		{"", "", "_method=DELETE"},
		{"", "multipart/form-data; boundary=x", "--x\r\ncontent-disposition: form-data; name=\"_method\"\r\n\r\nDELETE\r\n--x--"},
		{"a=1;_method=DELETE", "application/json", "{}"},
		{"+_method+=x", "", ""},
	}
	for _, c := range cases {
		if !OverridesMethod(c.query, c.ctype, []byte(c.body)) {
			t.Errorf("not detected: %+v", c)
		}
	}
	for _, c := range []struct{ query, ctype, body string }{
		{"a=1&b=2", "", ""},
		{"", "application/json", `{"_method":"DELETE"}`},
		{"", "application/vnd.api+json; charset=utf-8", `{"_method":"DELETE"}`},
		{"x_method=1", form, "my_method=2"},
	} {
		if OverridesMethod(c.query, c.ctype, []byte(c.body)) {
			t.Errorf("false positive: %+v", c)
		}
	}
}

func FuzzPathTemplate(f *testing.F) {
	f.Add("/repos/{owner}/{repo}", "/repos/a/b")
	f.Add("/rest/api/3/issue/{key}", "/rest/api/3/issue/..;")
	f.Add("/a/{x}/", "/a/%2e/")
	f.Fuzz(func(t *testing.T, tplText, path string) {
		tpl, err := ParsePathTemplate(tplText)
		if err != nil {
			return
		}
		params, ok := tpl.Match(path, false)
		if !ok {
			return
		}
		if strings.Count(path, "/") != strings.Count(tplText, "/") {
			t.Fatalf("segment count differs: %q vs %q", tplText, path)
		}
		for _, v := range params {
			if v == "" || strings.Contains(v, "/") {
				t.Fatalf("placeholder took %q", v)
			}
		}
	})
}

func FuzzClassify(f *testing.F) {
	r := router(f, "github")
	f.Add("GET", "/repos/a/b")
	f.Add("DELETE", "/Repos/a/B")
	f.Add("POST", "/search/issues")
	f.Add("POST", "/graphql/")
	f.Fuzz(func(t *testing.T, method, path string) {
		c, err := r.Classify(method, path)
		if err != nil {
			return
		}
		if method != "GET" && method != "HEAD" && c.Kind == KindRead {
			// Only read_post routes of read ops turn a POST into a read.
			if method != "POST" || !c.Known {
				t.Fatalf("%s %s classified read", method, path)
			}
		}
		for _, m := range c.Matches {
			if m.Op.Kind == KindWrite && c.Kind != KindWrite {
				t.Fatalf("matched write %s but class %s", m.Op.ID, c.Kind)
			}
			for _, e := range m.Op.Effects {
				if !slices.Contains(c.Effects, e) {
					t.Fatalf("effect %s of %s lost", e, m.Op.ID)
				}
			}
		}
	})
}
