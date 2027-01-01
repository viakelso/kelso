package manifest

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

func patternManifest(t *testing.T) Manifest {
	t.Helper()
	m := load(t, "github")
	m.Patterns = []Pattern{
		{ID: "github.labels.add", Match: PatternMatch{HTTP: &HTTPMatch{Methods: []string{"POST"}, Path: "/repos/**/labels"}},
			As: PatternClass{Kind: KindWrite, Risk: 2}},
		{ID: "github.markdown.render", Match: PatternMatch{HTTP: &HTTPMatch{Methods: []string{"POST"}, Path: "/repos/*/*/markdown"}},
			As: PatternClass{Kind: KindRead, Risk: 1}},
		{ID: "github.hooks.any", Match: PatternMatch{HTTP: &HTTPMatch{Methods: []string{"GET", "DELETE"}, Path: "/repos/*/*/hooks/**"}},
			As: PatternClass{Kind: KindWrite, Risk: 4, Effects: []string{EffectSecurity}}},
		{ID: "github.mutation.delete", Match: PatternMatch{GraphQL: &GraphQLMatch{Type: "mutation", Roots: []string{"delete*"}}},
			As: PatternClass{Kind: KindWrite, Risk: 4, Effects: []string{EffectDestructive}}},
	}
	return m
}

func TestClassifyPatterns(t *testing.T) {
	r, err := NewRouter(patternManifest(t))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		method, path string
		kind, by     string
		ops          []string
		risk         int
	}{
		// An op route wins over a pattern.
		{"GET", "/repos/acme/web", KindRead, ByOp, []string{"github.repo.get@1"}, 1},
		// The first matching pattern decides.
		{"POST", "/repos/acme/web/issues/3/labels", KindWrite, ByPattern, []string{"github.labels.add"}, 2},
		{"POST", "/repos/acme/web/labels", KindWrite, ByPattern, []string{"github.labels.add"}, 2},
		{"POST", "/repos/acme/web/markdown", KindRead, ByPattern, []string{"github.markdown.render"}, 1},
		{"GET", "/repos/acme/web/hooks/1", KindWrite, ByPattern, []string{"github.hooks.any"}, 4},
		{"GET", "/repos/acme/web/hooks/1/deliveries/2", KindWrite, ByPattern, []string{"github.hooks.any"}, 4},
		// "*" is one segment; the method must be listed; no pattern: the protocol default.
		{"POST", "/repos/acme/web/x/markdown", KindWrite, ByDefault, nil, 0},
		{"PUT", "/repos/acme/web/labels", KindWrite, ByDefault, nil, 0},
		{"GET", "/user", KindRead, ByDefault, nil, 0},
		// Patterns compare exactly: another spelling is unknown, which is never looser.
		{"POST", "/repos/acme/web/Markdown", KindWrite, ByDefault, nil, 0},
	}
	for _, c := range cases {
		got, err := r.Classify(c.method, c.path)
		if err != nil {
			t.Errorf("%s %s: %v", c.method, c.path, err)
			continue
		}
		if got.Kind != c.kind || got.By != c.by || !slices.Equal(got.Ops, c.ops) || got.Risk != c.risk ||
			got.Known != (c.by != ByDefault) {
			t.Errorf("%s %s = %+v", c.method, c.path, got)
		}
	}
	if c, _ := r.Classify("GET", "/repos/a/b/hooks/1"); !c.Critical || !slices.Equal(c.Effects, []string{EffectSecurity}) {
		t.Errorf("pattern effects: %+v", c)
	}
}

// TestClassifyLooseWrites: a GET or HEAD the protocol default makes a read is a write when a write op route or a
// write pattern names it with another spelling many services route alike (letter case, a trailing "/"), or when it
// is the HEAD of a GET write; a read pattern never matches loosely.
func TestClassifyLooseWrites(t *testing.T) {
	m := patternManifest(t)
	m.Patterns = append(m.Patterns, Pattern{ID: "github.rerun", As: PatternClass{Kind: KindWrite, Risk: 2},
		Match: PatternMatch{HTTP: &HTTPMatch{Methods: []string{"GET"}, Path: "/repos/*/*/rerun"}}})
	i := slices.IndexFunc(m.Ops, func(o Op) bool { return o.Kind == KindWrite && !o.TypedOnly })
	op := m.Ops[i]
	op.ID, op.Routes = "github.test.get_write", []Route{{Method: "GET", Path: "/repos/{owner}/{repo}/get-write"}}
	m.Ops = append(m.Ops, op)
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		method, path string
		kind, by     string
	}{
		{"GET", "/repos/acme/web/rerun", KindWrite, ByPattern},
		{"HEAD", "/repos/acme/web/rerun", KindWrite, ByPattern},
		{"GET", "/repos/acme/web/rerun/", KindWrite, ByPattern},
		{"GET", "/repos/acme/web/ReRun", KindWrite, ByPattern},
		{"HEAD", "/repos/acme/web/RERUN/", KindWrite, ByPattern},
		{"GET", "/repos/acme/web/HOOKS/1", KindWrite, ByPattern},
		{"HEAD", "/repos/acme/web/hooks/1", KindWrite, ByPattern},
		{"GET", "/repos/acme/web/get-write", KindWrite, ByOp},
		{"GET", "/repos/acme/web/Get-Write/", KindWrite, ByOp},
		{"HEAD", "/repos/acme/web/get-write/", KindWrite, ByOp},
		// Not a spelling of a write: still the default.
		{"GET", "/repos/acme/web/rerun/x", KindRead, ByDefault},
		{"GET", "/repos/acme/web/reruns", KindRead, ByDefault},
		// A read pattern matches exactly only: another spelling of a POST is an unknown write.
		{"POST", "/repos/acme/web/markdown/", KindWrite, ByDefault},
	}
	for _, c := range cases {
		got, err := r.Classify(c.method, c.path)
		if err != nil {
			t.Errorf("%s %s: %v", c.method, c.path, err)
			continue
		}
		if got.Kind != c.kind || got.By != c.by {
			t.Errorf("%s %s = %s by %s, want %s by %s", c.method, c.path, got.Kind, got.By, c.kind, c.by)
		}
	}
}

// TestClassifyWriteSpellings: an unknown write that names a write op route with a trailing "/" is that op's
// class, effects and all, as the same request spelt the route's way is; the template names the route.
func TestClassifyWriteSpellings(t *testing.T) {
	r, err := NewRouter(load(t, "github"))
	if err != nil {
		t.Fatal(err)
	}
	exact, err := r.Classify("POST", "/repos/acme/web/issues/3/comments")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/repos/acme/web/issues/3/comments/", "/repos/Acme/web/Issues/3/COMMENTS/"} {
		c, err := r.Classify("POST", p)
		if err != nil {
			t.Fatal(err)
		}
		if c.By != ByOp || c.Kind != KindWrite || !slices.Equal(c.Ops, exact.Ops) || !slices.Equal(c.Effects, exact.Effects) ||
			c.Risk != exact.Risk || c.Template != "/repos/{owner}/{repo}/issues/{number}/comments/" {
			t.Errorf("POST %s = %+v, want the class of %+v", p, c, exact)
		}
	}
	if exact.Template != "/repos/{owner}/{repo}/issues/{number}/comments" || !slices.Contains(exact.Effects, "outward") {
		t.Errorf("exact: %+v", exact)
	}
	// Not a spelling of a write route: still an unknown write.
	if c, _ := r.Classify("POST", "/repos/acme/web/issues/3/comments/x"); c.By != ByDefault || c.Kind != KindWrite || c.Template != "" {
		t.Errorf("unknown write: %+v", c)
	}
}

// A request that misses a read op's route only by a "/" at its end keeps its class and counts as that op too. One of a write op's
// route is that write already, and a path that is no op's without the "/" either stays as it is.
func TestClassifyNearAReadOp(t *testing.T) {
	m := load(t, "github")
	m.Patterns = append(m.Patterns, Pattern{ID: "github.any.issue", Match: PatternMatch{HTTP: &HTTPMatch{Methods: []string{"GET"},
		Path: "/repos/*/*/issues/**"}}, As: PatternClass{Kind: KindRead, Risk: 1}})
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ method, path, by, kind, near string }{
		{"GET", "/repos/acme/web/", ByDefault, KindRead, "github.repo.get@1"},
		{"HEAD", "/repos/Acme/web/", ByDefault, KindRead, "github.repo.get@1"},
		{"GET", "/repos/acme/web/issues/3/", ByPattern, KindRead, "github.issue.get@1"},
		{"GET", "/repos/acme/web", ByOp, KindRead, ""},
		{"GET", "/repos/acme/web/x/", ByDefault, KindRead, ""},
		{"DELETE", "/repos/acme/web/", ByOp, KindWrite, ""},
	} {
		got, err := r.Classify(c.method, c.path)
		near := ""
		if got.Near != nil {
			near = strings.Join(got.Near.Ops, " ")
		}
		if err != nil || got.By != c.by || got.Kind != c.kind || near != c.near {
			t.Errorf("%s %s = %+v near %q, %v; want %+v", c.method, c.path, got, near, err, c)
		}
	}
	for i := range m.Ops {
		if m.Ops[i].ID == "github.repo.get" {
			m.Ops[i].TypedOnly = true
		}
	}
	if r, err = NewRouter(m); err != nil {
		t.Fatal(err)
	}
	if c, err := r.Classify("GET", "/repos/acme/web/"); !errors.Is(err, ErrTypedOnly) || !slices.Equal(c.Ops, []string{"github.repo.get@1"}) {
		t.Errorf("a typed-only read with a slash: %+v %v", c, err)
	}
	// Where a GET isn't taken for a read, the "/" doesn't make it one.
	no := false
	m = load(t, "github")
	m.Classify = &Classify{GetReads: &no}
	if r, err = NewRouter(m); err != nil {
		t.Fatal(err)
	}
	if c, err := r.Classify("GET", "/repos/acme/web/"); err != nil || c.Kind != KindWrite || c.Near == nil {
		t.Errorf("no default reads: %+v %v", c, err)
	}
}

func TestClassifyGetReads(t *testing.T) {
	m := load(t, "github")
	no := false
	m.Classify = &Classify{GetReads: &no}
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	// An op route still names a read; anything else under GET is an unknown write.
	if c, _ := r.Classify("GET", "/repos/acme/web"); c.Kind != KindRead || c.By != ByOp {
		t.Errorf("op read: %+v", c)
	}
	for _, p := range []string{"/user", "/repos/acme/web/hooks"} {
		for _, meth := range []string{"GET", "HEAD"} {
			if c, _ := r.Classify(meth, p); c.Kind != KindWrite || c.Known {
				t.Errorf("%s %s: %+v", meth, p, c)
			}
		}
	}
}

func TestPatternClassJSON(t *testing.T) {
	for in, want := range map[string]PatternClass{
		`"read"`:      {Kind: KindRead, Risk: 1},
		`"write"`:     {Kind: KindWrite, Risk: 2},
		`"outward"`:   {Kind: KindWrite, Risk: 3, Effects: []string{EffectOutward}},
		`"high_risk"`: {Kind: KindWrite, Risk: 4, Effects: []string{EffectIrreversible}},
		`{"kind":"write","risk":4,"effects":["money","irreversible"]}`: {Kind: KindWrite, Risk: 4,
			Effects: []string{"money", "irreversible"}},
	} {
		var got PatternClass
		if err := json.Unmarshal([]byte(in), &got); err != nil || got.Kind != want.Kind || got.Risk != want.Risk ||
			!slices.Equal(got.Effects, want.Effects) {
			t.Errorf("%s: %+v %v", in, got, err)
		}
	}
	for _, bad := range []string{`"maybe"`, `{"kind":"delete"}`, `{"kind":"write","x":1}`, `3`} {
		var got PatternClass
		if err := json.Unmarshal([]byte(bad), &got); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if got := ParsePatternClass("outward").Categories(); !slices.Equal(got, []string{CategoryOutward}) {
		t.Errorf("outward categories %v", got)
	}
}

func TestGlobPath(t *testing.T) {
	cases := []struct {
		glob, path string
		want       bool
	}{
		{"/a/*", "/a/b", true},
		{"/a/*", "/a/b/c", false},
		{"/a/*", "/a/", false},
		{"/a/**", "/a", true},
		{"/a/**", "/a/b/c", true},
		{"/a/**/z", "/a/z", true},
		{"/a/**/z", "/a/b/c/z", true},
		{"/a/**/z", "/a/b/c/y", false},
		{"/v1/search/**", "/v1/search/x", true},
		{"/v1/search/**", "/v1/searchx", false},
		{"/x", "/x/", false},
	}
	for _, c := range cases {
		g, err := ParsePathGlob(c.glob)
		if err != nil {
			t.Fatalf("%s: %v", c.glob, err)
		}
		if got := g.Match(c.path); got != c.want {
			t.Errorf("%s ~ %s = %v", c.glob, c.path, got)
		}
	}
	for _, bad := range []string{"", "a/b", "/a/b*", "/a/***", "/a/**/**", "/a/../b", "/a/%2f"} {
		if _, err := ParsePathGlob(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestGlobName(t *testing.T) {
	for _, c := range []struct {
		glob, name string
		want       bool
	}{
		{"delete*", "deleteIssue", true}, {"delete*", "delete", true}, {"delete*", "undelete", false},
		{"*Issue", "createIssue", true}, {"viewer", "viewer", true}, {"viewer", "viewers", false},
	} {
		if got := NameGlobMatch(c.glob, c.name); got != c.want {
			t.Errorf("%s ~ %s = %v", c.glob, c.name, got)
		}
	}
}

func TestLintPatterns(t *testing.T) {
	m := patternManifest(t)
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("valid patterns: %v", fs)
	}
	bad := []struct {
		mod  func(m *Manifest)
		code string
	}{
		{func(m *Manifest) { m.Patterns[0].ID = "other.labels" }, "pattern_id"},
		{func(m *Manifest) { m.Patterns[1].ID = m.Patterns[0].ID }, "pattern_id"},
		{func(m *Manifest) { m.Patterns[0].ID = "github.repo.get" }, "pattern_id"},
		{func(m *Manifest) { m.Patterns[0].Match.HTTP.Methods = []string{"OPTIONS"} }, "pattern_match"},
		{func(m *Manifest) { m.Patterns[0].Match.HTTP.Methods = nil }, "pattern_match"},
		{func(m *Manifest) { m.Patterns[0].Match.HTTP.Path = "/repos/a*" }, "pattern_match"},
		{func(m *Manifest) { m.Patterns[0].Match.HTTP.Path = "/elsewhere/**" }, "pattern_match"},
		{func(m *Manifest) { m.Patterns[0].Match.GraphQL = &GraphQLMatch{Type: "query"} }, "pattern_match"},
		{func(m *Manifest) { m.Patterns[3].Match.GraphQL.Type = "subscription" }, "pattern_match"},
		{func(m *Manifest) { m.Patterns[0].As = PatternClass{Kind: "nope"} }, "pattern_class"},
		{func(m *Manifest) { m.Patterns[0].As = PatternClass{Kind: KindRead, Risk: 2} }, "pattern_class"},
		{func(m *Manifest) { m.Patterns[0].As = PatternClass{Kind: KindWrite, Risk: 2, Effects: []string{"x"}} }, "pattern_class"},
		{func(m *Manifest) { m.Patterns[0].TypedOnly = "github.issue.get" }, "pattern_typed_only"},  // a read, not typed_only
		{func(m *Manifest) { m.Patterns[0].TypedOnly = "github.nothing" }, "pattern_typed_only"},    // no such op
		{func(m *Manifest) { m.Patterns[3].TypedOnly = "github.pull.merge" }, "pattern_typed_only"}, // not an http match
		{func(m *Manifest) { m.GraphQL.Queries = []PinnedQuery{{ID: "github.viewer", Document: "sha256:00"}} }, "graphql_queries"},
		{func(m *Manifest) {
			h := DocumentHash("query { viewer { login } }")
			m.GraphQL.Queries = []PinnedQuery{{ID: "github.viewer", Document: h}, {ID: "github.viewer2", Document: h}}
		}, "graphql_queries"},
		{func(m *Manifest) { m.GraphQL.Queries = []PinnedQuery{{ID: "x", Document: DocumentHash("query { a }")}} }, "graphql_queries"},
	}
	for i, b := range bad {
		m := patternManifest(t)
		m.Patterns = slices.Clone(m.Patterns)
		for j := range m.Patterns {
			p := &m.Patterns[j]
			if p.Match.HTTP != nil {
				h := *p.Match.HTTP
				p.Match.HTTP = &h
			}
			if p.Match.GraphQL != nil {
				g := *p.Match.GraphQL
				p.Match.GraphQL = &g
			}
		}
		g := *m.GraphQL
		m.GraphQL = &g
		b.mod(&m)
		fs := Lint(m)
		if !slices.ContainsFunc(fs, func(f Finding) bool { return f.Code == b.code }) {
			t.Errorf("case %d: want %s, got %v", i, b.code, fs)
		}
	}
}

// A pattern may name a typed_only op (typed_only): a raw request it matches is that op's, refused like a request
// its routes match (Slack takes a Web API method's arguments over GET too, so GET of a typed_only op's method).
func TestClassifyTypedOnlyPattern(t *testing.T) {
	m := patternManifest(t)
	m.Patterns[0].TypedOnly = "github.pull.merge"
	if fs := Lint(m); len(fs) != 0 {
		t.Fatalf("findings %v", fs)
	}
	r, err := NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.Classify("POST", "/repos/a/b/labels")
	if !errors.Is(err, ErrTypedOnly) || !c.TypedOnly || !slices.Equal(c.Ops, []string{"github.pull.merge@1"}) {
		t.Errorf("typed_only pattern: %+v %v", c, err)
	}
	if _, err := r.Classify("POST", "/repos/a/b/markdown"); err != nil {
		t.Errorf("another pattern: %v", err)
	}
}

func TestPinnedQuery(t *testing.T) {
	m := load(t, "github")
	q := "query Viewer { viewer { login } }"
	m.GraphQL.Queries = []PinnedQuery{{ID: "github.graphql.viewer", Document: DocumentHash(q)}}
	body, _ := json.Marshal(map[string]any{"query": "query Viewer {\n  viewer { login }\n}", "variables": map[string]any{}})
	if p, ok := m.PinnedQuery("application/json", "", "", body); !ok || p.ID != "github.graphql.viewer" {
		t.Fatalf("pinned: %+v %v", p, ok)
	}
	other, _ := json.Marshal(map[string]any{"query": "mutation { deleteRepo }"})
	for _, c := range []struct {
		ct, ce, rq string
		body       []byte
	}{
		{"application/json", "", "", other},
		{"application/json", "gzip", "", body},
		{"application/json", "", "query=x", body},
		{"text/plain", "", "", body},
		{"application/json", "", "", []byte(`[` + string(body) + `]`)},
		{"application/json", "", "", []byte(strings.Replace(string(body), "{", `{"extensions":{},`, 1))},
	} {
		if _, ok := m.PinnedQuery(c.ct, c.ce, c.rq, c.body); ok {
			t.Errorf("pinned: %s %s %s %s", c.ct, c.ce, c.rq, c.body)
		}
	}
	m.GraphQL = nil
	if _, ok := m.PinnedQuery("application/json", "", "", body); ok {
		t.Error("no graphql tier")
	}
	if !errors.Is(ErrDocument, ErrDocument) {
		t.Fatal()
	}
}
