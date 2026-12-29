package reach

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

func github(t *testing.T) (*manifest.Manifest, *manifest.Router) {
	t.Helper()
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := manifest.NewRouter(m)
	if err != nil {
		t.Fatal(err)
	}
	return &m, rt
}

func refused(t *testing.T, err error, want string) {
	t.Helper()
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.InvalidInput {
		t.Fatalf("err = %v, want invalid_input", err)
	}
	if want != "" && !strings.Contains(ke.Detail, want) {
		t.Fatalf("detail = %q, want %q", ke.Detail, want)
	}
}

func ownerPatterns(t *testing.T, js string) []manifest.Pattern {
	t.Helper()
	var ps []manifest.Pattern
	if err := json.Unmarshal([]byte(js), &ps); err != nil {
		t.Fatal(err)
	}
	return ps
}

func TestHTTPClassification(t *testing.T) {
	m, rt := github(t)
	owner := ownerPatterns(t, `[
		{"id": "own.reactions", "match": {"http": {"methods": ["POST"], "path": "/repos/*/*/dispatches"}}, "as": "write"},
		{"id": "own.loose", "match": {"http": {"methods": ["GET"], "path": "/repos/**"}}, "as": "outward"}
	]`)
	cases := []struct {
		name, method, path string
		by, kind, id       string
		risk               int
		grantKind          string
		effects            []string
	}{
		{"op route read", "GET", "/repos/o/r/issues/1", manifest.ByOp, "read", "github.issue.get", 1, "read", nil},
		{"op route write", "POST", "/repos/o/r/issues", manifest.ByOp, "write", "github.issue.create", 3, "write", []string{"outward"}},
		{"owner pattern", "POST", "/repos/o/r/dispatches", manifest.ByPattern, "write", "own.reactions", 2, "write", nil},
		// An owner pattern may make a read stricter: GET under /repos/ the first pattern doesn't match.
		{"owner stricter", "GET", "/repos/o/r/branches", manifest.ByPattern, "write", "own.loose", 3, "write", []string{"outward"}},
		{"unknown read", "GET", "/user/emails", manifest.ByDefault, "read", "", 1, "read", nil},
		{"unknown write", "PUT", "/user/following/x", manifest.ByDefault, "write", "", 2, "write", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			call, err := HTTP(m, rt, owner, HTTPRequest{Method: c.method, Path: c.path})
			if err != nil {
				t.Fatal(err)
			}
			o := call.Op
			if o.ClassifiedBy != c.by || o.Kind != c.kind || o.ID != c.id || o.Risk != c.risk || call.GrantKind != c.grantKind {
				t.Fatalf("op = %+v grant %s", o, call.GrantKind)
			}
			if strings.Join(o.Effects, ",") != strings.Join(c.effects, ",") {
				t.Fatalf("effects = %v, want %v", o.Effects, c.effects)
			}
			if call.Tier != core.TierHTTP || call.GrantOp != OpHTTP || call.HTTP.Method != c.method || call.HTTP.Path != c.path {
				t.Fatalf("call = %+v", call)
			}
			if o.Known() != (c.by != manifest.ByDefault) {
				t.Fatal("known")
			}
		})
	}
}

// A read pattern never makes a request weaker than the protocol default.
func TestOwnerReadPatternNeverLoosens(t *testing.T) {
	m, rt := github(t)
	m.Classify = &manifest.Classify{GetReads: new(bool)} // GET is a write on this copy
	rt2, err := manifest.NewRouter(*m)
	if err != nil {
		t.Fatal(err)
	}
	_ = rt
	owner := ownerPatterns(t, `[{"id": "own.read", "match": {"http": {"methods": ["GET"], "path": "/user/**"}}, "as": "read"}]`)
	call, err := HTTP(m, rt2, owner, HTTPRequest{Method: "GET", Path: "/user/emails"})
	if err != nil {
		t.Fatal(err)
	}
	if call.Op.Kind != "write" || call.Op.ClassifiedBy != manifest.ByDefault || call.GrantKind != "write" {
		t.Fatalf("op = %+v", call.Op)
	}
}

// TestOwnerWritePatternSpellings: a read by default that an owner's write pattern names with another spelling
// (letter case, a trailing "/", HEAD for GET) is that write, as for the manifest's patterns.
func TestOwnerWritePatternSpellings(t *testing.T) {
	m, rt := github(t)
	owner := ownerPatterns(t, `[{"id": "own.rerun", "match": {"http": {"methods": ["GET"], "path": "/repos/*/*/rerun"}}, "as": "write"}]`)
	for _, r := range []HTTPRequest{
		{Method: "GET", Path: "/repos/o/r/rerun"}, {Method: "HEAD", Path: "/repos/o/r/rerun"},
		{Method: "GET", Path: "/repos/o/r/rerun/"}, {Method: "GET", Path: "/repos/o/r/ReRun"},
	} {
		call, err := HTTP(m, rt, owner, r)
		if err != nil {
			t.Fatal(err)
		}
		if call.Op.Kind != "write" || call.Op.ClassifiedBy != manifest.ByPattern || call.Op.ID != "own.rerun" {
			t.Errorf("%s %s: op = %+v", r.Method, r.Path, call.Op)
		}
	}
}

func TestHTTPRefusals(t *testing.T) {
	m, rt := github(t)
	cases := []struct {
		name string
		req  HTTPRequest
		want string
	}{
		{"method", HTTPRequest{Method: "OPTIONS", Path: "/user"}, "method"},
		{"typed only", HTTPRequest{Method: "DELETE", Path: "/repos/o/r"}, "typed op"},
		{"outside prefixes", HTTPRequest{Method: "GET", Path: "/gists"}, "raw prefixes"},
		{"graphql path", HTTPRequest{Method: "POST", Path: "/graphql"}, ""},
		{"dot segment", HTTPRequest{Method: "GET", Path: "/repos/../user"}, ""},
		{"absolute", HTTPRequest{Method: "GET", Path: "/https:/evil"}, ""},
		{"GET body", HTTPRequest{Method: "GET", Path: "/user", Body: []byte("x"), ContentType: "text/plain"}, "no body"},
		{"body without type", HTTPRequest{Method: "POST", Path: "/user", Body: []byte("x")}, "content type"},
		{"method override query", HTTPRequest{Method: "POST", Path: "/user", Query: url.Values{"_method": {"DELETE"}}}, "_method"},
		{"method override form", HTTPRequest{Method: "POST", Path: "/user", Body: []byte("_method=DELETE"),
			ContentType: "application/x-www-form-urlencoded"}, "_method"},
		{"header off the list", HTTPRequest{Method: "GET", Path: "/user", Header: http.Header{"Authorization": {"x"}}}, "Authorization"},
		{"content type header", HTTPRequest{Method: "GET", Path: "/user", Header: http.Header{"Content-Type": {"x"}}}, "content_type"},
		{"header control", HTTPRequest{Method: "GET", Path: "/user", Header: http.Header{"Accept": {"a\r\nX: y"}}}, "control"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := HTTP(m, rt, nil, c.req)
			refused(t, err, c.want)
		})
	}
}

func TestHTTPRequestParts(t *testing.T) {
	m, rt := github(t)
	call, err := HTTP(m, rt, nil, HTTPRequest{Method: "post", Path: "/repos/o/r/issues",
		Query: url.Values{"b": {"2"}, "a": {"1"}}, Header: http.Header{"accept": {"application/json"}},
		Body: []byte(`{"title":"t"}`), ContentType: "application/json"})
	if err != nil {
		t.Fatal(err)
	}
	if call.Method != "POST" || call.RawQuery != "a=1&b=2" || call.Header.Get("Accept") != "application/json" ||
		call.Header.Get("Content-Type") != "application/json" || string(call.Body) != `{"title":"t"}` {
		t.Fatalf("call = %+v", call)
	}
}

func TestGraphQLClassification(t *testing.T) {
	m, _ := github(t)
	m.Patterns = append(m.Patterns, manifest.Pattern{ID: "github.graphql.star",
		Match: manifest.PatternMatch{GraphQL: &manifest.GraphQLMatch{Type: "mutation", Roots: []string{"addStar"}}},
		As:    manifest.ParsePatternClass("write")})
	owner := ownerPatterns(t, `[{"id": "own.react", "match": {"graphql": {"type": "mutation", "roots": ["addReaction"]}}, "as": "outward"}]`)
	cases := []struct {
		name, query, opName string
		by, kind, id, gkind string
		roots               string
		asWritten           bool
	}{
		{"pinned", "query Viewer { viewer { login } }", "", manifest.ByOp, "read", "github.graphql.viewer", "read", "viewer", true},
		{"pinned, other spacing", "query Viewer {\n  viewer { login }\n}", "", manifest.ByOp, "read", "github.graphql.viewer", "read", "viewer", true},
		{"unpinned query", "{ a: repository(owner: \"o\", name: \"r\") { id } ...F } fragment F on Query { viewer { id } }", "",
			manifest.ByDefault, "read", "", "read", "repository,viewer", false},
		{"inline fragment", "query { ... on Query { rateLimit { cost } } }", "", manifest.ByDefault, "read", "", "read", "rateLimit", false},
		// A query beside a mutation is a read here, but the broker counts the document a write: the grant is.
		{"query of a document with a mutation", "query A { viewer { id } } mutation B { addStar(input: {}) { clientMutationId } }", "A",
			manifest.ByDefault, "read", "", "write", "viewer", false},
		{"unknown mutation", "mutation { deleteRepository(input: {}) { clientMutationId } }", "",
			manifest.ByDefault, "write", "", "write", "deleteRepository", false},
		{"manifest pattern", "mutation { addStar(input: {}) { clientMutationId } }", "", manifest.ByPattern, "write", "github.graphql.star", "write", "addStar", false},
		{"owner pattern", "mutation M { addReaction(input: {}) { clientMutationId } }", "", manifest.ByPattern, "write", "own.react", "write", "addReaction", false},
		{"named of several", "query A { viewer { id } } mutation B { addStar(input: {}) { clientMutationId } }", "B",
			manifest.ByPattern, "write", "github.graphql.star", "write", "addStar", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			call, err := GraphQL(m, owner, GraphQLRequest{Query: c.query, OperationName: c.opName})
			if err != nil {
				t.Fatal(err)
			}
			o := call.Op
			if o.ClassifiedBy != c.by || o.Kind != c.kind || o.ID != c.id || call.GrantKind != c.gkind {
				t.Fatalf("op = %+v grant %s", o, call.GrantKind)
			}
			if strings.Join(call.GraphQL.Roots, ",") != c.roots {
				t.Fatalf("roots = %v", call.GraphQL.Roots)
			}
			if call.Method != "POST" || call.Path != "/graphql" || call.GrantOp != OpGraphQL ||
				call.Header.Get("Content-Type") != "application/json" {
				t.Fatalf("call = %+v", call)
			}
			var body struct {
				Query string `json:"query"`
			}
			if err := json.Unmarshal(call.Body, &body); err != nil {
				t.Fatal(err)
			}
			if (body.Query == c.query) != c.asWritten {
				t.Fatalf("body query %q (as written: %v)", body.Query, c.asWritten)
			}
		})
	}
}

func TestGraphQLSensitiveRoots(t *testing.T) {
	m, _ := github(t)
	m.GraphQL.SensitiveRoots = []string{"viewer"}
	call, err := GraphQL(m, nil, GraphQLRequest{Query: "{ viewer { email } }"})
	if err != nil {
		t.Fatal(err)
	}
	if call.Op.Kind != "write" || call.Op.ClassifiedBy != manifest.ByDefault {
		t.Fatalf("op = %+v", call.Op)
	}
}

// A sensitive field is sensitive at any depth (GitLab's project { ciVariables }, Linear's team { webhooks }), under
// an alias, in an inline fragment or behind a fragment spread; an owner's or the manifest's read pattern for the
// roots doesn't make it a read.
func TestGraphQLSensitiveNested(t *testing.T) {
	m, _ := github(t)
	m.GraphQL.SensitiveRoots = []string{"ciVariables", "webhooks"}
	read := manifest.Pattern{ID: "own.reads", Match: manifest.PatternMatch{GraphQL: &manifest.GraphQLMatch{Type: "query"}},
		As: manifest.PatternClass{Kind: manifest.KindRead}}
	m.Patterns = append([]manifest.Pattern{{ID: "github.read.queries", Match: read.Match, As: read.As}}, m.Patterns...)
	sensitive := map[string]string{
		"nested":          `query { project(fullPath: "g/p") { ciVariables { nodes { key value } } } }`,
		"deep":            `query { group(fullPath: "g") { projects { nodes { ciVariables { nodes { value } } } } } }`,
		"alias":           `query { project(fullPath: "g/p") { vars: ciVariables { nodes { value } } } }`,
		"inline fragment": `query { node(id: "x") { ... on Team { webhooks { nodes { url secret } } } } }`,
		"fragment spread": `query { team(id: "t") { ...T } } fragment T on Team { name webhooks { nodes { secret } } }`,
		"nested spread":   `query { team(id: "t") { ...A } } fragment A on Team { ...B } fragment B on Team { webhooks { nodes { secret } } }`,
	}
	for name, q := range sensitive {
		t.Run(name, func(t *testing.T) {
			call, err := GraphQL(m, []manifest.Pattern{read}, GraphQLRequest{Query: q})
			if err != nil {
				t.Fatal(err)
			}
			if call.Op.Kind != manifest.KindWrite || call.GrantKind != manifest.KindWrite {
				t.Fatalf("op = %+v, grant kind %s", call.Op, call.GrantKind)
			}
		})
	}
	// Not sensitive: another field, or the name as an argument or a value rather than a field.
	for name, q := range map[string]string{
		"other field": `query { project(fullPath: "g/p") { name description } }`,
		"as argument": `query { project(fullPath: "ciVariables") { name } }`,
	} {
		t.Run(name, func(t *testing.T) {
			call, err := GraphQL(m, nil, GraphQLRequest{Query: q})
			if err != nil {
				t.Fatal(err)
			}
			if call.Op.Kind != manifest.KindRead {
				t.Fatalf("op = %+v", call.Op)
			}
		})
	}
}

func TestGraphQLRefusals(t *testing.T) {
	m, _ := github(t)
	cases := []struct{ name, query, op, want string }{
		{"parse", "query {", "", "parse"},
		{"several", "query A { viewer { id } } query B { viewer { id } }", "", "operation_name"},
		{"no such operation", "query A { viewer { id } }", "B", "no operation"},
		{"subscription", "subscription { x }", "", "subscription"},
		{"undefined fragment", "query { ...F }", "", "fragment"},
		// A schema-less parse doesn't check that names are unique; a server might run the other one.
		{"name twice", "query A { viewer { id } } mutation A { deleteRepository(input: {}) { x } }", "A", "twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := GraphQL(m, nil, GraphQLRequest{Query: c.query, OperationName: c.op})
			refused(t, err, c.want)
		})
	}
	m.GraphQL = nil
	_, err := GraphQL(m, nil, GraphQLRequest{Query: "{ a }"})
	refused(t, err, "GraphQL")
}

// The broker reads a pinned query the same way: the gateway's body passes its check.
func TestPinnedBodyPassesBrokerCheck(t *testing.T) {
	m, _ := github(t)
	call, err := GraphQL(m, nil, GraphQLRequest{Query: "query Viewer { viewer { login } }", Variables: map[string]any{"a": 1}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.PinnedQuery(call.Header.Get("Content-Type"), "", "", call.Body); !ok {
		t.Fatal("broker would not see the pin")
	}
}

func TestInputRoundTrip(t *testing.T) {
	req := HTTPRequest{Method: "POST", Path: "/user", Query: url.Values{"a": {"1"}}, Header: http.Header{"Accept": {"x"}},
		Body: []byte("{}"), ContentType: "application/json"}
	b, err := InputOf(req).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var in Input
	if err := json.Unmarshal(b, &in); err != nil {
		t.Fatal(err)
	}
	got := in.HTTPRequest()
	if got.Method != req.Method || got.Path != req.Path || got.Query.Get("a") != "1" || got.Header.Get("Accept") != "x" ||
		string(got.Body) != "{}" || got.ContentType != req.ContentType {
		t.Fatalf("got %+v", got)
	}
}

// TestGraphQLQueryOnlyAgreesWithParser: the broker's schema-less check (manifest.QueryOnly) never calls a read what
// the gateway's parser reads as holding a mutation or a subscription, and reads what the gateway re-serialises
// from a plain query (block strings, variables with defaults, fragments) as a read.
func TestGraphQLQueryOnlyAgreesWithParser(t *testing.T) {
	m, _ := github(t)
	docs := []string{
		"{ viewer { login } }",
		"query Q($n: Int = 10, $f: [String!] = [\"a\"]) { search(first: $n, after: null, q: \"\"\"multi\n\"line\" \\\"\"\" here\"\"\") { nodes { id } } }",
		"query A { ...F } fragment F on Query { viewer { id } }",
		"query { a: viewer { b: login } }",
		"query A { a } mutation B { b }",
		"subscription S { s }",
		"mutation { m(input: {s: \"query { x }\"}) { id } }",
	}
	for _, d := range docs {
		doc, err := parser.ParseQuery(&ast.Source{Input: d})
		if err != nil {
			t.Fatalf("%q: %v", d, err)
		}
		var sb strings.Builder
		formatter.NewFormatter(&sb, formatter.WithIndent("  ")).FormatQueryDocument(doc)
		body, err := graphQLBody(sb.String(), "", nil)
		if err != nil {
			t.Fatal(err)
		}
		queries := !slices.ContainsFunc(doc.Operations, func(o *ast.OperationDefinition) bool { return o.Operation != ast.Query })
		if got := m.QueryOnly("application/json", "", "", body); got != queries {
			t.Errorf("QueryOnly(%q) = %v, the parser says queries only: %v", sb.String(), got, queries)
		}
	}
}
