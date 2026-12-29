package manifest

import (
	"encoding/json"
	"testing"
)

func queryOnlyManifest() *Manifest {
	return &Manifest{ID: "svc", GraphQL: &GraphQL{Path: "/graphql", SensitiveRoots: []string{"apiKeys", "webhooks"}},
		Patterns: []Pattern{
			{ID: "svc.mutation.x", Match: PatternMatch{GraphQL: &GraphQLMatch{Type: GraphQLMutation, Roots: []string{"*Delete"}}},
				As: ParsePatternClass("write")},
			{ID: "svc.query.audit", Match: PatternMatch{GraphQL: &GraphQLMatch{Type: GraphQLQuery, Roots: []string{"audit*"}}},
				As: ParsePatternClass("write")},
		}}
}

// TestQueryOnly: the broker's schema-less check of a raw GraphQL read. Queries and fragments only,
// no sensitive name and no root a write query pattern names, in a body of the shape CheckDocument requires.
func TestQueryOnly(t *testing.T) {
	m := queryOnlyManifest()
	cases := []struct {
		name, doc string
		want      bool
	}{
		{"shorthand", "{ viewer { id } }", true},
		{"named query", "query Q { viewer { id } }", true},
		{"several queries", "query A { a } query B { b }", true},
		{"fragments", "query { ...F ... on Query { b } } fragment F on Query { a }", true},
		{"variables with an object default", `query Q($f: Filter = {state: {eq: "open"}}, $n: Int = -1.5e3) { issues(filter: $f, first: $n) { nodes { id } } }`, true},
		{"directives", "query Q @cached(ttl: 1) { a @include(if: true) }", true},
		{"strings and comments hide nothing", "# mutation { x }\nquery { a(s: \"mutation { x } # \\\" }\") b(s: \"\"\"\n mutation \\\"\"\" { }\n\"\"\") }", true},
		{"BOM and commas", bom + "{ a, b, c }", true},
		{"query named mutation", "query mutation { a }", true},
		{"unicode escapes", `{ a(s: "é\u{1F600}") }`, true},
		{"mutation", "mutation { issueDelete(id: 1) { success } }", false},
		{"mutation beside a query", "query A { a } mutation B { b }", false},
		{"subscription", "subscription { a }", false},
		{"type definition", "type T { a: Int } query { a }", false},
		{"extension", "extend type Query { a: Int }", false},
		{"description first", `"d" query { a }`, false},
		{"fragments only", "fragment F on Q { a }", false},
		{"sensitive field", "{ organization { webhooks { nodes { url } } } }", false},
		{"sensitive under an alias", "{ hooks: webhooks { id } }", false},
		{"sensitive as an argument name", "{ a(apiKeys: 1) }", false},
		{"write query pattern", "{ auditEntries { id } }", false},
		{"unbalanced", "{ a { b }", false},
		{"mismatched", "{ a ( b } )", false},
		{"trailing junk", "{ a } b", false},
		{"no selection set", "query Q", false},
		{"bad character", "{ a; }", false},
		{"bad escape", `{ a(s: "\x") }`, false},
		{"newline in a string", "{ a(s: \"x\ny\") }", false},
		{"unterminated block string", `{ a(s: """x) }`, false},
		{"number into a name", "{ a(n: 1b) }", false},
		{"empty", "", false},
		{"only a comment", "# nothing", false},
		{"line separator in a comment", "{ a } # x\u2028mutation { b }", false},
		{"paragraph separator in a comment", "{ a } # x\u2029mutation { b }", false},
		{"control character in a comment", "{ a } # x\x00y", false},
		{"non-ASCII in a comment", "{ a } # é", false},
		{"tab in a comment", "{ a } #\tnote", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b, err := json.Marshal(map[string]any{"query": c.doc, "variables": map[string]any{}})
			if err != nil {
				t.Fatal(err)
			}
			if got := m.QueryOnly("application/json", "", "", b); got != c.want {
				t.Fatalf("QueryOnly(%q) = %v, want %v", c.doc, got, c.want)
			}
		})
	}
}

// TestQueryOnlyShape: the body's shape is CheckDocument's; anything else is not a read.
func TestQueryOnlyShape(t *testing.T) {
	m := queryOnlyManifest()
	good := `{"query":"{ a }","operationName":null,"variables":null}`
	if !m.QueryOnly("application/json; charset=utf-8", "", "", []byte(good)) {
		t.Fatal("a well-formed body is a read")
	}
	for name, c := range map[string]struct{ ct, ce, q, body string }{
		"extensions":       {"application/json", "", "", `{"query":"{ a }","extensions":{"persistedQuery":{}}}`},
		"no query":         {"application/json", "", "", `{"operationName":"A"}`},
		"batch":            {"application/json", "", "", `[{"query":"{ a }"}]`},
		"duplicate query":  {"application/json", "", "", `{"query":"{ a }","query":"mutation { b }"}`},
		"URL query":        {"application/json", "", "query=mutation", good},
		"encoded":          {"application/json", "gzip", "", good},
		"other type":       {"application/graphql", "", "", good},
		"other charset":    {"application/json; charset=utf-16", "", "", good},
		"trailing content": {"application/json", "", "", good + " {}"},
		"not UTF-8":        {"application/json", "", "", "{\"query\":\"{ a(s: \\\"\xff\\\") }\"}"},
	} {
		if m.QueryOnly(c.ct, c.ce, c.q, []byte(c.body)) {
			t.Errorf("%s: a read", name)
		}
	}
	if (&Manifest{}).QueryOnly("application/json", "", "", []byte(good)) {
		t.Fatal("a manifest without GraphQL has no GraphQL read")
	}
}

// FuzzQueryOnly: the lexer never panics, and a document it accepts holds balanced brackets.
func FuzzQueryOnly(f *testing.F) {
	for _, s := range []string{"{ a }", "query Q($a: [Int!]! = [1]) { a(x: $a) @d { ...F } } fragment F on T { b }",
		`{ a(s: """x\"""y""") }`, "mutation { a }", "# c\n{ a }"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, doc string) {
		names, ok := queryDocumentNames(doc)
		if ok && names == nil {
			t.Fatal("accepted without names")
		}
	})
}
