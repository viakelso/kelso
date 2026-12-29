package manifest

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	pinnedQuery = "query Teams($first: Int!) {\n  teams(first: $first) { nodes { id } }\n}"
	mutationDoc = "mutation Del($id: String!) { issueDelete(id: $id) { success } }"
)

func pinnedRoute() Route {
	return Route{Method: "POST", Path: "/graphql", ReadPost: true, Documents: []string{DocumentHash(pinnedQuery)}}
}

func gqlBody(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestDocumentHash: white space runs don't change a hash, anything else does; the form is sha256:<64 hex>.
func TestDocumentHash(t *testing.T) {
	h := DocumentHash(pinnedQuery)
	if !validDocumentHash(h) || !strings.HasPrefix(h, "sha256:") {
		t.Fatalf("hash %q", h)
	}
	if DocumentHash("  query Teams($first: Int!) {\tteams(first: $first) {\r\n nodes { id } } }\n") != h {
		t.Error("white space changed the hash")
	}
	if DocumentHash(strings.Replace(pinnedQuery, "id", "name", 1)) == h || DocumentHash("query Teams($first:Int!){teams(first:$first){nodes{id}}}") == h {
		t.Error("a different token sequence has the same hash")
	}
	for _, bad := range []string{"", "sha256:", "sha256:" + strings.Repeat("A", 64), "sha1:" + strings.Repeat("a", 64), h + "0"} {
		if validDocumentHash(bad) {
			t.Errorf("%q passed", bad)
		}
	}
}

// TestCheckDocument: a pinned route takes exactly its documents, in a plain JSON request body, and nothing else.
func TestCheckDocument(t *testing.T) {
	ok := gqlBody(t, map[string]any{"query": pinnedQuery, "operationName": "Teams", "variables": map[string]any{"first": 5}})
	const ct = "application/json"
	if err := CheckDocument(pinnedRoute(), ct, "", "", ok); err != nil {
		t.Fatalf("the pinned document: %v", err)
	}
	if err := CheckDocument(pinnedRoute(), "application/json; charset=UTF-8", "", "", []byte(`{"query":`+jsonString(pinnedQuery)+`,"variables":null,"operationName":null}`)); err != nil {
		t.Fatalf("nulls and a charset: %v", err)
	}
	if err := CheckDocument(Route{Method: "POST", Path: "/x"}, "", "gzip", "a=b", []byte("anything")); err != nil {
		t.Fatalf("a route without documents: %v", err)
	}
	for name, tc := range map[string]struct {
		ct, ce, q string
		body      []byte
	}{
		"mutation":          {ct, "", "", gqlBody(t, map[string]any{"query": mutationDoc, "operationName": "Del"})},
		"other_query":       {ct, "", "", gqlBody(t, map[string]any{"query": "query Teams { teams { nodes { id name } } }"})},
		"no_query":          {ct, "", "", gqlBody(t, map[string]any{"operationName": "Teams"})},
		"null_query":        {ct, "", "", []byte(`{"query":null}`)},
		"batch":             {ct, "", "", []byte(`[{"query":` + jsonString(pinnedQuery) + `}]`)},
		"duplicate_query":   {ct, "", "", []byte(`{"query":` + jsonString(mutationDoc) + `,"query":` + jsonString(pinnedQuery) + `}`)},
		"extensions":        {ct, "", "", gqlBody(t, map[string]any{"query": pinnedQuery, "extensions": map[string]any{"persistedQuery": map[string]any{"sha256Hash": "x"}}})},
		"variables_array":   {ct, "", "", gqlBody(t, map[string]any{"query": pinnedQuery, "variables": []any{1}})},
		"operation_number":  {ct, "", "", gqlBody(t, map[string]any{"query": pinnedQuery, "operationName": 1})},
		"trailing":          {ct, "", "", append(ok, []byte(` {"query":"x"}`)...)},
		"url_query":         {ct, "", "query=" + mutationDoc, ok},
		"encoded":           {ct, "gzip", "", ok},
		"graphql_type":      {"application/graphql", "", "", ok},
		"no_type":           {"", "", "", ok},
		"form":              {"application/x-www-form-urlencoded", "", "", ok},
		"utf16":             {"application/json; charset=utf-16", "", "", ok},
		"latin1":            {"application/json; charset=iso-8859-1", "", "", ok},
		"other_param":       {"application/json; boundary=x", "", "", ok},
		"not_json":          {ct, "", "", []byte(mutationDoc)},
		"empty":             {ct, "", "", nil},
		"query_not_string":  {ct, "", "", []byte(`{"query":{"a":1}}`)},
		"unicode_lookalike": {ct, "", "", gqlBody(t, map[string]any{"query": strings.Replace(pinnedQuery, " ", " ", 1)})},
	} {
		if err := CheckDocument(pinnedRoute(), tc.ct, tc.ce, tc.q, tc.body); !errors.Is(err, ErrDocument) {
			t.Errorf("%s: %v, want ErrDocument", name, err)
		}
	}
}

func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// FuzzCheckDocument: CheckDocument never panics, and whatever it passes carries a pinned query.
func FuzzCheckDocument(f *testing.F) {
	f.Add([]byte(`{"query":` + jsonString(pinnedQuery) + `}`))
	f.Add([]byte(`{"query":"a","query":"b"}`))
	f.Add([]byte(`[{}]`))
	f.Fuzz(func(t *testing.T, body []byte) {
		if CheckDocument(pinnedRoute(), "application/json", "", "", body) != nil {
			return
		}
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			t.Fatalf("passed a body that is not an object: %q", body)
		}
		q, _ := m["query"].(string)
		if DocumentHash(q) != DocumentHash(pinnedQuery) {
			t.Fatalf("passed another document: %q", body)
		}
	})
}

// TestLintDocuments: documents are distinct hashes on POST routes; a poll on a pinned route sends a pinned query;
// a probe body is a JSON object of a POST probe.
func TestLintDocuments(t *testing.T) {
	base := func() Manifest {
		m := Manifest{Ops: []Op{{ID: "x.thing.list", Kind: KindRead, Routes: []Route{pinnedRoute()}}}}
		return m
	}
	codes := func(m Manifest) map[string]bool {
		out := map[string]bool{}
		for _, f := range Lint(m) {
			out[f.Code] = true
		}
		return out
	}
	if codes(base())["route_documents"] {
		t.Fatal("a valid pin is a finding")
	}
	for name, mut := range map[string]func(*Manifest){
		"get":       func(m *Manifest) { m.Ops[0].Routes[0].Method, m.Ops[0].Routes[0].ReadPost = "GET", false },
		"bad_hash":  func(m *Manifest) { m.Ops[0].Routes[0].Documents = []string{"sha256:zz"} },
		"duplicate": func(m *Manifest) { r := &m.Ops[0].Routes[0]; r.Documents = append(r.Documents, r.Documents[0]) },
	} {
		m := base()
		mut(&m)
		if !codes(m)["route_documents"] {
			t.Errorf("%s: no route_documents finding", name)
		}
	}
	var l linter
	l.m = base()
	body := func(q string) json.RawMessage {
		return json.RawMessage(`{"operationName":"Teams","query":` + jsonString(q) + `,"variables":{"first":"{cursor.n}"}}`)
	}
	l.watchRequest("watches.x", PollRequest{Method: "POST", Path: "/graphql", Body: body(pinnedQuery)}, l.m.Ops[0])
	l.watchRequest("watches.y", PollRequest{Method: "POST", Path: "/graphql", Body: body(mutationDoc)}, l.m.Ops[0])
	var got []string
	for _, f := range l.fs {
		if f.Code == "watch_request_document" {
			got = append(got, f.Path)
		}
	}
	if len(got) != 1 || !strings.HasPrefix(got[0], "watches.y") {
		t.Errorf("watch_request_document findings %v, want one for watches.y", got)
	}
	var lp linter
	lp.probe("account", Probe{Method: "GET", Path: "/graphql", Body: json.RawMessage(`{"query":"q"}`)}, nil, Pointers{"/id"}, "")
	lp.probe("account", Probe{Method: "POST", Path: "/graphql", Body: json.RawMessage(`[1]`)}, nil, Pointers{"/id"}, "")
	n := 0
	for _, f := range lp.fs {
		if f.Code == "probe_body" {
			n++
		}
	}
	if n != 2 {
		t.Errorf("probe_body findings %d, want 2", n)
	}
}

// TestResetHint: epoch milliseconds (Linear), epoch seconds (GitHub) and seconds from now; never before now.
func TestResetHint(t *testing.T) {
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Time{
		"1796572890000":       time.UnixMilli(1796572890000),
		"1796572890":          time.Unix(1796572890, 0),
		"90":                  now.Add(90 * time.Second),
		" 0 ":                 now,
		"1000000000":          now,                   // an epoch in the past
		"100000000000":        now,                   // 1e11 ms is 1973
		"4102444800000":       now.Add(MaxResetHint), // 2100, capped
		"9223372036854775807": now.Add(MaxResetHint),
		"999999":              now.Add(MaxResetHint), // 11 days from now, capped
	} {
		got, ok := ResetHint(v, now)
		if !ok || !got.Equal(want) {
			t.Errorf("%q: %v %v, want %v", v, got, ok, want)
		}
	}
	for _, v := range []string{"", "-1", "1.5", "soon", "99999999999999999999"} {
		if _, ok := ResetHint(v, now); ok {
			t.Errorf("%q is a hint", v)
		}
	}
}

// TestClassPinned: a raw request that matches a pinned route is flagged, one that matches only unpinned routes is
// not.
func TestClassPinned(t *testing.T) {
	pinned := Class{Matches: []RouteMatch{{Route: Route{Method: "POST"}}, {Route: pinnedRoute()}}}
	plain := Class{Matches: []RouteMatch{{Route: Route{Method: "POST", Path: "/x"}}}}
	if !pinned.Pinned() || plain.Pinned() || (Class{}).Pinned() {
		t.Fatal("Pinned")
	}
}
