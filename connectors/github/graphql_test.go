package github_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// TestDocuments: every GraphQL document op code sends is a query (the ops are reads), and every golden request to
// the GraphQL endpoint carries one of its op's fixed documents.
func TestDocuments(t *testing.T) {
	docs := github.Documents()
	for op, ds := range docs {
		for _, d := range ds {
			if !strings.HasPrefix(d, "query ") || strings.Contains(d, "mutation") || strings.Contains(d, "subscription") {
				t.Errorf("%s: a document that is not a plain query", op)
			}
		}
	}
	files, err := filepath.Glob(filepath.Join("testdata", "github", "*.golden"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no golden cases: %v", err)
	}
	sent := map[string]bool{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var rec struct {
			Op       string `json:"op"`
			Requests []struct {
				URL  string          `json:"url"`
				Body json.RawMessage `json:"body"`
			} `json:"requests"`
		}
		if err := json.Unmarshal(b, &rec); err != nil {
			t.Fatal(err)
		}
		for i, r := range rec.Requests {
			if !strings.HasSuffix(r.URL, "/graphql") {
				continue
			}
			var body struct {
				Query string `json:"query"`
			}
			if err := json.Unmarshal(r.Body, &body); err != nil {
				t.Fatalf("%s: request %d: %v", f, i, err)
			}
			op := strings.TrimSuffix(rec.Op, "@1")
			if !slices.Contains(docs[op], body.Query) {
				t.Errorf("%s: request %d is not a fixed document of %s", f, i, op)
			}
			sent[body.Query] = true
		}
	}
	for op, ds := range docs {
		for _, d := range ds {
			if !sent[d] {
				t.Errorf("a document of %s is in no golden case", op)
			}
		}
	}
}

// TestManifestDocuments: each GraphQL route pins exactly the documents its op sends (a read_post POST), and every op
// that sends one has such a route.
func TestManifestDocuments(t *testing.T) {
	m := loadManifest(t)
	docs := github.Documents()
	for _, op := range m.Ops {
		for _, rt := range op.Routes {
			if rt.Path == "/graphql" {
				if _, ok := docs[op.ID]; !ok {
					t.Errorf("%s: a GraphQL route for an op that sends no document", op.ID)
				}
			}
		}
	}
	for id, ds := range docs {
		var want []string
		for _, d := range ds {
			want = append(want, manifest.DocumentHash(d))
		}
		found := false
		for _, op := range m.Ops {
			if op.ID != id {
				continue
			}
			for _, rt := range op.Routes {
				if rt.Path != "/graphql" {
					continue
				}
				found = true
				if rt.Method != "POST" || !rt.ReadPost {
					t.Errorf("%s: route %+v is not a read_post POST", id, rt)
				}
				got := slices.Clone(rt.Documents)
				slices.Sort(got)
				slices.Sort(want)
				if !slices.Equal(got, want) {
					t.Errorf("%s: route pins %v, want %v", id, rt.Documents, want)
				}
			}
		}
		if !found {
			t.Errorf("%s: no GraphQL route in the manifest; pin %v", id, want)
		}
	}
}

// The closing issue read's answers the fake doesn't give: more references behind a cursor too long to carry
// (service_cap) beside a reference without a repository (withheld): both reasons, never withheld alone, which would
// say every other reference was listed; and GraphQL errors by type, none quoting
// GitHub's text.
func TestClosingIssueAnswers(t *testing.T) {
	m := loadManifest(t)
	in := json.RawMessage(`{"owner":"kelso-test","name":"widgets","number":7}`)
	long := strings.Repeat("c", kit.MaxServiceCursorLen+1)
	body := `{"data":{"repository":{"pullRequest":{"closingIssuesReferences":{"nodes":[` +
		`{"databaseId":1,"number":3,"title":"t","state":"OPEN","url":"u","author":{"login":"a"},"repository":{"nameWithOwner":"Kelso-Test/Widgets"}},` +
		`{"databaseId":2,"number":4,"title":"x","state":"OPEN","url":"u","repository":{"nameWithOwner":""}}],` +
		`"pageInfo":{"hasNextPage":true,"endCursor":"` + long + `"}}}}}}`
	ctx := newStub(t, m, github.PullClosingIssueList.ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, body) })
	page, err := github.PullClosingIssueList.Invoke(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(page)
	s := string(b)
	if !strings.Contains(s, `"complete":false`) || !strings.Contains(s, `"incomplete":["withheld","service_cap"]`) || !strings.Contains(s, `"omitted":1`) ||
		!strings.Contains(s, `"repo":"kelso-test/widgets","number":3,"title":"t","state":"open"`) || strings.Contains(s, `"next"`) {
		t.Errorf("a page with a withheld reference past a long cursor: %s", s)
	}
	// A partial answer: a reference the token may not show is null with an error under the nodes; it is withheld and
	// the rest is read.
	partial := `{"data":{"repository":{"pullRequest":{"closingIssuesReferences":{"nodes":[null,` +
		`{"databaseId":1,"number":3,"title":"t","state":"CLOSED","url":"u","repository":{"nameWithOwner":"kelso-test/widgets"}}],` +
		`"pageInfo":{"hasNextPage":false,"endCursor":"c2"}}}}},` +
		`"errors":[{"type":"FORBIDDEN","path":["repository","pullRequest","closingIssuesReferences","nodes",0],"message":"Resource not accessible by personal access token"}]}`
	ctx = newStub(t, m, github.PullClosingIssueList.ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, partial) })
	page, err = github.PullClosingIssueList.Invoke(ctx, in)
	if err != nil {
		t.Fatalf("a partial answer: %v", err)
	}
	b, _ = json.Marshal(page)
	if s := string(b); !strings.Contains(s, `"omitted":1`) || !strings.Contains(s, `"number":3,"title":"t","state":"closed"`) {
		t.Errorf("a partial answer: %s", s)
	}
	for body, class := range map[string]kit.ErrorClass{
		`{"data":{"repository":null},"errors":[{"type":"NOT_FOUND","message":"Could not resolve to a Repository with the name 'secret'."}]}`: kit.ErrNotFound,
		`{"errors":[{"type":"FORBIDDEN","message":"Resource protected by organization SAML enforcement."}]}`:                                 kit.ErrSourceForbidden,
		`{"errors":[{"type":"INSUFFICIENT_SCOPES","message":"Your token has not been granted the required scopes (SAML)."}]}`:                kit.ErrSourceForbidden,
		// An error under the nodes without data is no partial answer.
		`{"data":null,"errors":[{"type":"FORBIDDEN","path":["repository","pullRequest","closingIssuesReferences","nodes",0],"message":"SAML"}]}`: kit.ErrSourceForbidden,
		`{"errors":[{"type":"RATE_LIMITED","message":"API rate limit exceeded for user ID 1."}]}`:                                                kit.ErrRateLimited,
		`{"errors":[{"message":"Field 'x' doesn't exist on type 'Query' (echoed input)"}]}`:                                                      kit.ErrInvalidInput,
		`{"data":{"repository":{"pullRequest":null}}}`:                                                                                           kit.ErrNotFound,
	} {
		ctx := newStub(t, m, github.PullClosingIssueList.ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, body) })
		_, err := github.PullClosingIssueList.Invoke(ctx, in)
		var se *kit.Error
		if !errors.As(err, &se) || se.Class != class {
			t.Errorf("%s: %v, want %s", body, err, class)
			continue
		}
		if strings.Contains(se.Message, "secret") || strings.Contains(se.Message, "SAML") || strings.Contains(se.Message, "echoed") {
			t.Errorf("%s: message quotes GitHub: %q", body, se.Message)
		}
	}
}
