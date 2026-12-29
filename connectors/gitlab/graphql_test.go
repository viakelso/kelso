package gitlab_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// TestDocuments: every GraphQL document op code sends is a query (the ops are reads), and every golden request to
// the GraphQL endpoint carries one of its op's fixed documents, by name.
func TestDocuments(t *testing.T) {
	docs := gitlab.Documents()
	for op, ds := range docs {
		for _, d := range ds {
			if !strings.HasPrefix(d, "query ") || strings.Contains(d, "mutation") || strings.Contains(d, "subscription") {
				t.Errorf("%s: a document that is not a plain query", op)
			}
		}
	}
	files, err := filepath.Glob(filepath.Join("testdata", "gitlab", "*.golden"))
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
			if !strings.HasSuffix(r.URL, "/api/graphql") {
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

// TestManifestDocuments: each GraphQL route pins exactly the documents its op sends, and every op that sends one has
// such a route (base beside the fence's exact entry, read_post).
func TestManifestDocuments(t *testing.T) {
	m := loadManifest(t)
	docs := gitlab.Documents()
	for _, op := range m.Ops {
		for _, rt := range op.Routes {
			if rt.Path != "/graphql" {
				continue
			}
			if _, ok := docs[op.ID]; !ok {
				t.Errorf("%s: a GraphQL route for an op that sends no document", op.ID)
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
				if rt.Method != "POST" || !rt.ReadPost || rt.Base != "https://{config.host}/api" {
					t.Errorf("%s: route %+v is not a read_post POST beside the GraphQL entry", id, rt)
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

// The hierarchy reads' answers the fake doesn't give: more children behind a cursor too long to carry (incomplete,
// service_cap, no progress), a GraphQL timeout (transient) and another GraphQL error (invalid_input), neither quoting
// GitLab's text.
func TestHierarchyAnswers(t *testing.T) {
	m := loadManifest(t)
	long := strings.Repeat("c", kit.MaxServiceCursorLen+1)
	children := `{"data":{"projects":{"nodes":[{"id":"gid://gitlab/Project/42","workItems":{"nodes":[{"id":"gid://gitlab/WorkItem/5001","iid":"1","widgets":[{},{"children":{"nodes":[` +
		`{"id":"gid://gitlab/WorkItem/5011","iid":"11","title":"t","state":"CLOSED","workItemType":{"name":"Task"},"project":{"id":"gid://gitlab/Project/42"}}],` +
		`"pageInfo":{"hasNextPage":true,"endCursor":"` + long + `"}}}]}]}}]}}}`
	ctx := newStub(t, m, gitlab.IssueChildren.ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, children) })
	page, err := gitlab.IssueChildren.Invoke(ctx, json.RawMessage(`{"project":42,"iid":1}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(page)
	if s := string(b); !strings.Contains(s, `"complete":false`) || !strings.Contains(s, `"incomplete":["service_cap"]`) || strings.Contains(s, "progress") {
		t.Errorf("a page past a long cursor: %s", s)
	}
	// A child of another project withheld on that page, then the cursor: both reasons, never withheld alone, which
	// would say every other child was listed.
	other := strings.Replace(children, `"nodes":[{"id":"gid://gitlab/WorkItem/5011"`,
		`"nodes":[{"id":"gid://gitlab/WorkItem/5012","iid":"12","title":"x","state":"OPEN","workItemType":{"name":"Task"},"project":{"id":"gid://gitlab/Project/43"}},{"id":"gid://gitlab/WorkItem/5011"`, 1)
	ctx = newStub(t, m, gitlab.IssueChildren.ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, other) })
	page, err = gitlab.IssueChildren.Invoke(ctx, json.RawMessage(`{"project":42,"iid":1}`))
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(page)
	if s := string(b); !strings.Contains(s, `"omitted":1`) || !strings.Contains(s, `"incomplete":["withheld","service_cap"]`) ||
		strings.Contains(s, "5012") || strings.Contains(s, "progress") {
		t.Errorf("a withheld child on a page past a long cursor: %s", s)
	}
	for body, class := range map[string]kit.ErrorClass{
		`{"errors":[{"message":"Timeout on validation of query"}]}`:                     kit.ErrTransient,
		`{"errors":[{"message":"Field 'secret-input' doesn't exist on type 'Query'"}]}`: kit.ErrInvalidInput,
	} {
		ctx := newStub(t, m, gitlab.IssueParentGet.ID, func(*kit.Prepared) *kit.Response { return jsonResp(200, body) })
		_, err := gitlab.IssueParentGet.Invoke(ctx, json.RawMessage(`{"project":42,"iid":1}`))
		var se *kit.Error
		if !errors.As(err, &se) || se.Class != class || strings.Contains(se.Message, "secret-input") || strings.Contains(se.Message, "validation") {
			t.Errorf("%s: %v", body, err)
		}
	}
}
