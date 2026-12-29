package github_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// FuzzCanonicalRepo: canonicalisation never panics, is idempotent, and its output is lower case, one slash, and
// accepted again by each part's canonicaliser.
func FuzzCanonicalRepo(f *testing.F) {
	for _, s := range []string{"kelso-test/widgets", "Octo/.github", "a/..", "../b", "a/b/c", "a\x00/b", "ü/b", "-a/b", "a/" + strings.Repeat("x", 101)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		c, err := github.CanonicalRepo(nil, v)
		if err != nil {
			return
		}
		if c != strings.ToLower(c) || strings.Count(c, "/") != 1 {
			t.Fatalf("%q → %q", v, c)
		}
		again, err := github.CanonicalRepo(nil, c)
		if err != nil || again != c {
			t.Fatalf("not idempotent: %q → %q → %q, %v", v, c, again, err)
		}
		owner, name, _ := strings.Cut(c, "/")
		if o, err := github.CanonicalOwner(nil, owner); err != nil || o != owner || !kit.PlainSegment(owner) {
			t.Fatalf("owner %q: %q %v", owner, o, err)
		}
		if n, err := github.CanonicalName(nil, name); err != nil || n != name || name == "." || name == ".." {
			t.Fatalf("name %q: %q %v", name, n, err)
		}
	})
}

// opIndex is the index of an op in github.Ops, the fuzz input's op selector: seeds name ops by id, so they keep
// their op when the order changes.
func opIndex(f *testing.F, id string) uint8 {
	for i, op := range github.Ops() {
		if op.Definition().ID == id {
			return uint8(i)
		}
	}
	f.Fatalf("no op %s", id)
	return 0
}

// FuzzOps runs every op with an untrusted input and an untrusted service answer: nothing panics, every request op
// code builds passes kit.Prepare (route, placeholders, headers), a read op sends only GETs, and every error is a
// kit error class or code (never a raw decoding error with service bytes in it).
func FuzzOps(f *testing.F) {
	f.Add(opIndex(f, "github.user.get"), `{"owner":"kelso-test","name":"widgets","number":3,"base":"main","sha":"`+head+`"}`, 200, `{"number":3}`, `<https://x/?page=2>; rel="next"`)
	f.Add(opIndex(f, "github.pull.merge"), `{"owner":"kelso-test","name":"widgets","number":3,"base":"main","sha":"`+head+`","merge_method":"rebase"}`, 200, pullJSON(``), "")
	// Notifications, close, label remove, unassign, a comment reaction.
	f.Add(opIndex(f, "github.notification.list"), `{"all":true,"since":"2026-01-15T09:30:00Z"}`, 200, `[{"id":"1","subject":{"url":"https://api.github.com/repos/a/b/issues/1"}}]`, "")
	f.Add(opIndex(f, "github.issue.close"), `{"owner":"a","name":"b","number":1,"reason":"not_planned"}`, 200, `{"id":1,"number":1}`, "")
	f.Add(opIndex(f, "github.issue.label.remove"), `{"owner":"a","name":"b","number":1,"label":"x y"}`, 404, `{"message":"Label does not exist"}`, "")
	f.Add(opIndex(f, "github.issue.assignee.remove"), `{"owner":"a","name":"b","number":1,"assignees":["c"]}`, 200, `{"id":1,"assignees":[{"login":"C"}]}`, "")
	f.Add(opIndex(f, "github.issue.comment.reaction.create"), `{"owner":"a","name":"b","comment_id":5,"content":"eyes"}`, 200, `{"id":2,"content":"eyes"}`, "")
	f.Add(opIndex(f, "github.issue.list"), `{"owner":"kelso-test","name":"widgets","state":"all","labels":["a"],"cursor":"x"}`, 200, `[{"number":1,"pull_request":{}}]`, "")
	f.Add(opIndex(f, "github.repo.delete"), `{"owner":"..","name":"widgets"}`, 403, `{"message":"secondary rate limit"}`, "")
	f.Add(opIndex(f, "github.repo.list"), `{"limit":-1}`, 500, `not json`, "")
	f.Add(opIndex(f, "github.issue.create"), `{"owner":"a","name":"b","title":"t"}`, 201, `{"labels":null,"body":null}`, "")
	// Search (an untrusted repository_url), checks (an untrusted head sha in a path), a review.
	f.Add(opIndex(f, "github.search.issues"), `{"involvement":"review-requested","type":"pr","state":"open","since":"2026-01-15T09:30:00Z"}`, 200, `{"incomplete_results":true,"items":[{"id":1,"repository_url":"https://api.github.com/repos/../x"}]}`, "")
	f.Add(opIndex(f, "github.pull.checks.get"), `{"owner":"a","name":"b","number":1}`, 200, `{"head":{"sha":"../../x"},"statuses":[{"creator":null}],"check_runs":[{"app":null,"conclusion":null}]}`, "")
	f.Add(opIndex(f, "github.pull.get"), `{"owner":"a","name":"b","number":1,"ci":true}`, 200, `{"head":{"sha":"`+head+`"},"total_count":-1}`, "")
	f.Add(opIndex(f, "github.pull.review.create"), `{"owner":"a","name":"b","number":1,"event":"COMMENT","commit_id":"`+head+`","body":"x"}`, 200, pullJSON(``), "")
	f.Add(opIndex(f, "github.pull.approve"), `{"owner":"a","name":"b","number":1,"commit_id":"`+head+`"}`, 200, pullJSON(`,"auto_merge":{"merge_method":7}`), "")
	f.Add(opIndex(f, "github.search.issues"), `{"involvement":"author","cursor":"10","limit":50}`, 200, `{"total_count":99999,"items":[]}`, `<https://x/?page=11>; rel="next"`)
	m := loadManifestF(f)
	ops := github.Ops()
	f.Fuzz(func(t *testing.T, which uint8, input string, status int, body, link string) {
		op := ops[int(which)%len(ops)]
		d := op.Definition()
		var mo manifest.Op
		for _, o := range m.Ops {
			if o.ID == d.ID {
				mo = o
			}
		}
		if status < 100 || status > 599 {
			status = 200
		}
		ctx := newStub(t, m, d.ID, func(*kit.Prepared) *kit.Response {
			return &kit.Response{Status: status, Header: http.Header{"Link": {link}}, Body: []byte(body)}
		})
		_, _ = op.Describe(ctx, json.RawMessage(input))
		if mo.Kind == manifest.KindWrite {
			_, _ = op.RenderPreview(ctx, json.RawMessage(input))
		}
		_, err := op.Invoke(ctx, json.RawMessage(input))
		if len(ctx.bad) > 0 {
			t.Fatalf("%s built refused requests %v for %q", d.ID, ctx.bad, input)
		}
		for _, p := range ctx.sent {
			if mo.Kind == manifest.KindRead && p.Method != "GET" {
				t.Fatalf("read %s sent %s %s", d.ID, p.Method, p.Path)
			}
		}
		if err != nil {
			var se *kit.Error
			var ce *kit.CallError
			if !errorsAs(err, &se) && !errorsAs(err, &ce) {
				t.Fatalf("%s: unclassified error %T %v", d.ID, err, err)
			}
		}
	})
}

// FuzzCanonicalRepoID: a repository id canonicalises to itself or is refused; names never pass.
func FuzzCanonicalRepoID(f *testing.F) {
	for _, s := range []string{"7710001", "0", "007", "kelso-test/widgets", "9007199254740993", "-1", "1e3", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, v string) {
		c, err := github.CanonicalRepoID(nil, v)
		if err != nil {
			return
		}
		if c != v || strings.Trim(c, "0123456789") != "" || c[0] == '0' {
			t.Fatalf("%q → %q", v, c)
		}
	})
}
