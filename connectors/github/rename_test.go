package github_test

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

// Every write that takes a repository carries the implied target repo_id, resolved
// from owner/name by a declared read of github.repo.get (its manifest reads list it); no read does (a read op
// declares no reads).
func TestWritesResolveTheRepoID(t *testing.T) {
	m := loadManifest(t)
	for _, op := range github.Ops() {
		d := op.Definition()
		mo := manifestOp(t, m, d.ID)
		_, takesRepo := kit.Canonicalizers(op)["repo"]
		_, hasID := kit.Canonicalizers(op)["repo_id"]
		switch {
		case mo.Kind == manifest.KindWrite && takesRepo:
			if !hasID || !slices.Contains(mo.Reads, github.RepoGet.ID) {
				t.Errorf("%s: repo_id target %v, reads %v", d.ID, hasID, mo.Reads)
			}
		case hasID:
			t.Errorf("%s (%s) has a repo_id target", d.ID, mo.Kind)
		}
	}
}

// A deny on a repository still matches after a rename: a rule on targets.repo_id names the id, which the lookup
// resolves the same under the new name. The old name (GitHub redirects it) is refused, never matched as written,
// and a lookup answered for another repository, or one the runtime can't send, refuses the call as well.
func TestRenameKeepsTheRepoID(t *testing.T) {
	m := loadManifest(t)
	const op = "github.issue.comment.create"
	input := func(name string) json.RawMessage {
		return json.RawMessage(`{"owner":"kelso-test","name":"` + name + `","number":1,"body":"hi"}`)
	}
	describe := func(table map[string]*kit.Response, name string) (kit.Described, *stubCtx, error) {
		ctx := newStub(t, m, op, route(table))
		d, err := github.IssueCommentCreate.Describe(ctx, input(name))
		return d, ctx, err
	}
	unresolved := func(err error) bool {
		var ce *kit.CallError
		return errors.As(err, &ce) && ce.Code == problem.TargetUnresolved
	}

	before := map[string]*kit.Response{
		"GET /repos/kelso-test/widgets": jsonResp(200, `{"id":42,"full_name":"Kelso-Test/Widgets"}`),
	}
	d, ctx, err := describe(before, "widgets")
	if err != nil || !slices.Equal(d.Targets["repo_id"], []string{"42"}) || !slices.Equal(d.Targets["repo"], []string{"kelso-test/widgets"}) {
		t.Fatalf("before the rename: %v, %v", d.Targets, err)
	}
	if want := []string{"github.repo.get GET /repos/kelso-test/widgets"}; !slices.Equal(ctx.reads, want) || len(ctx.bad) != 0 {
		t.Fatalf("lookup: reads %v, refused %v", ctx.reads, ctx.bad)
	}

	renamed := map[string]*kit.Response{
		"GET /repos/kelso-test/widgets": jsonResp(301, `{"message":"Moved Permanently","url":"https://api.github.com/repositories/42"}`,
			"Location", "https://api.github.com/repositories/42"),
		"GET /repos/kelso-test/gadgets": jsonResp(200, `{"id":42,"full_name":"kelso-test/gadgets"}`),
	}
	if d, _, err := describe(renamed, "gadgets"); err != nil || !slices.Equal(d.Targets["repo_id"], []string{"42"}) {
		t.Fatalf("after the rename: %v, %v", d.Targets, err)
	}
	if _, _, err := describe(renamed, "widgets"); !unresolved(err) {
		t.Fatalf("the old name: %v, want target_unresolved", err)
	}

	// A new repository under the old name is another repository: the id rule doesn't follow the name.
	reused := map[string]*kit.Response{"GET /repos/kelso-test/widgets": jsonResp(200, `{"id":99,"full_name":"kelso-test/widgets"}`)}
	if d, _, err := describe(reused, "widgets"); err != nil || !slices.Equal(d.Targets["repo_id"], []string{"99"}) {
		t.Fatalf("a new repository under the old name: %v, %v", d.Targets, err)
	}

	// An answer for another repository than the one asked for (a redirect followed on the way) is refused.
	followed := map[string]*kit.Response{"GET /repos/kelso-test/widgets": jsonResp(200, `{"id":42,"full_name":"kelso-test/gadgets"}`)}
	if _, _, err := describe(followed, "widgets"); !unresolved(err) {
		t.Fatalf("an answer for another repository: %v, want target_unresolved", err)
	}

	// A runtime that sends no declared reads: refused, nothing sent.
	plain := newStub(t, m, op, route(before))
	if _, err := github.IssueCommentCreate.Describe(plainCtx{plain}, input("widgets")); !unresolved(err) || len(plain.sent) != 0 {
		t.Fatalf("without declared reads: %v, sent %d", err, len(plain.sent))
	}
}

// Rule values for repo_id are ids: they canonicalise offline (the policy compiler's Ctx sends nothing), and a name
// has no offline form, so a rule can't be written on one.
func TestRepoIDRuleValues(t *testing.T) {
	m := loadManifest(t)
	offline := plainCtx{newStub(t, m, "github.issue.comment.create", nil)}
	if v, err := github.RepoIDLookup(offline, "1296269"); err != nil || v != "1296269" {
		t.Fatalf("an id: %q, %v", v, err)
	}
	for _, bad := range []string{"kelso-test/widgets", "Kelso-Test/Widgets", "0123", "-1", "", "12a"} {
		if v, err := github.RepoIDLookup(offline, bad); err == nil {
			t.Errorf("RepoIDLookup(%q) = %q offline", bad, v)
		}
	}
}
