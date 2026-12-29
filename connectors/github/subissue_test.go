package github_test

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
)

// TestIssueLinkFromURL: an issue's parent_issue_url names the parent's repository and number, on github.com and
// under GitHub Enterprise Server's /api/v3; anything else names no parent.
func TestIssueLinkFromURL(t *testing.T) {
	for u, want := range map[string]string{
		"https://api.github.com/repos/Kelso-Test/Site/issues/20":  "kelso-test/site#20",
		"https://ghe.example.test/api/v3/repos/acme/api/issues/7": "acme/api#7",
		"https://api.github.com/repos/issues/issues/issues/5":     "issues/issues#5",
		"https://api.github.com/repos/acme/issues/issues/5":       "acme/issues#5",
		"https://api.github.com/repos/acme/api/issues/0":          "",
		"https://api.github.com/repos/acme/api/issues/7/comments": "",
		"https://api.github.com/repos/acme/api/extra/issues/7":    "",
		"https://api.github.com/repos/acme/api/pulls/7":           "",
		"https://api.github.com/repos/acme/issues/7":              "",
		"https://api.github.com/repos/acme/../issues/7":           "",
		"not a url": "",
		"":          "",
	} {
		got := ""
		if l := github.IssueLinkFromURL(&u); l != nil {
			got = l.Repo + "#" + strconv.Itoa(l.Number)
		}
		if got != want {
			t.Errorf("%q: %q, want %q", u, got, want)
		}
	}
	if github.IssueLinkFromURL(nil) != nil {
		t.Error("nil URL: a link")
	}
}

// TestSubIssuesStayInTheRepository: the policy decided on the asked repository only, so a sub-issue GitHub answers
// in another repository (in any letter case) or with no repository is withheld, never passed with its title, and a
// parent in another repository is not_found with fixed text.
func TestSubIssuesStayInTheRepository(t *testing.T) {
	m := loadManifest(t)
	item := func(id int, repoURL, title string) string {
		return `{"id":` + strconv.Itoa(id) + `,"number":` + strconv.Itoa(id) + `,"title":"` + title + `","state":"open",` +
			`"repository_url":"` + repoURL + `","user":{"login":"a"},"labels":[],"assignees":[]}`
	}
	body := `[` + item(1, "https://api.github.com/repos/Acme/API", "same repo, other case") + `,` +
		item(2, "https://api.github.com/repos/acme/secret", "SECRET TITLE") + `,` +
		item(3, "", "NO REPO TITLE") + `]`
	ctx := newStub(t, m, "github.issue.sub_issue.list", route(map[string]*kit.Response{
		"GET /repos/acme/api/issues/7/sub_issues": jsonResp(200, body)}))
	out, err := github.SubIssueList.Invoke(ctx, []byte(`{"owner":"acme","name":"api","number":7}`))
	if err != nil {
		t.Fatal(err)
	}
	page := out.(kit.Page[github.IssueSummary])
	if len(page.Items) != 1 || page.Items[0].Number != 1 || page.Omitted != 2 || page.Complete || !slices.Equal(page.Incomplete, kit.Incomplete{kit.IncompleteWithheld}) {
		t.Errorf("page %+v", page)
	}
	b, _ := json.Marshal(page)
	if strings.Contains(string(b), "SECRET") || strings.Contains(string(b), "NO REPO") {
		t.Errorf("a withheld item's text passed: %s", b)
	}

	for repoURL, want := range map[string]string{
		"https://api.github.com/repos/acme/secret": "another repository",
		"": "names no repository",
	} {
		ctx := newStub(t, m, "github.issue.parent.get", route(map[string]*kit.Response{
			"GET /repos/acme/api/issues/7/parent": jsonResp(200, item(9, repoURL, "PARENT TITLE"))}))
		_, err := github.IssueParentGet.Invoke(ctx, []byte(`{"owner":"acme","name":"api","number":7}`))
		var ke *kit.Error
		if !errorsAs(err, &ke) || ke.Class != kit.ErrNotFound || !strings.Contains(ke.Message, want) || strings.Contains(ke.Message, "PARENT") {
			t.Errorf("parent in %q: %v, want not_found ~%q", repoURL, err, want)
		}
	}
	ctx = newStub(t, m, "github.issue.parent.get", route(map[string]*kit.Response{
		"GET /repos/acme/api/issues/7/parent": jsonResp(200, item(9, "https://api.github.com/repos/acme/api", "parent"))}))
	if out, err := github.IssueParentGet.Invoke(ctx, []byte(`{"owner":"acme","name":"api","number":7}`)); err != nil || out.(github.Issue).Number != 9 {
		t.Errorf("same-repository parent: %v %v", out, err)
	}
}
