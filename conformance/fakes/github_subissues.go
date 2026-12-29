package fakes

import (
	"fmt"
	"net/http"
	"slices"
)

// Sub-issues: a parent issue in the site repository with three sub-issues, one of them in widgets (GitHub lets a
// sub-issue be in another repository of the same owner). Issues carry parent_issue_url and sub_issues_summary as
// GitHub's REST answers do; GET .../sub_issues and GET .../parent answer the relation.

// Fixture numbers of the sub-issue fixtures in the site repository.
const (
	GitHubSiteParent    = 20 // "Launch checklist": the parent
	GitHubSiteChild     = 21 // open sub-issue
	GitHubSiteChildDone = 22 // closed sub-issue
)

// GHSubIssuesSummary is an issue's sub_issues_summary.
type GHSubIssuesSummary struct {
	Total            int `json:"total"`
	Completed        int `json:"completed"`
	PercentCompleted int `json:"percent_completed"`
}

// ghIssueKey names an issue: its repository's full name and number.
type ghIssueKey struct {
	repo   string
	number int
}

func loadGitHubSubIssueFixtures(g *GitHub) {
	other := g.users[GitHubOtherLogin]
	site := g.repos[GitHubOrg+"/"+GitHubPublicRepo]
	widgets := g.repos[GitHubOrg+"/"+GitHubRepo]
	closed, completed := fixtureTime, "completed"
	add := func(id int64, n int, title, state string) *GHIssue {
		is := &GHIssue{ID: id, RepositoryURL: site.apiURL(), Number: n, Title: title, Body: "", State: state, User: other,
			Labels: []GHLabel{}, Assignees: []GHUser{}, CreatedAt: fixtureTime, UpdatedAt: fixtureTime,
			HTMLURL: fmt.Sprintf("https://github.com/%s/issues/%d", site.repo.FullName, n)}
		site.issues = append(site.issues, is)
		return is
	}
	add(8800120, GitHubSiteParent, "Launch checklist", "open")
	add(8800121, GitHubSiteChild, "Compress hero images", "open")
	done := add(8800122, GitHubSiteChildDone, "Set cache headers", "closed")
	done.ClosedAt, done.StateReason = &closed, &completed
	site.subIssues = map[int][]ghIssueKey{GitHubSiteParent: {
		{site.repo.FullName, GitHubSiteChild}, {site.repo.FullName, GitHubSiteChildDone}, {widgets.repo.FullName, GitHubIssueClosed},
	}}
	g.linkSubIssues()
}

// linkSubIssues sets every issue's parent_issue_url and sub_issues_summary from the repositories' sub-issue lists.
func (g *GitHub) linkSubIssues() {
	for _, k := range sortedKeys(g.repos) {
		rs := g.repos[k]
		for _, n := range sortedKeys(rs.subIssues) {
			parent := g.issueByKey(ghIssueKey{k, n})
			sum := &GHSubIssuesSummary{}
			for _, ck := range rs.subIssues[n] {
				child := g.issueByKey(ck)
				if child == nil {
					continue
				}
				u := fmt.Sprintf("%s/issues/%d", rs.apiURL(), n)
				child.ParentIssueURL = &u
				sum.Total++
				if child.State == "closed" {
					sum.Completed++
				}
			}
			if parent != nil && sum.Total > 0 {
				sum.PercentCompleted = sum.Completed * 100 / sum.Total
				parent.SubIssuesSummary = sum
			}
		}
	}
}

func (g *GitHub) issueByKey(k ghIssueKey) *GHIssue {
	rs := g.repos[k.repo]
	if rs == nil {
		return nil
	}
	for _, is := range rs.issues {
		if is.Number == k.number {
			return is
		}
	}
	return nil
}

// withRepoURL is a copy of an issue with its repository_url, which GitHub always answers.
func (g *GitHub) withRepoURL(k ghIssueKey, is *GHIssue) GHIssue {
	out := *is
	if out.RepositoryURL == "" {
		out.RepositoryURL = g.repos[k.repo].apiURL()
	}
	return out
}

// listSubIssues is GET .../issues/{number}/sub_issues: the sub-issues the caller can see, in priority order, paged
// by per_page (at most 100) and page.
func (g *GitHub) listSubIssues(c *ghCall) {
	parent := g.findIssue(c)
	if parent == nil {
		return
	}
	out := []GHIssue{}
	for _, k := range c.repo.subIssues[parent.Number] {
		rs := g.repos[k.repo]
		if rs == nil || rs.deleted || !slices.Contains(rs.access, c.user.Login) {
			continue
		}
		if is := g.issueByKey(k); is != nil {
			out = append(out, g.withRepoURL(k, is))
		}
	}
	ghList(c, pageUpTo(c, out, 100))
}

// getParentIssue is GET .../issues/{number}/parent: the parent issue, or 404 when the issue has none (or the caller
// can't see it).
func (g *GitHub) getParentIssue(c *ghCall) {
	child := g.findIssue(c)
	if child == nil {
		return
	}
	me := ghIssueKey{c.repo.repo.FullName, child.Number}
	for _, k := range sortedKeys(g.repos) {
		rs := g.repos[k]
		for _, n := range sortedKeys(rs.subIssues) {
			if !slices.Contains(rs.subIssues[n], me) {
				continue
			}
			if rs.deleted || !slices.Contains(rs.access, c.user.Login) {
				break
			}
			if is := g.issueByKey(ghIssueKey{k, n}); is != nil {
				writeJSON(c.w, http.StatusOK, g.withRepoURL(ghIssueKey{k, n}, is))
				return
			}
		}
	}
	ghError(c.w, http.StatusNotFound, "Not Found")
}
