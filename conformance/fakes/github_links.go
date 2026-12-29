package fakes

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Links between items (connector 1.11.0): a pull request's closingIssuesReferences over GraphQL. The fake has no
// GraphQL schema; it answers the connector's KelsoPullClosingIssues document (by operationName) from the variables:
// repository(owner:, name:) is null with a NOT_FOUND error for a repository the user can't see, pullRequest(number:)
// null with one for a number that is no pull request, and the references page by an opaque cursor. GitHub answers
// only references to issues the user can read.

// loadGitHubLinkFixtures: pull request GitHubPull of widgets closes GitHubIssuePlain of widgets and GitHubSiteChild
// of site.
func loadGitHubLinkFixtures(g *GitHub) {
	widgets := g.repos[GitHubOrg+"/"+GitHubRepo]
	site := g.repos[GitHubOrg+"/"+GitHubPublicRepo]
	widgets.closes = map[int][]ghIssueKey{GitHubPull: {{widgets.repo.FullName, GitHubIssuePlain}, {site.repo.FullName, GitHubSiteChild}}}
}

func (g *GitHub) closingIssues(c *ghCall, vars map[string]any) {
	notFound := func(msg string) {
		writeJSON(c.w, http.StatusOK, map[string]any{"data": map[string]any{"repository": nil},
			"errors": []any{map[string]any{"type": "NOT_FOUND", "path": []string{"repository"}, "message": msg}}})
	}
	owner, _ := vars["owner"].(string)
	name, _ := vars["name"].(string)
	rs := g.repos[owner+"/"+name]
	if rs == nil || rs.deleted || !slices.Contains(rs.access, c.user.Login) {
		notFound("Could not resolve to a Repository with the name '" + owner + "/" + name + "'.")
		return
	}
	n, _ := vars["number"].(json.Number)
	number, err := strconv.Atoi(n.String())
	if err != nil || rs.pulls[number] == nil {
		notFound("Could not resolve to a PullRequest with the number of " + n.String() + ".")
		return
	}
	var refs []map[string]any
	for _, k := range rs.closes[number] {
		ks := g.repos[k.repo]
		is := g.issueByKey(k)
		if is == nil || ks.deleted || !slices.Contains(ks.access, c.user.Login) {
			continue
		}
		refs = append(refs, map[string]any{"databaseId": is.ID, "number": is.Number, "title": is.Title,
			"state": strings.ToUpper(is.State), "url": is.HTMLURL, "author": map[string]any{"login": is.User.Login},
			"authorAssociation": "MEMBER", "repository": map[string]any{"nameWithOwner": ks.repo.FullName}})
	}
	first := 100
	if f, ok := vars["first"].(json.Number); ok {
		if v, err := strconv.Atoi(f.String()); err == nil && v > 0 {
			first = min(v, 100)
		}
	}
	start := 0
	if a, _ := vars["after"].(string); strings.HasPrefix(a, "c") {
		start, _ = strconv.Atoi(a[1:])
	}
	start = min(max(start, 0), len(refs))
	end := min(start+first, len(refs))
	info := map[string]any{"hasNextPage": end < len(refs), "endCursor": nil}
	if end > start {
		info["endCursor"] = "c" + strconv.Itoa(end)
	}
	nodes := refs[start:end]
	if nodes == nil {
		nodes = []map[string]any{}
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{"pullRequest": map[string]any{
		"closingIssuesReferences": map[string]any{"nodes": nodes, "pageInfo": info}}}}})
}
