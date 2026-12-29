package fakes

import (
	"net/http"
	"slices"
)

// The GitLab fake's links between items (connector 1.8.0): the issues a merge request closes on merge.
//
//	GET /api/v4/projects/{project}/merge_requests/{iid}/closes_issues   GitLab's issue objects, paged
//
// GitLab works the list out from the merge request's closing references and its issues linked to close, and answers
// only issues the user can read; the fake keeps the list per merge request and filters by membership.

// loadGitLabLinks sets the fixture: GitLabMROpen closes GitLabIssuePlain of its own project and GitLabIssueMine of
// GitLabAPIProject; GitLabMRAssigned closes GitLabIssueMine and an external tracker's issue, which GitLab answers as
// {"id": "PROJECT-123", "title": "..."} (a project with an external issue tracker).
func loadGitLabLinks(g *GitLab) {
	open := g.find(GitLabProject, "merge_request", GitLabMROpen)
	assigned := g.find(GitLabAPIProject, "merge_request", GitLabMRAssigned)
	mine := g.find(GitLabAPIProject, "issue", GitLabIssueMine)
	g.closes = map[int64][]*GLIssue{open.ID: {g.find(GitLabProject, "issue", GitLabIssuePlain), mine}, assigned.ID: {mine}}
	g.closesExternal = map[int64][]map[string]any{assigned.ID: {{"id": "KEL-12", "title": "Rename the client package"}}}
}

func (g *GitLab) handleLinks(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v4/projects/{project}/merge_requests/{iid}/closes_issues",
		g.auth(g.project(g.item("merge_request", g.closesIssues))))
}

func (g *GitLab) closesIssues(c *glCall) {
	out := []any{}
	for _, is := range g.closes[c.it.ID] {
		if ps := g.projects[is.ProjectID]; ps != nil && slices.Contains(ps.members, c.user.Username) {
			out = append(out, *is)
		}
	}
	for _, x := range g.closesExternal[c.it.ID] {
		out = append(out, x)
	}
	writeJSON(c.w, http.StatusOK, glPage(c, out))
}
