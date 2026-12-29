package fakes

import (
	"net/http"
	"strings"
)

// Collaborator permissions: GET /repos/{owner}/{repo}/collaborators/{username}/permission answers a user's role on
// a repository as GitHub does: role_name (admin, maintain, write, triage, read) and the legacy permission (admin,
// write, read, none). A known user without a role answers read on a public repository and none on a private one; an
// unknown login is 404. Tests change roles with SetGitHubRole and make the endpoint fail with FailGitHubPermission.

// loadGitHubPermissionFixtures gives the widgets repository's users their roles: the test user is admin and the
// other user may triage only.
func loadGitHubPermissionFixtures(g *GitHub) {
	if rs := g.repos[GitHubOrg+"/"+GitHubRepo]; rs != nil {
		rs.roles = map[string]string{GitHubLogin: "admin", GitHubOtherLogin: "triage"}
	}
}

// SetGitHubRole sets login's role on owner/repo; "" removes it.
func (g *GitHub) SetGitHubRole(owner, repo, login, role string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	rs := g.repos[owner+"/"+repo]
	if rs == nil {
		return
	}
	if rs.roles == nil {
		rs.roles = map[string]string{}
	}
	if role == "" {
		delete(rs.roles, strings.ToLower(login))
		return
	}
	rs.roles[strings.ToLower(login)] = role
}

// FailGitHubPermission makes the permission endpoint answer status (0: answer normally again).
func (g *GitHub) FailGitHubPermission(status int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.permissionStatus = status
}

// PermissionLookups is the number of permission requests the fake answered.
func (g *GitHub) PermissionLookups() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.permissionLookups
}

func (g *GitHub) collaboratorPermission(c *ghCall) {
	g.permissionLookups++
	if g.permissionStatus != 0 {
		ghError(c.w, g.permissionStatus, http.StatusText(g.permissionStatus))
		return
	}
	u, ok := g.users[strings.ToLower(c.r.PathValue("username"))]
	if !ok {
		ghError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	role := c.repo.roles[strings.ToLower(u.Login)]
	if role == "" {
		role = "none"
		if !c.repo.repo.Private {
			role = "read"
		}
	}
	perm := role
	switch role {
	case "maintain":
		perm = "write"
	case "triage":
		perm = "read"
	}
	rn := role
	if role == "none" {
		rn = ""
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"permission": perm, "role_name": rn, "user": u})
}
