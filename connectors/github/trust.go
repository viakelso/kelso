package github

import (
	"encoding/json"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Trusted collaborators (10 Source trust). A policy's trust section with collaborators: true trusts the authors who
// may push to the repository, on repositories whose owner the section lists in orgs (screen/trust). GitHub's
// author_association only says an author is a collaborator or an organisation member, not with which permission, so
// the gateway looks each such author up with github.repo.collaborator.permission (Trust), its own audited read for the
// caller of the op whose output it screens, or for the watch source at intake. The gateway caches the answer and
// treats a failed lookup as untrusted.

// pushRoles are the repository roles that may push: write, maintain and admin.
var pushRoles = map[string]bool{"write": true, "maintain": true, "admin": true}

// CollaboratorPermissionIn names a user's permission on a repository.
type CollaboratorPermissionIn struct {
	RepoRef
	Username string `json:"username" kelso:"summary,target" doc:"The user's login, in lower case." jsonschema:"minLength=1,maxLength=39,pattern=^[a-z0-9][a-z0-9-]*$"`
}

// CollaboratorPermission is a user's role on a repository.
type CollaboratorPermission struct {
	// Repo is "owner/name" in lower case.
	Repo string `json:"repo"`
	// Username is the user's login.
	Username string `json:"username"`
	// Role is the user's role on the repository: admin, maintain, write, triage, read or none.
	Role string `json:"role"`
	// Push is true when the role may push (write, maintain or admin).
	Push bool `json:"push"`
}

type ghCollaboratorPermission struct {
	Permission string `json:"permission"` // admin, write, read or none (the legacy levels)
	RoleName   string `json:"role_name"`  // admin, maintain, write, triage, read, or a custom role's name
	User       ghUser `json:"user"`
}

// CollaboratorPermissionGet reads a user's permission on a repository.
var CollaboratorPermissionGet = kit.Op[CollaboratorPermissionIn, CollaboratorPermission]{
	ID: "github.repo.collaborator.permission", Version: 1, Title: "Get a collaborator's permission",
	Summary: "Read the permission of {username} on repository {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in CollaboratorPermissionIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in CollaboratorPermissionIn) (CollaboratorPermission, error) {
		var r ghCollaboratorPermission
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/collaborators/{username}/permission",
			in.path(in.Username)), &r); err != nil {
			return CollaboratorPermission{}, err
		}
		return projectPermission(in, r), nil
	},
}

// projectPermission reads the role: role_name when GitHub gives one of the fixed roles, else the legacy permission
// (a custom role is named by role_name, and its base permission by permission).
func projectPermission(in CollaboratorPermissionIn, r ghCollaboratorPermission) CollaboratorPermission {
	role := strings.ToLower(r.RoleName)
	switch role {
	case "admin", "maintain", "write", "triage", "read":
	default:
		role = strings.ToLower(r.Permission)
		if role != "admin" && role != "write" && role != "read" {
			role = "none"
		}
	}
	return CollaboratorPermission{Repo: in.full(), Username: in.Username, Role: role, Push: pushRoles[role]}
}

// Trust is the GitHub connector's author trust lookup.
var Trust = kit.AuthorTrust{
	ReadOp: CollaboratorPermissionGet.ID,
	Input: func(container, author string) (any, bool) {
		owner, name, ok := strings.Cut(container, "/")
		login := strings.ToLower(strings.TrimSpace(author))
		if !ok || !validOwner(owner) || !validName(name) || !validOwner(login) {
			return nil, false
		}
		return CollaboratorPermissionIn{RepoRef: RepoRef{Owner: strings.ToLower(owner), Name: strings.ToLower(name)}, Username: login}, true
	},
	Push: func(out json.RawMessage) bool {
		var p CollaboratorPermission
		return json.Unmarshal(out, &p) == nil && p.Push && pushRoles[p.Role]
	},
}
