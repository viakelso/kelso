package gitlab

import (
	"viakelso.com/kelso/connectors/kit"
)

// --- gitlab.user.get ---

// UserIn is the input of gitlab.user.get.
type UserIn struct{}

// User is the account a token belongs to: a person, or the bot user of a project or group access token.
type User struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Name     string `json:"name,omitempty"`
	State    string `json:"state,omitempty"` // active, blocked, …
	Bot      bool   `json:"bot,omitempty"`   // a project or group access token's user
}

type glAccount struct {
	glUser
	Bot bool `json:"bot"`
}

// UserGet reads the token's user. Its request is the manifest's account probe.
var UserGet = kit.Op[UserIn, User]{
	ID: "gitlab.user.get", Version: 1, Title: "Get the authenticated user", Summary: "Read the GitLab account of {connection}",
	Run: func(ctx kit.Ctx, _ UserIn) (User, error) {
		var u glAccount
		if err := do(ctx, ctx.Request("GET", "/user"), &u); err != nil {
			return User{}, err
		}
		return User{ID: u.ID, Username: u.Username, Name: u.Name, State: u.State, Bot: u.Bot}, nil
	},
}

// --- projects ---

type glProject struct {
	ID                int64   `json:"id"`
	Name              string  `json:"name"`
	PathWithNamespace string  `json:"path_with_namespace"`
	Description       *string `json:"description"`
	Visibility        string  `json:"visibility"`
	Archived          bool    `json:"archived"`
	DefaultBranch     string  `json:"default_branch"`
	WebURL            string  `json:"web_url"`
	LastActivityAt    string  `json:"last_activity_at"`
}

// Project is the projection of a project.
type Project struct {
	ID int64 `json:"id"`
	// Path is the project's full path ("group/subgroup/project"). It changes on rename and transfer; ID doesn't.
	Path       string `json:"path"`
	Name       string `json:"name"`
	Visibility string `json:"visibility"` // public, internal or private
	Archived   bool   `json:"archived,omitempty"`
	// DefaultBranch is a branch name people chose: free text, like the name and the description.
	DefaultBranch  string `json:"default_branch,omitempty" kelso:"view=standard"`
	Description    string `json:"description,omitempty" kelso:"view=standard"`
	URL            string `json:"url,omitempty" kelso:"view=full"`
	LastActivityAt string `json:"last_activity_at,omitempty" kelso:"view=full"`
}

func projectProject(p glProject) Project {
	return Project{ID: p.ID, Path: p.PathWithNamespace, Name: p.Name, Visibility: p.Visibility, Archived: p.Archived,
		DefaultBranch: p.DefaultBranch, Description: deref(p.Description), URL: p.WebURL, LastActivityAt: p.LastActivityAt}
}

// ProjectListIn lists the projects the token's user is a member of.
type ProjectListIn struct {
	kit.PageInput
	kit.View
	Search          string `json:"search,omitempty" kelso:"summary_safe" doc:"Only projects whose name or path contains this text." jsonschema:"maxLength=100"`
	IncludeArchived bool   `json:"include_archived,omitempty" kelso:"summary" doc:"Also list archived projects."`
}

// ProjectList lists the projects the token's user is a member of, most recently active first. Public projects the
// user is not a member of are not listed.
var ProjectList = kit.Op[ProjectListIn, kit.Page[Project]]{
	ID: "gitlab.project.list", Version: 1, Title: "List projects", Summary: "List GitLab projects of {connection}",
	Run: func(ctx kit.Ctx, in ProjectListIn) (kit.Page[Project], error) {
		opts := append(pageQuery(in.PageInput, 20), kit.Query("membership", true), kit.Query("order_by", "last_activity_at"),
			kit.QueryIf("search", in.Search))
		if !in.IncludeArchived {
			opts = append(opts, kit.Query("archived", false))
		}
		raw, next, err := list[glProject](ctx, ctx.Request("GET", "/projects", opts...))
		if err != nil {
			return kit.Page[Project]{}, err
		}
		page := kit.Page[Project]{Items: make([]Project, 0, len(raw)), Next: next, Complete: true}
		for _, p := range raw {
			page.Items = append(page.Items, projectProject(p))
		}
		return page, nil
	},
}

// ProjectIn reads a project.
type ProjectIn struct {
	ProjectRef
	kit.View
}

// ProjectGet reads one project.
var ProjectGet = kit.Op[ProjectIn, Project]{
	ID: "gitlab.project.get", Version: 1, Title: "Get a project", Summary: "Read GitLab project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in ProjectIn) (Project, error) {
		var p glProject
		if err := do(ctx, ctx.Request("GET", "/projects/{project}", in.path()), &p); err != nil {
			return Project{}, err
		}
		return projectProject(p), nil
	},
}
