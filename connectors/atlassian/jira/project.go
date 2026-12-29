package jira

import (
	"viakelso.com/kelso/connectors/kit"
)

// --- atlassian.jira.user.get ---

// UserGetIn takes nothing.
type UserGetIn struct{}

// Me is the account the credential belongs to.
type Me struct {
	// ID is the accountId on Cloud and the user name on Data Center.
	ID       string `json:"id"`
	Name     string `json:"name"`
	TimeZone string `json:"time_zone,omitempty"`
	Active   bool   `json:"active"`
	// Deployment is "cloud" or "data_center", from the connection's host.
	Deployment string `json:"deployment"`
}

// Deployments.
const (
	DeploymentCloud      = "cloud"
	DeploymentDataCenter = "data_center"
)

// UserGet reads the account the credential belongs to. Its time zone is the one Jira reads JQL dates in.
var UserGet = kit.Op[UserGetIn, Me]{
	ID: "atlassian.jira.user.get", Version: 1, Title: "Get the connected Jira account", Summary: "Read the connected Jira account",
	Run: func(ctx kit.Ctx, _ UserGetIn) (Me, error) {
		var u jUser
		if err := do(ctx, request(ctx, "GET", "/myself"), &u); err != nil {
			return Me{}, err
		}
		me := Me{ID: u.id(), Name: u.DisplayName, TimeZone: u.TimeZone, Active: u.Active == nil || *u.Active,
			Deployment: DeploymentDataCenter}
		if Cloud(ctx.Connection()) {
			me.Deployment = DeploymentCloud
		}
		return me, nil
	},
}

// --- projects ---

// Project is the projection of a project.
type Project struct {
	ID   string `json:"id"`
	Key  string `json:"key"`
	Name string `json:"name"`
	// Type is the project type: software, business or service_desk.
	Type        string `json:"type,omitempty" kelso:"view=standard"`
	Description string `json:"description,omitempty" kelso:"view=standard"`
	URL         string `json:"url,omitempty" kelso:"view=full"`
	// IssueTypes are the issue types the project has (atlassian.jira.project.get only; the list leaves them out):
	// what atlassian.jira.issue.create takes, by id.
	IssueTypes []IssueType `json:"issue_types,omitempty" kelso:"view=standard"`
}

// IssueType is an issue type of a project. Name is free text by the site's administrators. An issue of a sub-task
// type needs a parent issue.
type IssueType struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Subtask bool   `json:"subtask,omitempty"`
}

func projectProject(p jProject, host string) Project {
	out := Project{ID: p.ID, Key: p.Key, Name: p.Name, Type: p.TypeKey, Description: p.Description}
	if host != "" && p.Key != "" {
		out.URL = "https://" + host + "/browse/" + p.Key
	}
	for _, t := range p.IssueTypes {
		out.IssueTypes = append(out.IssueTypes, IssueType(t))
	}
	return out
}

// ProjectListIn lists projects.
type ProjectListIn struct {
	kit.PageInput
	kit.View
}

type jProjectPage struct {
	Values     []jProject `json:"values"`
	StartAt    int        `json:"startAt"`
	MaxResults int        `json:"maxResults"`
	Total      int        `json:"total"`
	IsLast     *bool      `json:"isLast"`
}

// ProjectList lists the projects the account can browse, by key. Cloud pages through /project/search; Data Center
// answers every project in one page.
var ProjectList = kit.Op[ProjectListIn, kit.Page[Project]]{
	ID: "atlassian.jira.project.list", Version: 1, Title: "List projects", Summary: "List Jira projects",
	Run: func(ctx kit.Ctx, in ProjectListIn) (kit.Page[Project], error) {
		host := ctx.Connection().Config["host"]
		page := kit.Page[Project]{Items: []Project{}, Complete: true}
		if !Cloud(ctx.Connection()) {
			if in.Cursor != "" {
				return kit.Page[Project]{}, kit.ErrCursorInvalid
			}
			var raw []jProject
			if err := do(ctx, request(ctx, "GET", "/project"), &raw); err != nil {
				return kit.Page[Project]{}, err
			}
			for _, p := range raw {
				page.Items = append(page.Items, projectProject(p, host))
			}
			return page, nil
		}
		start, err := startAt(in.Cursor)
		if err != nil {
			return kit.Page[Project]{}, err
		}
		var raw jProjectPage
		err = do(ctx, request(ctx, "GET", "/project/search", kit.Query("startAt", start),
			kit.Query("maxResults", kit.Limit(in.Limit, 50, 100)), kit.Query("orderBy", "key")), &raw)
		if err != nil {
			return kit.Page[Project]{}, err
		}
		for _, p := range raw.Values {
			page.Items = append(page.Items, projectProject(p, host))
		}
		page.Next = nextStart(start, len(raw.Values), raw.Total, raw.IsLast)
		return page, nil
	},
}

// ProjectGetIn reads a project.
type ProjectGetIn struct {
	ProjectRef
	kit.View
}

// ProjectGet reads one project by id, with its issue types.
var ProjectGet = kit.Op[ProjectGetIn, Project]{
	ID: "atlassian.jira.project.get", Version: 1, Title: "Get a project", Summary: "Read Jira project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in ProjectGetIn) (Project, error) {
		var p jProject
		if err := do(ctx, request(ctx, "GET", "/project/{project}", kit.Path(in.Project)), &p); err != nil {
			return Project{}, err
		}
		if p.ID != in.Project {
			// /project/{x} also answers keys; an id that names another project is the service's bug, not ours to pass on.
			return Project{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "project not found"}
		}
		return projectProject(p, ctx.Connection().Config["host"]), nil
	},
}
