package gitlab

import (
	"viakelso.com/kelso/connectors/kit"
)

// --- service shapes ---

type glIssue struct {
	ID             int64        `json:"id"`
	IID            int64        `json:"iid"`
	ProjectID      int64        `json:"project_id"`
	Title          string       `json:"title"`
	Description    *string      `json:"description"`
	State          string       `json:"state"`
	Author         glUser       `json:"author"`
	Assignees      []glUser     `json:"assignees"`
	Labels         []string     `json:"labels"`
	UserNotesCount int          `json:"user_notes_count"`
	Confidential   bool         `json:"confidential"`
	WebURL         string       `json:"web_url"`
	CreatedAt      string       `json:"created_at"`
	UpdatedAt      string       `json:"updated_at"`
	ClosedAt       *string      `json:"closed_at"`
	MovedToID      *int64       `json:"moved_to_id"`
	DueDate        *string      `json:"due_date"`
	Milestone      *glMilestone `json:"milestone"`
}

// glMilestone is an issue's milestone.
type glMilestone struct {
	ID    int64  `json:"id"`
	IID   int64  `json:"iid"`
	Title string `json:"title"`
}

// Milestone names an issue's milestone: its global id (what gitlab.issue.update's milestone_id takes), its number
// within the project or group, and its title.
type Milestone struct {
	ID    int64  `json:"id"`
	IID   int64  `json:"iid"`
	Title string `json:"title"`
}

// UserRef is a user an item names: the numeric id (what writes such as assignee updates take) and the username.
type UserRef struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
}

func userRefs(us []glUser) []UserRef {
	out := make([]UserRef, 0, len(us))
	for _, u := range us {
		out = append(out, UserRef{ID: u.ID, Username: u.Username})
	}
	return out
}

// Issue is the projection of an issue.
type Issue struct {
	ID        int64     `json:"id"`  // unique on the GitLab host; the item identity
	IID       int64     `json:"iid"` // the number within the project (#iid)
	ProjectID int64     `json:"project_id"`
	Title     string    `json:"title"`
	State     string    `json:"state"` // opened or closed
	Author    string    `json:"author"`
	Labels    []string  `json:"labels"`
	Assignees []UserRef `json:"assignees"`
	Notes     int       `json:"notes"` // user notes (comments), not system notes
	// Confidential issues are visible only to project members with at least the Planner or Reporter role.
	Confidential bool   `json:"confidential,omitempty"`
	Description  string `json:"description,omitempty" kelso:"view=standard"`
	UpdatedAt    string `json:"updated_at,omitempty"`
	URL          string `json:"url,omitempty" kelso:"view=full"`
	CreatedAt    string `json:"created_at,omitempty" kelso:"view=full"`
	ClosedAt     string `json:"closed_at,omitempty" kelso:"view=full"`
	// MovedToID is the id of the issue this one was moved to (it is then closed).
	MovedToID int64 `json:"moved_to_id,omitempty" kelso:"view=full"`
	// DueDate (YYYY-MM-DD) and Milestone are absent when the issue has none.
	DueDate   string     `json:"due_date,omitempty" kelso:"view=standard"`
	Milestone *Milestone `json:"milestone,omitempty" kelso:"view=standard"`
}

func projectIssue(is glIssue) Issue {
	out := Issue{ID: is.ID, IID: is.IID, ProjectID: is.ProjectID, Title: is.Title, State: is.State,
		Author: is.Author.Username, Labels: labelsOrEmpty(is.Labels), Assignees: userRefs(is.Assignees),
		Notes: is.UserNotesCount, Confidential: is.Confidential, Description: deref(is.Description),
		UpdatedAt: is.UpdatedAt, URL: is.WebURL, CreatedAt: is.CreatedAt, ClosedAt: deref(is.ClosedAt)}
	if is.MovedToID != nil {
		out.MovedToID = *is.MovedToID
	}
	out.DueDate = deref(is.DueDate)
	if m := is.Milestone; m != nil {
		out.Milestone = &Milestone{ID: m.ID, IID: m.IID, Title: m.Title}
	}
	return out
}

// IssueSummary is one issue of a list, and the item of an issue event: the description only with fields=full.
type IssueSummary struct {
	ID           int64     `json:"id"`
	IID          int64     `json:"iid"`
	ProjectID    int64     `json:"project_id"`
	Title        string    `json:"title"`
	State        string    `json:"state"`
	Author       string    `json:"author"`
	Labels       []string  `json:"labels"`
	Assignees    []UserRef `json:"assignees"`
	Notes        int       `json:"notes"`
	Confidential bool      `json:"confidential,omitempty"`
	UpdatedAt    string    `json:"updated_at,omitempty" kelso:"view=standard"`
	Description  string    `json:"description,omitempty" kelso:"view=full"`
	URL          string    `json:"url,omitempty" kelso:"view=full"`
}

func summarizeIssue(r glIssue) IssueSummary {
	is := projectIssue(r)
	return IssueSummary{ID: is.ID, IID: is.IID, ProjectID: is.ProjectID, Title: is.Title, State: is.State,
		Author: is.Author, Labels: is.Labels, Assignees: is.Assignees, Notes: is.Notes, Confidential: is.Confidential,
		UpdatedAt: is.UpdatedAt, Description: is.Description, URL: is.URL}
}

// --- gitlab.issue.list ---

// IssueListIn lists issues: a project's, or across projects those the account is involved in.
type IssueListIn struct {
	kit.PageInput
	ListScope
	kit.View
	State  string   `json:"state,omitempty" kelso:"summary" doc:"opened (default), closed or all." jsonschema:"enum=opened|closed|all"`
	Labels []string `json:"labels,omitempty" kelso:"summary" doc:"Only issues with all of these labels (no commas or control characters), at most the connection's max_items." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\x2C\\x00-\\x1f\\x7f]+$"`
	Search string   `json:"search,omitempty" kelso:"summary_safe" doc:"Only issues whose title or description contains this text." jsonschema:"maxLength=200"`
	// OrderBy is created_at (default) or updated_at; issues come newest first.
	OrderBy     string `json:"order_by,omitempty" kelso:"summary" doc:"Sort by created_at (default) or updated_at, newest first." jsonschema:"enum=created_at|updated_at"`
	Involvement string `json:"involvement,omitempty" kelso:"summary" doc:"Only issues the account is involved in: assignee (assigned to it) or author (it opened them). Required without a project." jsonschema:"enum=assignee|author"`
}

// IssueList lists issues, newest first: a project's (project), or across every project the account can see those
// it is involved in (involvement without a project: GitLab's /issues with scope assigned_to_me or created_by_me),
// or a project's filtered by the involvement. A list without a project has no project target, so a policy rule
// that allows by targets.project doesn't allow it; every item names its project for the content scope.
var IssueList = kit.Op[IssueListIn, kit.Page[IssueSummary]]{
	ID: "gitlab.issue.list", Version: 1, Title: "List issues",
	Summary: "List GitLab issues (project {project}, involvement {involvement})",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in IssueListIn) (kit.Page[IssueSummary], error) {
		if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		path, scope, err := in.listScope(ctx, issueKind, in.Involvement, 0)
		if err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		state := in.State
		if state == "" {
			state = "opened"
		}
		opts := append(pageQuery(in.PageInput, 20), scope...)
		opts = append(opts, kit.QueryIf("labels", joinLabels(in.Labels)),
			kit.QueryIf("search", in.Search), kit.QueryIf("order_by", in.OrderBy), kit.Query("sort", "desc"))
		if state != "all" {
			opts = append(opts, kit.Query("state", state))
		}
		raw, next, err := list[glIssue](ctx, ctx.Request("GET", path, opts...))
		if err != nil {
			return kit.Page[IssueSummary]{}, err
		}
		page := kit.Page[IssueSummary]{Items: make([]IssueSummary, 0, len(raw)), Next: next, Complete: true}
		for _, r := range raw {
			if in.Project != 0 && r.ProjectID != in.Project {
				page.Withhold() // defence in depth: the path names the project; withheld if it ever does not
				continue
			}
			page.Items = append(page.Items, summarizeIssue(r))
		}
		return page, nil
	},
}

// --- gitlab.issue.get ---

// ItemIn reads an issue or a merge request.
type ItemIn struct {
	ItemRef
	kit.View
}

// IssueGet reads one issue.
var IssueGet = kit.Op[ItemIn, Issue]{
	ID: "gitlab.issue.get", Version: 1, Title: "Get an issue", Summary: "Read issue #{iid} of GitLab project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in ItemIn) (Issue, error) {
		var is glIssue
		if err := do(ctx, ctx.Request("GET", "/projects/{project}/issues/{iid}", in.path()), &is); err != nil {
			return Issue{}, err
		}
		return projectIssue(is), nil
	},
}

// --- writes on issues (writes.go builds them) ---

// IssueClose closes an issue.
var IssueClose = stateOp(issueKind, "gitlab.issue.close", "Close an issue", "close", projectIssue)

// IssueReopen reopens a closed issue.
var IssueReopen = stateOp(issueKind, "gitlab.issue.reopen", "Reopen an issue", "reopen", projectIssue)

// IssueLabelsUpdate adds and removes labels of an issue.
var IssueLabelsUpdate = labelsOp(issueKind, "gitlab.issue.labels.update", "Change an issue's labels", projectIssue)

// IssueAssigneesUpdate sets the assignees of an issue.
var IssueAssigneesUpdate = assigneesOp(issueKind, "gitlab.issue.assignees.update", "Set an issue's assignees", projectIssue)

// IssueReact awards an emoji to an issue.
var IssueReact = reactOp(issueKind, "gitlab.issue.react", "React to an issue")
