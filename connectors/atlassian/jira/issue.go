package jira

import (
	"errors"

	"viakelso.com/kelso/connectors/kit"
)

// --- atlassian.jira.issue.search ---

// IssueSearchIn searches issues: of one project, of the account's involvement, by a filter, or a combination.
type IssueSearchIn struct {
	kit.PageInput
	Project     string `json:"project,omitempty" kelso:"summary,target" doc:"Project id (numeric, as atlassian.jira.project.list returns it; not the key). Without it the search spans every project the account can browse." jsonschema:"minLength=1,maxLength=18,pattern=^[1-9][0-9]*$"`
	Involvement string `json:"involvement,omitempty" kelso:"summary" doc:"Only issues the account is involved in: assignee, reporter, watcher, or mentioned (a comment mentions the account; Jira Cloud only)." jsonschema:"enum=assignee|reporter|watcher|mentioned"`
	kit.View
	JQL   string `json:"jql,omitempty" kelso:"summary_trim=80,summary_safe" doc:"A JQL filter, e.g. status = \"In Progress\" AND labels = board. Fields: assignee, comment, created, creator, description, due, environment, issuetype, labels, priority, reporter, resolution, resolutiondate, resolved, sprint, status, statusCategory, summary, text, type, updated, watcher; functions: currentUser, date functions, membersOf, the sprint functions. No project, no ORDER BY; quote values other than letters, digits, - _ :." jsonschema:"maxLength=2000"`
	Order string `json:"order,omitempty" kelso:"summary" doc:"updated_desc (default), updated_asc, created_desc or created_asc." jsonschema:"enum=updated_desc|updated_asc|created_desc|created_asc"`
}

// Fixed refusals of a search.
var (
	errSearchUnbounded = invalid("name a project, an involvement or a jql filter")
	errMentionedDC     = invalid("involvement mentioned needs Jira Cloud: Data Center has no search for mentions")
)

// jSearchPage is a search answer: Cloud's /search/jql (nextPageToken, isLast) or Data Center's /search (startAt,
// total).
type jSearchPage struct {
	Issues        []jIssue `json:"issues"`
	NextPageToken string   `json:"nextPageToken"`
	IsLast        *bool    `json:"isLast"`
	StartAt       int      `json:"startAt"`
	Total         int      `json:"total"`
}

// IssueSearch searches issues with an optional project, an optional involvement of the account and an optional JQL
// filter (at least one of the three), most recently updated first by default. The JQL Jira receives is
// "[project = <id> AND] [<involvement fragment> AND] [(<filter>)] ORDER BY …": the involvement is one of four fixed
// fragments (InvolvementJQL), and the filter is what CheckJQL parsed and rendered (an allow-list of fields and
// functions, none naming another issue, filter or project). With a project, an issue Jira answers outside it is
// dropped, so the op never returns another project's issue nor answers questions about one. Without a project the
// search spans every project the account can browse: a policy rule on targets.project doesn't allow it (a missing
// target counts as every value), and each item carries its project for the content scope. Jira's 400 is reported
// as fixed text: its message can name issues, projects or filters the filter mentioned. With fields=full the
// descriptions are returned; a page of 100 long descriptions can exceed the connector's 4 MiB response cap, so a
// full search should ask for fewer items.
var IssueSearch = kit.Op[IssueSearchIn, kit.Page[IssueSummary]]{
	ID: "atlassian.jira.issue.search", Version: 1, Title: "Search issues",
	Summary: `Search Jira issues (project {project}, involvement {involvement}): "{jql|trim:80}"`,
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in IssueSearchIn) (kit.Page[IssueSummary], error) {
		filter, msg, ok := CheckJQL(in.JQL)
		if !ok {
			return kit.Page[IssueSummary]{}, invalid(msg)
		}
		cloud := Cloud(ctx.Connection())
		if in.Involvement == InvolvementMentioned && !cloud {
			return kit.Page[IssueSummary]{}, errMentionedDC
		}
		jql := buildJQL(in.Project, in.Involvement, filter, in.Order)
		if jql == "" {
			return kit.Page[IssueSummary]{}, errSearchUnbounded
		}
		limit := kit.Limit(in.Limit, 50, 100)
		opts := []kit.RequestOption{kit.Query("jql", jql), kit.Query("fields", issueFields), kit.Query("maxResults", limit)}
		start := 0
		if cloud {
			opts = append(opts, kit.QueryIf("nextPageToken", in.Cursor))
		} else {
			var err error
			if start, err = startAt(in.Cursor); err != nil {
				return kit.Page[IssueSummary]{}, err
			}
			opts = append(opts, kit.Query("startAt", start))
		}
		path := "/search"
		if cloud {
			path = "/search/jql"
		}
		var raw jSearchPage
		if err := do(ctx, request(ctx, "GET", path, opts...), &raw); err != nil {
			return kit.Page[IssueSummary]{}, searchError(err)
		}
		host := ctx.Connection().Config["host"]
		page := kit.Page[IssueSummary]{Items: make([]IssueSummary, 0, len(raw.Issues)), Complete: true}
		for _, is := range raw.Issues {
			if in.Project != "" && is.Fields.Project.ID != in.Project {
				page.Withhold() // defence in depth: the JQL already names the project; withheld if it ever does not
				continue
			}
			page.Items = append(page.Items, summarise(projectIssue(is, host)))
		}
		if cloud {
			if raw.IsLast == nil || !*raw.IsLast {
				page.Next = raw.NextPageToken
			}
		} else {
			page.Next = nextStart(start, len(raw.Issues), raw.Total, nil)
		}
		return page, nil
	},
}

// msgJQLRefused is the fixed text of Jira's 400 to a search.
const msgJQLRefused = "Jira refused the JQL filter (an unknown value, user, status or function argument, or a syntax Jira doesn't accept)"

// searchError replaces the message of Jira's 400 to a search with fixed text.
func searchError(err error) error {
	var se *kit.Error
	if errors.As(err, &se) && se.Status == 400 {
		out := *se
		out.Message = msgJQLRefused
		return &out
	}
	return err
}

// --- atlassian.jira.issue.get ---

// IssueGetIn reads an issue.
type IssueGetIn struct {
	IssueRef
	kit.View
}

// IssueGet reads one issue; an issue outside the named project is not_found.
var IssueGet = kit.Op[IssueGetIn, Issue]{
	ID: "atlassian.jira.issue.get", Version: 1, Title: "Get an issue", Summary: "Read Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Run: func(ctx kit.Ctx, in IssueGetIn) (Issue, error) {
		var is jIssue
		err := do(ctx, request(ctx, "GET", "/issue/{issue}", kit.Path(in.Issue), kit.Query("fields", issueFields)), &is)
		if err != nil {
			return Issue{}, err
		}
		if is.ID != in.Issue || is.Fields.Project.ID != in.Project {
			return Issue{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgOtherProject}
		}
		return projectIssue(is, ctx.Connection().Config["host"]), nil
	},
}

// --- atlassian.jira.issue.children.list ---

// IssueChildrenIn lists an issue's child issues in its project.
type IssueChildrenIn struct {
	kit.PageInput
	IssueRef
	kit.View
}

// Progress counts an issue's child issues: all of them, the done ones (status category done), and the share done in
// percent, rounded down.
type Progress struct {
	Total            int `json:"total"`
	Completed        int `json:"completed"`
	PercentCompleted int `json:"percent_completed"`
}

// ChildPage is a page of one issue's child issues in its project. Progress is set when the page holds them all (the
// first page, with no next and nothing withheld). An issue Jira answers that the JQL excludes (another project's,
// or another parent's) is withheld and counted in omitted, so the page is not complete and carries no progress.
type ChildPage struct {
	Items []IssueSummary `json:"items"`
	Next  string         `json:"next,omitempty"`
	kit.PageState
	Progress *Progress `json:"progress,omitempty" doc:"Counts of the child issues when this page holds them all: total, completed (status category done) and percent_completed."`
}

// errChildrenIDs refuses a project or issue that isn't a canonical numeric id, before any JQL is built.
var errChildrenIDs = invalid("project and issue are numeric ids")

// IssueChildren lists the named project's issues whose parent is the named issue (JQL parent = <id>), oldest first:
// a subtask's issue lists its subtasks, and on Jira Cloud an epic (or a level above) lists its child issues. The
// search is confined to the project as atlassian.jira.issue.search's is: children in another project are not listed, and the
// parent itself may be in another project (Cloud lets an epic hold other projects' issues), which the op doesn't read
// (each child names it in parent). A parent id with no children in the project, or of no issue, lists nothing.
// Data Center's epic children (Epic Link) are not children here.
var IssueChildren = kit.Op[IssueChildrenIn, ChildPage]{
	ID: "atlassian.jira.issue.children.list", Version: 1, Title: "List an issue's child issues",
	Summary: "List child issues of Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Run: func(ctx kit.Ctx, in IssueChildrenIn) (ChildPage, error) {
		// The JQL is built from the two ids alone. The input schema already holds them to digits; the check here keeps
		// the JQL safe even for a caller that skipped the schema.
		if p, err := canonicalID(in.Project); err != nil || p != in.Project {
			return ChildPage{}, errChildrenIDs
		}
		if i, err := canonicalID(in.Issue); err != nil || i != in.Issue {
			return ChildPage{}, errChildrenIDs
		}
		cloud := Cloud(ctx.Connection())
		jql := "project = " + in.Project + " AND parent = " + in.Issue + " ORDER BY created ASC"
		opts := []kit.RequestOption{kit.Query("jql", jql), kit.Query("fields", issueFields),
			kit.Query("maxResults", kit.Limit(in.Limit, 50, 100))}
		start := 0
		path := "/search"
		if cloud {
			path = "/search/jql"
			opts = append(opts, kit.QueryIf("nextPageToken", in.Cursor))
		} else {
			var err error
			if start, err = startAt(in.Cursor); err != nil {
				return ChildPage{}, err
			}
			opts = append(opts, kit.Query("startAt", start))
		}
		var raw jSearchPage
		if err := do(ctx, request(ctx, "GET", path, opts...), &raw); err != nil {
			return ChildPage{}, searchError(err)
		}
		host := ctx.Connection().Config["host"]
		page := ChildPage{Items: make([]IssueSummary, 0, len(raw.Issues)), Complete: true}
		for _, is := range raw.Issues {
			if is.Fields.Project.ID != in.Project || is.Fields.Parent == nil || is.Fields.Parent.ID != in.Issue {
				// defence in depth: the JQL already names the project and the parent. Counted, so the page
				// neither claims to be complete nor counts progress without it.
				page.Withhold()
				continue
			}
			page.Items = append(page.Items, summarise(projectIssue(is, host)))
		}
		if cloud {
			if raw.IsLast == nil || !*raw.IsLast {
				page.Next = raw.NextPageToken
			}
		} else {
			page.Next = nextStart(start, len(raw.Issues), raw.Total, nil)
		}
		if page.Next != "" {
			page.Complete = false
		}
		if page.Complete && in.Cursor == "" {
			p := Progress{Total: len(page.Items)}
			for _, c := range page.Items {
				if c.StatusCategory == "done" {
					p.Completed++
				}
			}
			if p.Total > 0 {
				p.PercentCompleted = p.Completed * 100 / p.Total
			}
			page.Progress = &p
		}
		return page, nil
	},
}

// --- atlassian.jira.issue.comment.list ---

// IssueCommentListIn lists an issue's comments.
type IssueCommentListIn struct {
	kit.PageInput
	IssueRef
	kit.View
}

// CommentPage is a page of an issue's comments.
type CommentPage struct {
	ProjectID string    `json:"project_id"`
	IssueID   string    `json:"issue_id"`
	Items     []Comment `json:"items"`
	Next      string    `json:"next,omitempty"`
	kit.PageState
}

// IssueCommentList lists an issue's comments, oldest first, after the project check. Restricted comments the
// account can see are included and say who they are restricted to.
var IssueCommentList = kit.Op[IssueCommentListIn, CommentPage]{
	ID: "atlassian.jira.issue.comment.list", Version: 1, Title: "List comments on an issue",
	Summary: "List comments on Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Run: func(ctx kit.Ctx, in IssueCommentListIn) (CommentPage, error) {
		start, err := startAt(in.Cursor)
		if err != nil {
			return CommentPage{}, err
		}
		if _, err := checkIssue(ctx, in.IssueRef); err != nil {
			return CommentPage{}, err
		}
		var raw jCommentPage
		err = do(ctx, request(ctx, "GET", "/issue/{issue}/comment", kit.Path(in.Issue), kit.Query("startAt", start),
			kit.Query("maxResults", kit.Limit(in.Limit, 50, 100)), kit.Query("orderBy", "created")), &raw)
		if err != nil {
			return CommentPage{}, err
		}
		page := CommentPage{ProjectID: in.Project, IssueID: in.Issue, Items: make([]Comment, 0, len(raw.Comments)), Complete: true}
		for _, c := range raw.Comments {
			page.Items = append(page.Items, projectComment(c))
		}
		page.Next = nextStart(start, len(raw.Comments), raw.Total, nil)
		return page, nil
	},
}

// --- atlassian.jira.issue.transition.list ---

// IssueTransitionListIn lists an issue's transitions.
type IssueTransitionListIn struct {
	IssueRef
}

// Transition is one status change an issue allows now.
type Transition struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// To is the status the transition leads to; ToCategory its category (done closes the issue).
	To         string `json:"to"`
	ToCategory string `json:"to_category"`
}

// Transitions is an issue's current status and the transitions it allows.
type Transitions struct {
	ProjectID      string       `json:"project_id"`
	IssueID        string       `json:"issue_id"`
	Status         string       `json:"status"`
	StatusCategory string       `json:"status_category"`
	Transitions    []Transition `json:"transitions"`
}

type jTransition struct {
	ID   string  `json:"id"`
	Name string  `json:"name"`
	To   jStatus `json:"to"`
}

type jTransitions struct {
	Transitions []jTransition `json:"transitions"`
}

func listTransitions(ctx kit.Ctx, issue string) ([]Transition, error) {
	var raw jTransitions
	if err := do(ctx, request(ctx, "GET", "/issue/{issue}/transitions", kit.Path(issue)), &raw); err != nil {
		return nil, err
	}
	out := make([]Transition, 0, len(raw.Transitions))
	for _, t := range raw.Transitions {
		out = append(out, Transition{ID: t.ID, Name: t.Name, To: t.To.Name, ToCategory: t.To.StatusCategory.Key})
	}
	return out, nil
}

// IssueTransitionList lists the transitions an issue allows now (they depend on its workflow and status), after
// the project check. atlassian.jira.issue.transition takes a transition's id and the status it leads to.
var IssueTransitionList = kit.Op[IssueTransitionListIn, Transitions]{
	ID: "atlassian.jira.issue.transition.list", Version: 1, Title: "List an issue's transitions",
	Summary: "List transitions of Jira issue {issue} in project {project}",
	Targets: issueTargets,
	Run: func(ctx kit.Ctx, in IssueTransitionListIn) (Transitions, error) {
		h, err := checkIssue(ctx, in.IssueRef)
		if err != nil {
			return Transitions{}, err
		}
		ts, err := listTransitions(ctx, in.Issue)
		if err != nil {
			return Transitions{}, err
		}
		return Transitions{ProjectID: in.Project, IssueID: in.Issue, Status: h.Fields.Status.Name,
			StatusCategory: h.Fields.Status.StatusCategory.Key, Transitions: ts}, nil
	},
}
