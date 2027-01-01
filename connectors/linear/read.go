package linear

import (
	"viakelso.com/kelso/connectors/kit"
)

// --- service shapes ---

type lnRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type lnTeam struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description"`
}

type lnKey struct {
	Key string `json:"key"`
}

type lnState struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Color    string  `json:"color"`
	Position float64 `json:"position"`
	Team     *lnKey  `json:"team"`
}

type lnLabel struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Color string `json:"color"`
	Team  *lnKey `json:"team"`
}

type lnUser struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Active      bool   `json:"active"`
}

type lnIssue struct {
	ID          string  `json:"id"`
	Identifier  string  `json:"identifier"`
	Title       string  `json:"title"`
	Description string  `json:"description"`
	URL         string  `json:"url"`
	Priority    int     `json:"priority"`
	DueDate     string  `json:"dueDate"`
	CreatedAt   string  `json:"createdAt"`
	UpdatedAt   string  `json:"updatedAt"`
	CompletedAt string  `json:"completedAt"`
	CanceledAt  string  `json:"canceledAt"`
	ArchivedAt  string  `json:"archivedAt"`
	Trashed     bool    `json:"trashed"`
	Team        lnKey   `json:"team"`
	State       lnState `json:"state"`
	Assignee    *lnRef  `json:"assignee"`
	Creator     *lnRef  `json:"creator"`
	Labels      struct {
		Nodes    []lnRef `json:"nodes"`
		PageInfo struct {
			HasNextPage bool `json:"hasNextPage"`
		} `json:"pageInfo"`
	} `json:"labels"`
	Parent *lnIssueRef `json:"parent"`
}

// lnIssueRef is another issue as an issue names it: its parent.
type lnIssueRef struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
	Team       lnKey  `json:"team"`
}

type lnComment struct {
	ID        string `json:"id"`
	Body      string `json:"body"`
	URL       string `json:"url"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
	User      *lnRef `json:"user"`
	Issue     struct {
		ID         string `json:"id"`
		Identifier string `json:"identifier"`
		Team       lnKey  `json:"team"`
	} `json:"issue"`
}

// connection is a GraphQL connection of T.
type connection[T any] struct {
	Nodes    []T      `json:"nodes"`
	PageInfo pageInfo `json:"pageInfo"`
}

// --- projections ---

// Person is a Linear user as an issue or comment names them. Name is the person's display name in Linear: pii.
type Person struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

func person(r *lnRef) *Person {
	if r == nil || r.ID == "" {
		return nil
	}
	return &Person{ID: r.ID, Name: r.Name}
}

// Team is the projection of a team. Name and description are free text.
type Team struct {
	ID          string `json:"id"`
	Key         string `json:"key"`
	Name        string `json:"name"`
	Description string `json:"description,omitempty" kelso:"view=standard"`
}

// State is the projection of a workflow state. Type is Linear's fixed category: triage, backlog, unstarted,
// started, completed or canceled; Name is free text.
type State struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Type     string  `json:"type"`
	Color    string  `json:"color,omitempty" kelso:"view=full"`
	Position float64 `json:"position,omitempty" kelso:"view=full"`
}

// Label is the projection of a label. Team is "" for a workspace label.
type Label struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Team  string `json:"team,omitempty" kelso:"view=standard"`
	Color string `json:"color,omitempty" kelso:"view=full"`
}

// LabelRef is a label as an issue carries it.
type LabelRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// User is the projection of a workspace member.
type User struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"display_name,omitempty"`
	Email       string `json:"email,omitempty" kelso:"view=standard"`
	Active      bool   `json:"active"`
}

// IssueState is an issue's workflow state.
type IssueState struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// Issue is the projection of an issue. Title and description are free text by the creator; state and label names
// are free text too. Priority is 0 (none) to 4 (low), 1 being urgent.
type Issue struct {
	ID          string     `json:"id"`
	Identifier  string     `json:"identifier"`
	Team        string     `json:"team"`
	Title       string     `json:"title"`
	State       IssueState `json:"state"`
	Priority    int        `json:"priority"`
	Assignee    *Person    `json:"assignee,omitempty"`
	Description string     `json:"description,omitempty" kelso:"view=standard"`
	Creator     *Person    `json:"creator,omitempty" kelso:"view=standard"`
	Labels      []LabelRef `json:"labels,omitempty" kelso:"view=standard"`
	DueDate     string     `json:"due_date,omitempty" kelso:"view=standard"`
	URL         string     `json:"url,omitempty" kelso:"view=standard"`
	UpdatedAt   string     `json:"updated_at,omitempty"`
	CreatedAt   string     `json:"created_at,omitempty" kelso:"view=full"`
	CompletedAt string     `json:"completed_at,omitempty" kelso:"view=full"`
	CanceledAt  string     `json:"canceled_at,omitempty" kelso:"view=full"`
	ArchivedAt  string     `json:"archived_at,omitempty" kelso:"view=full"`
	Trashed     bool       `json:"trashed,omitempty" kelso:"view=full"`
	// Parent is the issue's parent (sub-issues): its id, identifier and team, which may be another team's. Linear
	// answers no parent for one the account can't see.
	Parent *IssueLink `json:"parent,omitempty"`
	// Truncated: labels past the 50 an issue read asks for (Linear says there are more, not how many).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// IssueLink names another issue: its id, its identifier and its team's key.
type IssueLink struct {
	ID         string `json:"id"`
	Identifier string `json:"identifier"`
	Team       string `json:"team"`
}

func issueLink(r *lnIssueRef) *IssueLink {
	if r == nil || !uuidRE.MatchString(r.ID) || !identifierRE.MatchString(r.Identifier) {
		return nil
	}
	return &IssueLink{ID: r.ID, Identifier: r.Identifier, Team: r.Team.Key}
}

func projectIssue(i lnIssue) Issue {
	out := Issue{ID: i.ID, Identifier: i.Identifier, Team: i.Team.Key, Title: i.Title,
		State:    IssueState{ID: i.State.ID, Name: i.State.Name, Type: i.State.Type},
		Priority: i.Priority, Assignee: person(i.Assignee), Description: i.Description, Creator: person(i.Creator),
		DueDate: i.DueDate, URL: i.URL, UpdatedAt: stamp(i.UpdatedAt), CreatedAt: stamp(i.CreatedAt),
		CompletedAt: stamp(i.CompletedAt), CanceledAt: stamp(i.CanceledAt), ArchivedAt: stamp(i.ArchivedAt),
		Trashed: i.Trashed, Parent: issueLink(i.Parent)}
	for _, l := range i.Labels.Nodes {
		out.Labels = append(out.Labels, LabelRef(l))
	}
	if i.Labels.PageInfo.HasNextPage {
		out.Truncated.CutUnknown("labels")
	}
	return out
}

// Comment is the projection of a comment: its body is free text by its author (user).
type Comment struct {
	ID        string  `json:"id"`
	Issue     string  `json:"issue"`
	Team      string  `json:"team"`
	Body      string  `json:"body"`
	User      *Person `json:"user,omitempty"`
	CreatedAt string  `json:"created_at,omitempty"`
	UpdatedAt string  `json:"updated_at,omitempty"`
	URL       string  `json:"url,omitempty" kelso:"view=standard"`
}

func projectComment(c lnComment) Comment {
	return Comment{ID: c.ID, Issue: c.Issue.Identifier, Team: c.Issue.Team.Key, Body: c.Body, User: person(c.User),
		CreatedAt: stamp(c.CreatedAt), UpdatedAt: stamp(c.UpdatedAt), URL: c.URL}
}

// --- inputs shared by ops ---

// TeamIn names a team by its key.
type TeamIn struct {
	Team string `json:"team" kelso:"summary,target" doc:"Team key in upper case (ENG), as linear.team.list returns it." jsonschema:"minLength=1,maxLength=16,pattern=^[A-Z][A-Z0-9]*$"`
}

// IssueRef names an issue by its identifier.
type IssueRef struct {
	Issue string `json:"issue" kelso:"summary,target" doc:"Issue identifier in upper case: the team key, a dash and the number (ENG-123)." jsonschema:"minLength=3,maxLength=26,pattern=^[A-Z][A-Z0-9]*-[1-9][0-9]*$"`
}

// --- linear.team.list ---

// TeamListIn lists teams.
type TeamListIn struct {
	kit.PageInput
	kit.View
}

// TeamList lists the teams the credential can see.
var TeamList = kit.Op[TeamListIn, kit.Page[Team]]{
	ID: "linear.team.list", Version: 1, Title: "List teams", Summary: "List Linear teams of {connection}",
	Run: func(ctx kit.Ctx, in TeamListIn) (kit.Page[Team], error) {
		var raw struct {
			Teams connection[lnTeam] `json:"teams"`
		}
		if err := gql(ctx, docTeams, pageVars(in.PageInput, 50, 100, map[string]any{}), &raw); err != nil {
			return kit.Page[Team]{}, err
		}
		page := kit.Page[Team]{Items: make([]Team, 0, len(raw.Teams.Nodes)), Complete: true}
		for _, t := range raw.Teams.Nodes {
			page.Items = append(page.Items, Team(t))
		}
		page.Next = raw.Teams.PageInfo.rest(&page.PageState)
		return page, nil
	},
}

// --- linear.state.list ---

// StateListIn lists a team's workflow states.
type StateListIn struct {
	kit.PageInput
	TeamIn
	kit.View
}

// StatePage is a page of one team's workflow states; Team scopes the page for data rules.
type StatePage struct {
	Team  string  `json:"team"`
	Items []State `json:"items"`
	Next  string  `json:"next,omitempty"`
	kit.PageState
}

// StateList lists a team's workflow states: the states linear.issue.state.update moves an issue to.
var StateList = kit.Op[StateListIn, StatePage]{
	ID: "linear.state.list", Version: 1, Title: "List a team's workflow states",
	Summary: "List workflow states of Linear team {team}",
	Targets: teamTargets,
	Run: func(ctx kit.Ctx, in StateListIn) (StatePage, error) {
		var raw struct {
			States connection[lnState] `json:"workflowStates"`
		}
		if err := gql(ctx, docStates, pageVars(in.PageInput, 50, 100, map[string]any{"team": in.Team}), &raw); err != nil {
			return StatePage{}, err
		}
		page := StatePage{Team: in.Team, Items: make([]State, 0, len(raw.States.Nodes)), Complete: true}
		for _, s := range raw.States.Nodes {
			if s.Team != nil && s.Team.Key != in.Team {
				page.Withhold() // Linear filtered by key; a state of another team is never passed on
				continue
			}
			page.Items = append(page.Items, State{ID: s.ID, Name: s.Name, Type: s.Type, Color: s.Color, Position: s.Position})
		}
		page.Next = raw.States.PageInfo.rest(&page.PageState)
		return page, nil
	},
}

// --- linear.label.list ---

// LabelPage is a page of the labels a team's issues can carry; Team scopes the page.
type LabelPage struct {
	Team  string  `json:"team"`
	Items []Label `json:"items"`
	Next  string  `json:"next,omitempty"`
	kit.PageState
}

// LabelList lists a team's labels and the workspace's labels (those with no team).
var LabelList = kit.Op[StateListIn, LabelPage]{
	ID: "linear.label.list", Version: 1, Title: "List a team's labels",
	Summary: "List labels of Linear team {team}",
	Targets: teamTargets,
	Run: func(ctx kit.Ctx, in StateListIn) (LabelPage, error) {
		var raw struct {
			Labels connection[lnLabel] `json:"issueLabels"`
		}
		if err := gql(ctx, docLabels, pageVars(in.PageInput, 50, 100, map[string]any{"team": in.Team}), &raw); err != nil {
			return LabelPage{}, err
		}
		page := LabelPage{Team: in.Team, Items: make([]Label, 0, len(raw.Labels.Nodes)), Complete: true}
		for _, l := range raw.Labels.Nodes {
			lb := Label{ID: l.ID, Name: l.Name, Color: l.Color}
			if l.Team != nil {
				if l.Team.Key != in.Team {
					page.Withhold() // a label of another team is never passed on
					continue
				}
				lb.Team = l.Team.Key
			}
			page.Items = append(page.Items, lb)
		}
		page.Next = raw.Labels.PageInfo.rest(&page.PageState)
		return page, nil
	},
}

// --- linear.user.list ---

// UserList lists the workspace's members: the ids linear.issue.assignee.update takes.
var UserList = kit.Op[TeamListIn, kit.Page[User]]{
	ID: "linear.user.list", Version: 1, Title: "List workspace members", Summary: "List Linear users of {connection}",
	Run: func(ctx kit.Ctx, in TeamListIn) (kit.Page[User], error) {
		var raw struct {
			Users connection[lnUser] `json:"users"`
		}
		if err := gql(ctx, docUsers, pageVars(in.PageInput, 50, 100, map[string]any{}), &raw); err != nil {
			return kit.Page[User]{}, err
		}
		page := kit.Page[User]{Items: make([]User, 0, len(raw.Users.Nodes)), Complete: true}
		for _, u := range raw.Users.Nodes {
			page.Items = append(page.Items, User(u))
		}
		page.Next = raw.Users.PageInfo.rest(&page.PageState)
		return page, nil
	},
}

// --- linear.issue.list ---

// IssueListIn lists a team's issues.
type IssueListIn struct {
	kit.PageInput
	TeamIn
	States   []string `json:"states,omitempty" kelso:"summary" doc:"Only issues in states of these types: triage, backlog, unstarted, started, completed, canceled." jsonschema:"enum=triage|backlog|unstarted|started|completed|canceled,minItems=1,maxItems=6"`
	Assignee string   `json:"assignee,omitempty" kelso:"summary" doc:"Only issues assigned to this user id (linear.user.list)." jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$,maxLength=36"`
	Label    string   `json:"label,omitempty" kelso:"summary" doc:"Only issues with this label id (linear.label.list)." jsonschema:"pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$,maxLength=36"`
	kit.View
}

// IssuePage is a page of one team's issues; Team scopes the page for data rules.
type IssuePage struct {
	Team  string  `json:"team"`
	Items []Issue `json:"items"`
	Next  string  `json:"next,omitempty"`
	kit.PageState
}

// IssueList lists a team's issues, most recently updated first, without archived ones.
var IssueList = kit.Op[IssueListIn, IssuePage]{
	ID: "linear.issue.list", Version: 1, Title: "List a team's issues", Summary: "List issues of Linear team {team}",
	Targets: teamTargets,
	Run: func(ctx kit.Ctx, in IssueListIn) (IssuePage, error) {
		filter := map[string]any{"team": map[string]any{"key": map[string]any{"eq": in.Team}}}
		if len(in.States) > 0 {
			filter["state"] = map[string]any{"type": map[string]any{"in": in.States}}
		}
		if in.Assignee != "" {
			filter["assignee"] = map[string]any{"id": map[string]any{"eq": in.Assignee}}
		}
		if in.Label != "" {
			filter["labels"] = map[string]any{"some": map[string]any{"id": map[string]any{"eq": in.Label}}}
		}
		var raw struct {
			Issues connection[lnIssue] `json:"issues"`
		}
		if err := gql(ctx, docIssues, pageVars(in.PageInput, 25, 100, map[string]any{"filter": filter}), &raw); err != nil {
			return IssuePage{}, err
		}
		page := IssuePage{Team: in.Team, Items: make([]Issue, 0, len(raw.Issues.Nodes)), Complete: true}
		for _, i := range raw.Issues.Nodes {
			if i.Team.Key != in.Team {
				page.Withhold() // Linear filtered by team; an issue of another team is never passed on
				continue
			}
			page.Items = append(page.Items, projectIssue(i))
		}
		page.Next = raw.Issues.PageInfo.rest(&page.PageState)
		return page, nil
	},
}

// --- linear.issue.get ---

// IssueGetIn reads one issue.
type IssueGetIn struct {
	IssueRef
	kit.View
}

// IssueGet reads one issue by its identifier. An identifier whose team key is no longer the issue's is not_found.
var IssueGet = kit.Op[IssueGetIn, Issue]{
	ID: "linear.issue.get", Version: 1, Title: "Get an issue", Summary: "Read Linear issue {issue}",
	Targets:    issueTargets,
	RuleFields: func(in IssueGetIn) map[string][]string { return issueRuleFields(in.Issue) },
	Run: func(ctx kit.Ctx, in IssueGetIn) (Issue, error) {
		var raw struct {
			Issue *lnIssue `json:"issue"`
		}
		if err := gql(ctx, docIssue, map[string]any{"id": in.Issue}, &raw); err != nil {
			return Issue{}, err
		}
		if raw.Issue == nil {
			return Issue{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
		}
		if raw.Issue.Team.Key != teamOf(in.Issue) {
			return Issue{}, moved
		}
		return projectIssue(*raw.Issue), nil
	},
}

// --- linear.issue.children.list ---

// maxChildPage is Linear's largest page: first is "Between 1 and 250" (the GraphQL schema's connection arguments).
// The attachment list (links.go) pages by it too.
const maxChildPage = 250

// IssueChildrenIn lists an issue's sub-issues.
type IssueChildrenIn struct {
	kit.PageInput
	IssueRef
	kit.View
}

// Progress counts an issue's sub-issues: all of them, the closed ones (a state of type completed or canceled), and
// the share closed in percent, rounded down.
type Progress struct {
	Total            int `json:"total"`
	Completed        int `json:"completed"`
	PercentCompleted int `json:"percent_completed"`
}

// ChildPage is a page of one issue's sub-issues. Issue and Team name the parent (Team scopes the page for data
// rules); a sub-issue of another team is withheld (omitted counts it). Progress is set when the page holds every
// sub-issue: the first page, with no next and nothing withheld.
type ChildPage struct {
	Issue string  `json:"issue"`
	Team  string  `json:"team"`
	Items []Issue `json:"items"`
	Next  string  `json:"next,omitempty"`
	kit.PageState
	Progress *Progress `json:"progress,omitempty" doc:"Counts of the sub-issues when this page holds them all: total, completed (completed or canceled) and percent_completed."`
}

// IssueChildren lists an issue's direct sub-issues (Linear's children), in Linear's order, without description and
// labels (linear.issue.get reads one whole). An identifier whose team key is no longer the issue's is not_found.
var IssueChildren = kit.Op[IssueChildrenIn, ChildPage]{
	ID: "linear.issue.children.list", Version: 1, Title: "List an issue's sub-issues",
	Summary:    "List sub-issues of Linear issue {issue}",
	Targets:    issueTargets,
	RuleFields: func(in IssueChildrenIn) map[string][]string { return issueRuleFields(in.Issue) },
	Run: func(ctx kit.Ctx, in IssueChildrenIn) (ChildPage, error) {
		var raw struct {
			Issue *struct {
				Team     lnKey               `json:"team"`
				Children connection[lnIssue] `json:"children"`
			} `json:"issue"`
		}
		if err := gql(ctx, docIssueChildren, pageVars(in.PageInput, 50, maxChildPage, map[string]any{"id": in.Issue}), &raw); err != nil {
			return ChildPage{}, err
		}
		if raw.Issue == nil {
			return ChildPage{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
		}
		team := teamOf(in.Issue)
		if raw.Issue.Team.Key != team {
			return ChildPage{}, moved
		}
		page := ChildPage{Issue: in.Issue, Team: team, Items: make([]Issue, 0, len(raw.Issue.Children.Nodes)), Complete: true}
		for _, c := range raw.Issue.Children.Nodes {
			if c.Team.Key != team {
				page.Withhold()
				continue // a sub-issue of another team is never passed on
			}
			child := projectIssue(c)
			child.Description, child.Labels = "", nil // not asked for (childFields), and not in the op's field maps
			page.Items = append(page.Items, child)
		}
		page.Next = raw.Issue.Children.PageInfo.rest(&page.PageState)
		if page.Complete && in.Cursor == "" {
			p := Progress{Total: len(page.Items)}
			for _, c := range page.Items {
				if c.State.Type == "completed" || c.State.Type == "canceled" {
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

// --- linear.comment.list ---

// CommentListIn lists the comments on one issue, or on a team's issues.
type CommentListIn struct {
	kit.PageInput
	Issue string `json:"issue,omitempty" kelso:"summary,target" doc:"Comments on this issue (identifier in upper case, ENG-123). Give issue or team." jsonschema:"maxLength=26,pattern=^[A-Z][A-Z0-9]*-[1-9][0-9]*$"`
	Team  string `json:"team,omitempty" kelso:"summary,target" doc:"Comments on this team's issues, newest first (team key in upper case). Give issue or team." jsonschema:"maxLength=16,pattern=^[A-Z][A-Z0-9]*$"`
	kit.View
}

// CommentList lists the comments on an issue, or on a team's issues. Both lists have Linear's one comment order,
// createdAt newest first (the default order, which TeamComments also names); the comment watch relies on the same
// order (the comment watch's poll: last/before).
var CommentList = kit.Op[CommentListIn, kit.Page[Comment]]{
	ID: "linear.comment.list", Version: 1, Title: "List comments",
	Summary:    "List Linear comments (issue {issue}, team {team})",
	Targets:    issueTargets,
	RuleFields: func(in CommentListIn) map[string][]string { return issueRuleFields(in.Issue) },
	Run: func(ctx kit.Ctx, in CommentListIn) (kit.Page[Comment], error) {
		if (in.Issue == "") == (in.Team == "") {
			return kit.Page[Comment]{}, invalidInput("give exactly one of issue and team")
		}
		var conn connection[lnComment]
		team := in.Team
		if in.Issue != "" {
			var raw struct {
				Issue *struct {
					Team     lnKey                 `json:"team"`
					Comments connection[lnComment] `json:"comments"`
				} `json:"issue"`
			}
			if err := gql(ctx, docIssueComments, pageVars(in.PageInput, 50, 100, map[string]any{"id": in.Issue}), &raw); err != nil {
				return kit.Page[Comment]{}, err
			}
			if raw.Issue == nil {
				return kit.Page[Comment]{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
			}
			team = teamOf(in.Issue)
			if raw.Issue.Team.Key != team {
				return kit.Page[Comment]{}, moved
			}
			conn = raw.Issue.Comments
		} else {
			var raw struct {
				Comments connection[lnComment] `json:"comments"`
			}
			if err := gql(ctx, docTeamComments, pageVars(in.PageInput, 50, 100, map[string]any{"team": in.Team}), &raw); err != nil {
				return kit.Page[Comment]{}, err
			}
			conn = raw.Comments
		}
		page := kit.Page[Comment]{Items: make([]Comment, 0, len(conn.Nodes)), Complete: true}
		for _, c := range conn.Nodes {
			if c.Issue.Team.Key != team {
				page.Withhold() // a comment of another team is never passed on
				continue
			}
			page.Items = append(page.Items, projectComment(c))
		}
		page.Next = conn.PageInfo.rest(&page.PageState)
		return page, nil
	},
}

// --- linear.comment.get ---

// CommentGetIn reads one comment of an issue.
type CommentGetIn struct {
	IssueRef
	Comment string `json:"comment" kelso:"summary,target" doc:"Comment id (its UUID) on the issue." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	kit.View
}

// CommentGet reads one comment by its id. A comment that is not on the named issue (or whose issue's team key is no
// longer the identifier's) is not_found, so a read scoped to the issue's team can't reach another team's comment.
// The reaction's check reads it (a declared read of linear.reaction.create).
var CommentGet = kit.Op[CommentGetIn, Comment]{
	ID: "linear.comment.get", Version: 1, Title: "Get a comment", Summary: "Read comment {comment} on Linear issue {issue}",
	Targets:    targets("comment"),
	RuleFields: func(in CommentGetIn) map[string][]string { return issueRuleFields(in.Issue) },
	Run: func(ctx kit.Ctx, in CommentGetIn) (Comment, error) {
		var raw struct {
			Comment *lnComment `json:"comment"`
		}
		if err := gql(ctx, docComment, map[string]any{"id": in.Comment}, &raw); err != nil {
			return Comment{}, err
		}
		if raw.Comment == nil || raw.Comment.ID != in.Comment {
			return Comment{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
		}
		if raw.Comment.Issue.Team.Key != teamOf(in.Issue) || raw.Comment.Issue.Identifier != in.Issue {
			return Comment{}, &kit.Error{Class: kit.ErrNotFound, Message: "the comment is not on the issue"}
		}
		return projectComment(*raw.Comment), nil
	},
}
