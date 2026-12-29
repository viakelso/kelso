package gitlab

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// --- gitlab.issue.create ---
//
// Opening an issue (09 Issue creation): one POST /projects/{project}/issues, bound exactly by the approval (wire
// single). The statement names the project by its path (gitlab.project.get) and the assignees by username
// (gitlab.project.member.list, which also refuses a user who isn't a member: GitLab drops such an assignee without
// an error); both are declared reads. GitLab runs quick actions in a new issue's description as it does in a note,
// so a line that could be one is refused.

// IssueCreateIn is a new issue.
type IssueCreateIn struct {
	ProjectRef
	Title       string   `json:"title" kelso:"summary_trim=60,free_text" doc:"Issue title." jsonschema:"minLength=1,maxLength=255"`
	Description string   `json:"description,omitempty" kelso:"free_text" doc:"Issue text (Markdown). A line that starts with / is refused, as in a note: GitLab would run it as a quick action." jsonschema:"maxLength=1048576"`
	Labels      []string `json:"labels,omitempty" kelso:"free_text" doc:"Labels to set (no commas or control characters), at most the connection's max_items. A label the project doesn't have is created." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\x2C\\x00-\\x1f\\x7f]+$"`
	AssigneeIDs []int64  `json:"assignee_ids,omitempty" doc:"Numeric user ids to assign, members of the project (gitlab.project.member.list), at most the connection's max_items; GitLab notifies them. GitLab Free assigns only the first." jsonschema:"minimum=1,maximum=9007199254740991"`
}

type glIssueCreate struct {
	Title       string  `json:"title"`
	Description string  `json:"description,omitempty"`
	Labels      string  `json:"labels,omitempty"`
	AssigneeIDs []int64 `json:"assignee_ids,omitempty"`
}

// check refuses what the schema can't say, before anything is read or sent.
func (in IssueCreateIn) check(ctx kit.Ctx) error {
	if strings.TrimSpace(in.Title) == "" {
		return invalid("input.title: not blank")
	}
	if utf8.RuneCountInString(in.Title) > maxIssueTitle {
		return invalid("input.title: at most 255 characters")
	}
	if HasQuickActionLine(in.Description) {
		return invalid("input.description: a line starts with \"/\", which GitLab runs as a quick action; put other text before the slash")
	}
	if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
		return err
	}
	for _, l := range in.Labels {
		if !printableLabel(l) {
			return invalid("a label name has a control, separator or formatting character")
		}
	}
	return checkItems(ctx, "assignee_ids", len(in.AssigneeIDs))
}

// assignees reads the usernames of the assignees, refusing one who isn't a member of the project.
func (in IssueCreateIn) assignees(ctx kit.Ctx) (map[int64]string, error) {
	users, missing, err := memberNames(ctx, in.ProjectRef, in.AssigneeIDs)
	if err != nil {
		return nil, err
	}
	if missing != 0 {
		return nil, invalid("input.assignee_ids: user " + strconv.FormatInt(missing, 10) + " isn't a member of the project")
	}
	return users, nil
}

// membersPerRead is GitLab's largest page: one member read names at most this many users.
const membersPerRead = 100

// memberNames reads the usernames of a project's members by id (gitlab.project.member.list, a declared read; none
// for no ids). missing is the first id that isn't a member's, 0 when all are.
func memberNames(ctx kit.Ctx, ref ProjectRef, ids []int64) (users map[int64]string, missing int64, err error) {
	users = map[int64]string{}
	for part := range slices.Chunk(ids, membersPerRead) {
		var page kit.Page[Member]
		in := MemberListIn{ProjectRef: ref, Users: part, PageInput: kit.PageInput{Limit: len(part)}}
		if err := kit.ReadOp(ctx, MemberList.ID, in, &page); err != nil {
			return nil, 0, err
		}
		for _, m := range page.Items {
			users[m.ID] = m.Username
		}
	}
	for _, id := range ids {
		if _, ok := users[id]; !ok {
			return users, id, nil
		}
	}
	return users, 0, nil
}

// IssueCreate opens an issue. It is at most once.
var IssueCreate = kit.Op[IssueCreateIn, Issue]{
	ID: "gitlab.issue.create", Version: 1, Title: "Open an issue",
	Summary: `Open an issue in GitLab project {project}: "{title|trim:60}"`,
	Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in IssueCreateIn) (kit.Preview, error) {
		if err := in.check(ctx); err != nil {
			return kit.Preview{}, err
		}
		var project Project
		if err := kit.ReadOp(ctx, ProjectGet.ID, ProjectIn{ProjectRef: in.ProjectRef, View: kit.View{Fields: kit.FieldsMinimal}}, &project); err != nil {
			return kit.Preview{}, err
		}
		users, err := in.assignees(ctx)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Change("", strings.TrimSpace(in.Title+"\n\n"+in.Description))
		p.Text = "New issue in project " + strconv.FormatInt(in.Project, 10) + " " + quoteText(project.Path)
		if len(in.Labels) > 0 {
			p.Text += "\nLabels: " + quoteLabels(in.Labels)
		}
		if len(in.AssigneeIDs) > 0 {
			p.Text += "\nAssignees: " + idsOr(in.AssigneeIDs, users)
		}
		p.RiskNotes = []string{"Visible to everyone who can see the project's issues; GitLab notifies its watchers and the assignees."}
		if len(in.Labels) > 0 {
			p.RiskNotes = append(p.RiskNotes, "A label the project doesn't have yet is created.")
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueCreateIn) (Issue, error) {
		if err := in.check(ctx); err != nil {
			return Issue{}, err
		}
		// The approved write is the one its preview showed: an assignee it refused refuses it here too, nothing sent.
		if _, err := in.assignees(ctx); err != nil {
			return Issue{}, err
		}
		body := glIssueCreate{Title: in.Title, Description: in.Description, Labels: joinLabels(in.Labels), AssigneeIDs: in.AssigneeIDs}
		var is glIssue
		if err := do(ctx, ctx.Request("POST", "/projects/{project}/issues", in.path(), kit.JSON(body)), &is); err != nil {
			return Issue{}, err
		}
		if is.ID <= 0 || is.IID <= 0 {
			return Issue{}, kit.ErrUpstreamBody // a 2xx without the issue
		}
		return projectIssue(is), nil
	},
}
