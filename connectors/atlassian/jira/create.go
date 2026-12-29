package jira

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// --- atlassian.jira.issue.create ---
//
// Creating an issue (09 Issue creation): one POST /issue, bound exactly by the approval (wire single). The project
// and the issue type are named by id (names and keys change); the project read (atlassian.jira.project.get, a
// declared read) names both for the statement and refuses a type the project doesn't have, and the assignee is
// looked up as for a field update (atlassian.jira.user.lookup). A sub-task type is refused: it needs a parent issue,
// which this op doesn't take. A project that requires more fields than these answers Jira's 400.

// IssueCreateIn is a new issue.
type IssueCreateIn struct {
	ProjectRef
	IssueType   string   `json:"issue_type" kelso:"target" doc:"Issue type id, one of the project's issue_types (atlassian.jira.project.get) that is not a sub-task type." jsonschema:"minLength=1,maxLength=18,pattern=^[1-9][0-9]*$"`
	Summary     string   `json:"summary" kelso:"summary_trim=60,free_text" doc:"The issue's title (Jira's summary field): one line." jsonschema:"minLength=1,maxLength=255"`
	Description string   `json:"description,omitempty" kelso:"free_text" doc:"Issue text in Jira wiki markup, on both deployments (Cloud converts it to its document format): [~accountid:…] or [~username] mentions notify that user, and !https://…! embeds an external image every viewer's browser fetches." jsonschema:"maxLength=32767"`
	Labels      []string `json:"labels,omitempty" kelso:"free_text" doc:"Labels to set (no spaces), at most the connection's max_items." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\s]+$"`
	Assignee    string   `json:"assignee,omitempty" kelso:"target" doc:"The user to assign: an accountId on Jira Cloud, a user name on Data Center (User.id in outputs); Jira notifies them. Left out, the project's default applies." jsonschema:"minLength=1,maxLength=128,pattern=^[A-Za-z0-9@._:+][A-Za-z0-9@._:+-]*$"`
}

// Created is a created issue: Jira answers its id and key only.
type Created struct {
	ProjectID string `json:"project_id"`
	IssueID   string `json:"issue_id"`
	Key       string `json:"key"`
	URL       string `json:"url"`
}

// createRefs are what an issue's creation reads: the project, the issue type and the assignee (nil for none).
type createRefs struct {
	project  Project
	typ      IssueType
	assignee *User
}

// resolve checks the input beyond the schema and reads what it names, refusing an issue type the project doesn't
// have and an unknown user. The preview and Run both do, so the approved write is the one its preview showed.
func (in IssueCreateIn) resolve(ctx kit.Ctx) (createRefs, error) {
	var r createRefs
	if strings.TrimSpace(in.Summary) == "" || strings.ContainsFunc(in.Summary, unicode.IsControl) {
		return r, invalid("input.summary: one line, not blank")
	}
	if err := kit.CheckCount(ctx.Connection(), cfgMaxItems, defaultMaxItems, "labels", len(in.Labels)); err != nil {
		return r, err
	}
	if err := kit.ReadOp(ctx, ProjectGet.ID, ProjectGetIn{ProjectRef: in.ProjectRef}, &r.project); err != nil {
		return r, err
	}
	i := slices.IndexFunc(r.project.IssueTypes, func(t IssueType) bool { return t.ID == in.IssueType })
	if i < 0 {
		return r, invalid("input.issue_type: not one of the project's issue types (atlassian.jira.project.get)")
	}
	if r.typ = r.project.IssueTypes[i]; r.typ.Subtask {
		return r, invalid("input.issue_type: a sub-task type needs a parent issue, which this op doesn't take")
	}
	if in.Assignee != "" {
		var u User
		if err := kit.ReadOp(ctx, UserLookup.ID, UserLookupIn{User: in.Assignee}, &u); err != nil {
			var se *kit.Error
			var ce *kit.CallError
			if errors.As(err, &se) && se.Class == kit.ErrNotFound || errors.As(err, &ce) && ce.Code == problem.NotFound {
				return r, invalid("input.assignee: no user with that id (atlassian.jira.user.lookup)")
			}
			return r, err
		}
		r.assignee = &u
	}
	return r, nil
}

// IssueCreate creates an issue. It is at most once.
var IssueCreate = kit.Op[IssueCreateIn, Created]{
	ID: "atlassian.jira.issue.create", Version: 1, Title: "Create an issue",
	Summary: `Create a Jira issue in project {project}: "{summary|trim:60}"`,
	Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in IssueCreateIn) (kit.Preview, error) {
		r, err := in.resolve(ctx)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Change("", strings.TrimSpace(in.Summary+"\n\n"+in.Description))
		p.Text = "New issue in project " + key(r.project.Key) + " " + untrusted(r.project.Name, maxPreviewName) + " (" + in.Project +
			")\nType: " + untrusted(r.typ.Name, maxPreviewName) + " (" + in.IssueType + ")"
		if len(in.Labels) > 0 {
			quoted := make([]string, len(in.Labels))
			for i, l := range in.Labels {
				quoted[i] = strconv.Quote(l)
			}
			p.Text += "\nLabels: " + strings.Join(quoted, ", ")
		}
		if r.assignee != nil {
			p.Text += "\nAssignee: " + userName(r.assignee)
		}
		p.RiskNotes = []string{
			"Visible to everyone who can browse the project (on a service desk project, customers may too); Jira notifies the assignee and whoever the project's notification scheme names.",
		}
		if in.Description != "" {
			p.RiskNotes = append(p.RiskNotes, "The description is wiki markup: [~…] mentions notify those users, and !https://…! images are fetched from that site by every viewer's browser.")
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueCreateIn) (Created, error) {
		if _, err := in.resolve(ctx); err != nil {
			return Created{}, err
		}
		fields := map[string]any{
			"project":   map[string]string{"id": in.Project},
			"issuetype": map[string]string{"id": in.IssueType},
			"summary":   in.Summary,
		}
		if in.Description != "" {
			fields["description"] = in.Description
		}
		if len(in.Labels) > 0 {
			fields["labels"] = in.Labels
		}
		if in.Assignee != "" {
			fields["assignee"] = map[string]string{userKinds(Cloud(ctx.Connection()))[0]: in.Assignee}
		}
		var is struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		}
		if err := do(ctx, request(ctx, "POST", "/issue", kit.JSON(map[string]any{"fields": fields})), &is); err != nil {
			return Created{}, err
		}
		if id, err := canonicalID(is.ID); err != nil || id != is.ID || !keyRE.MatchString(is.Key) {
			return Created{}, kit.ErrUpstreamBody // a 2xx without the issue
		}
		return Created{ProjectID: in.Project, IssueID: is.ID, Key: is.Key, URL: browseURL(ctx.Connection().Config["host"], is.Key)}, nil
	},
}
