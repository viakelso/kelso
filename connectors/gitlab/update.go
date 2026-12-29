package gitlab

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// --- gitlab.issue.update ---
//
// The field update of an issue (09 Field updates): PUT /projects/{project}/issues/{iid} with the fields that differ
// from what the issue holds now, by the API's own parameter names. GitLab's issues API takes no precondition on a
// write, so the op reads the issue (gitlab.issue.get, a declared read) for the approval statement, which shows each
// field's value then and the value it gets, and again in Run: fields that already have the value are left out of the
// request, and when none differs the update succeeds without a write (a retry of one that went through); otherwise
// if_updated_at, which the input requires and the statement carries, refuses the write when the issue changed since
// it was read. The statement names assignees by username (gitlab.project.member.list, which also refuses a user who
// isn't a member) and the milestone by its title (gitlab.milestone.get: a milestone of the project). Confidentiality
// is not a field of this update: it changes who can read the issue, which an approval of field values doesn't weigh
// (09 Field updates). GitLab's edit-issue API documents no lock_version (it has one for merge requests), so there is
// no precondition on the write itself.

// IssueFields are the fields gitlab.issue.update sets, by GitLab's parameter names. Each member is optional; null
// clears the fields that can be empty.
type IssueFields struct {
	Title       json.RawMessage `json:"title,omitempty" kelso:"free_text" doc:"The title: a string of 1 to 255 characters. Can't be cleared."`
	Description json.RawMessage `json:"description,omitempty" kelso:"free_text" doc:"The description (Markdown): a string of at most 1048576 characters; null clears it. A line that starts with / is refused, as in a note: GitLab would run it as a quick action."`
	DueDate     json.RawMessage `json:"due_date,omitempty" doc:"The due date, YYYY-MM-DD; null removes it."`
	Labels      json.RawMessage `json:"labels,omitempty" kelso:"free_text" doc:"The issue's labels: a list of names (no commas or control characters), at most the connection's max_items. They replace the current labels; null or [] removes them all. A label the project doesn't have is created."`
	AssigneeIDs json.RawMessage `json:"assignee_ids,omitempty" doc:"The issue's assignees: a list of numeric user ids, at most the connection's max_items. They replace the current ones; null or [] unassigns everyone."`
	StateEvent  json.RawMessage `json:"state_event,omitempty" doc:"close or reopen. Can't be cleared."`
	MilestoneID json.RawMessage `json:"milestone_id,omitempty" doc:"The global id of one of the project's milestones (an issue read's milestone.id, gitlab.milestone.get); null removes the milestone. A group milestone is not set by this op."`
}

// IssueUpdateIn sets fields of an issue.
type IssueUpdateIn struct {
	ItemRef
	Fields      IssueFields `json:"fields" doc:"The fields to set, by GitLab's names: title, description, due_date, labels, assignee_ids, state_event, milestone_id. A field left out is left alone; null clears it where it can be empty. Confidentiality is not set here: it changes who can read the issue."`
	IfUpdatedAt string      `json:"if_updated_at" kelso:"summary" doc:"The item's last-update time as you read it (its updated_at), required: the approval statement carries it, and the update is refused with conflict, nothing sent, if the item changed since (unless every field already has its value: then nothing is sent and the update succeeds)." jsonschema:"minLength=1,maxLength=64,format=date-time"`
}

// IssueUpdateResult is what gitlab.issue.update returns: the issue after the update and the fields it sent ([]
// when every field already had its value and nothing was sent).
type IssueUpdateResult struct {
	Issue   Issue    `json:"issue"`
	Changed []string `json:"changed"`
}

// GitLab's bounds on an issue's text.
const (
	maxIssueTitle       = 255
	maxIssueDescription = 1048576
)

// issueUpdatePlan is a checked update.
type issueUpdatePlan struct {
	title, description, dueDate, stateEvent *string
	setDescription, setDueDate              bool
	labels                                  []string
	assignees                               []int64
	setLabels, setAssignees                 bool
	milestone                               *int64 // nil with setMilestone: remove
	setMilestone                            bool
}

// planIssueUpdate checks the fields beyond the schema and decodes them.
func planIssueUpdate(ctx kit.Ctx, f IssueFields) (issueUpdatePlan, error) {
	var p issueUpdatePlan
	set := false
	str := func(name string, v json.RawMessage, nullable bool, want string, ok func(string) bool) (*string, bool, error) {
		if v == nil {
			return nil, false, nil
		}
		set = true
		if kit.IsNull(v) {
			if !nullable {
				return nil, false, kit.FieldError(name, "can't be cleared")
			}
			return nil, true, nil
		}
		var s string
		if err := kit.DecodeField(name, v, &s, want); err != nil {
			return nil, false, err
		}
		if !ok(s) {
			return nil, false, kit.FieldError(name, want)
		}
		return &s, true, nil
	}
	var err error
	if p.title, _, err = str("title", f.Title, false, "a string of 1 to 255 characters, not blank",
		func(s string) bool { return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= maxIssueTitle }); err != nil {
		return p, err
	}
	if p.description, p.setDescription, err = str("description", f.Description, true, "a string of at most 1048576 characters, or null",
		func(s string) bool { return utf8.RuneCountInString(s) <= maxIssueDescription }); err != nil {
		return p, err
	}
	if p.description != nil && HasQuickActionLine(*p.description) {
		return p, kit.FieldError("description", "a line starts with \"/\", which GitLab runs as a quick action; put other text before the slash")
	}
	if p.dueDate, p.setDueDate, err = str("due_date", f.DueDate, true, "a date YYYY-MM-DD, or null", isDate); err != nil {
		return p, err
	}
	if p.stateEvent, _, err = str("state_event", f.StateEvent, false, "close or reopen",
		func(s string) bool { return s == "close" || s == "reopen" }); err != nil {
		return p, err
	}
	if v := f.Labels; v != nil {
		set, p.setLabels, p.labels = true, true, []string{}
		if !kit.IsNull(v) {
			if err := kit.DecodeField("labels", v, &p.labels, "a list of label names, or null"); err != nil {
				return p, err
			}
		}
		for _, l := range p.labels {
			if !printableLabel(l) || strings.Contains(l, ",") || utf8.RuneCountInString(l) > 255 {
				return p, kit.FieldError("labels", "label names of 1 to 255 printable characters without commas")
			}
		}
		if err := checkItems(ctx, "fields.labels", len(p.labels)); err != nil {
			return p, err
		}
		p.labels = sortedUnique(p.labels)
	}
	if v := f.AssigneeIDs; v != nil {
		set, p.setAssignees, p.assignees = true, true, []int64{}
		if !kit.IsNull(v) {
			if err := kit.DecodeField("assignee_ids", v, &p.assignees, "a list of user ids, or null"); err != nil {
				return p, err
			}
		}
		for _, id := range p.assignees {
			if id < 1 {
				return p, kit.FieldError("assignee_ids", "user ids are positive")
			}
		}
		if err := checkItems(ctx, "fields.assignee_ids", len(p.assignees)); err != nil {
			return p, err
		}
		if p.assignees == nil {
			p.assignees = []int64{}
		}
	}
	if v := f.MilestoneID; v != nil {
		set, p.setMilestone = true, true
		if !kit.IsNull(v) {
			var id int64
			if err := kit.DecodeField("milestone_id", v, &id, "a milestone id, or null"); err != nil || id < 1 {
				return p, kit.FieldError("milestone_id", "a milestone id, or null")
			}
			p.milestone = &id
		}
	}
	if !set {
		return p, kit.NoFields()
	}
	return p, nil
}

func isDate(s string) bool {
	_, err := time.Parse(time.DateOnly, s)
	return err == nil
}

func sortedUnique(l []string) []string {
	out := slices.Clone(l)
	slices.Sort(out)
	return slices.Compact(out)
}

// names are what the preview's reads say about the ids an update sets: the assignees' usernames by id and the new
// milestone's title. Run compares ids only and passes none.
type names struct {
	users     map[int64]string
	milestone string
}

// changes compares the plan with the issue as read: the preview lines of every field named, and the request body
// of those that differ, with their names.
func (p issueUpdatePlan) changes(is Issue, n names) ([]kit.FieldChange, map[string]any, []string) {
	var lines []kit.FieldChange
	body := map[string]any{}
	var changed []string
	add := func(name, before, after string, differs bool, value any) {
		lines = append(lines, kit.FieldChange{Name: name, Before: before, After: after, Known: true})
		if differs {
			body[name] = value
			changed = append(changed, name)
		}
	}
	if p.title != nil {
		add("title", quoteText(is.Title), quoteText(*p.title), is.Title != *p.title, *p.title)
	}
	if p.setDescription {
		next := ""
		if p.description != nil {
			next = *p.description
		}
		add("description", textOr(is.Description), textOr(next), is.Description != next, next)
	}
	if p.setDueDate {
		next, value := "", any(nil)
		if p.dueDate != nil {
			next, value = *p.dueDate, *p.dueDate
		}
		add("due_date", plainOr(is.DueDate), plainOr(next), is.DueDate != next, value)
	}
	if p.setLabels {
		add("labels", labelsOr(is.Labels), labelsOr(p.labels), !slices.Equal(sortedUnique(is.Labels), p.labels), joinLabels(p.labels))
	}
	if p.setAssignees {
		var now []int64
		for _, a := range is.Assignees {
			now = append(now, a.ID)
		}
		add("assignee_ids", usersOr(is.Assignees), idsOr(p.assignees, n.users), !sameIDs(now, p.assignees), p.assignees)
	}
	if p.stateEvent != nil {
		want := map[string]string{"close": "closed", "reopen": "opened"}[*p.stateEvent]
		add("state_event", is.State, *p.stateEvent+" (state "+want+")", is.State != want, *p.stateEvent)
	}
	if p.setMilestone {
		before, now := "(none)", int64(0)
		if m := is.Milestone; m != nil {
			before, now = strconv.FormatInt(m.ID, 10)+" "+quoteText(m.Title), m.ID
		}
		after, want := "(none)", int64(0)
		if p.milestone != nil {
			after, want = strconv.FormatInt(*p.milestone, 10), *p.milestone
			if n.milestone != "" {
				after += " " + quoteText(n.milestone)
			}
		}
		// GitLab removes the milestone for milestone_id 0 (its documented "unassign").
		add("milestone_id", before, after, now != want, want)
	}
	return lines, body, changed
}

// quoteText renders a text whole, Go-quoted so newlines and control characters show as escapes: an approver signs
// the value that is sent, so it is never cut.
func quoteText(s string) string { return strconv.Quote(strings.ToValidUTF8(s, "�")) }

func textOr(s string) string {
	if s == "" {
		return "(empty)"
	}
	return quoteText(s)
}

func plainOr(s string) string {
	if s == "" {
		return "(none)"
	}
	if isDate(s) {
		return s
	}
	return quoteText(s)
}

func labelsOr(l []string) string {
	if len(l) == 0 {
		return "(none)"
	}
	return quoteLabels(l)
}

func usersOr(us []UserRef) string {
	if len(us) == 0 {
		return "(none)"
	}
	out := make([]string, len(us))
	for i, u := range us {
		out[i] = strconv.FormatInt(u.ID, 10) + " " + quoteText(u.Username)
	}
	return strings.Join(out, ", ")
}

// idsOr renders user ids, each with its username when the preview read it.
func idsOr(ids []int64, users map[int64]string) string {
	if len(ids) == 0 {
		return "(none)"
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = strconv.FormatInt(id, 10)
		if u, ok := users[id]; ok {
			out[i] += " " + quoteText(u)
		}
	}
	return strings.Join(out, ", ")
}

func sameIDs(a, b []int64) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(slices.Compact(a), slices.Compact(b))
}

// readIssueForUpdate reads the issue as gitlab.issue.get answers it, with every field the update compares.
func readIssueForUpdate(ctx kit.Ctx, ref ItemRef) (Issue, error) {
	var is Issue
	err := kit.ReadOp(ctx, IssueGet.ID, ItemIn{ItemRef: ref, View: kit.View{Fields: kit.FieldsFull}}, &is)
	return is, err
}

// resolveNames reads what the preview names the ids by: the assignees as project members (one read; a user who
// isn't a member is refused) and the milestone as one of the project's.
func (p issueUpdatePlan) resolveNames(ctx kit.Ctx, ref ProjectRef) (names, error) {
	var n names
	if len(p.assignees) > 0 {
		users, missing, err := memberNames(ctx, ref, p.assignees)
		if err != nil {
			return n, err
		}
		if missing != 0 {
			return n, kit.FieldError("assignee_ids", "user "+strconv.FormatInt(missing, 10)+" isn't a member of the project")
		}
		n.users = users
	}
	if p.milestone != nil {
		var m ProjectMilestone
		// A milestone the project doesn't have is refused naming the field.
		if err := kit.ReadOp(ctx, MilestoneGet.ID, MilestoneIn{ProjectRef: ref, Milestone: *p.milestone}, &m); err != nil {
			return n, kit.UnknownRef(err, "milestone_id", "the project has no milestone with id "+strconv.FormatInt(*p.milestone, 10))
		}
		n.milestone = m.Title
	}
	return n, nil
}

// IssueUpdate sets fields of an issue: title, description, due date, labels, assignees, state and milestone. Fields
// that already have the value are not sent; when none differs nothing is (natural idempotency).
var IssueUpdate = kit.Op[IssueUpdateIn, IssueUpdateResult]{
	ID: "gitlab.issue.update", Version: 1, Title: "Update an issue",
	Summary: "Update fields of " + issueKind.summary() + " (if unchanged since {if_updated_at})",
	Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in IssueUpdateIn) (kit.Preview, error) {
		p, err := planIssueUpdate(ctx, in.Fields)
		if err != nil {
			return kit.Preview{}, err
		}
		is, err := readIssueForUpdate(ctx, in.ItemRef)
		if err != nil {
			return kit.Preview{}, err
		}
		n, err := p.resolveNames(ctx, in.ProjectRef)
		if err != nil {
			return kit.Preview{}, err
		}
		lines, _, _ := p.changes(is, n)
		head := "Update " + issueKind.name(in.ItemRef) + " " + quoteText(is.Title) + ", as read at its update " + plainTime(is.UpdatedAt)
		if !kit.SameTime(in.IfUpdatedAt, is.UpdatedAt) {
			head += "; it changed since the caller read it (if_updated_at " + plainTime(in.IfUpdatedAt) +
				"), so the update will be refused unless every field already has its value"
		}
		pv := kit.FieldsPreview(head, lines)
		pv.RiskNotes = []string{"GitLab notifies the issue's participants and new assignees."}
		if p.setLabels || p.setAssignees {
			pv.RiskNotes = append(pv.RiskNotes, "Labels and assignees replace the current ones; a label the project doesn't have is created.")
		}
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in IssueUpdateIn) (IssueUpdateResult, error) {
		p, err := planIssueUpdate(ctx, in.Fields)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		is, err := readIssueForUpdate(ctx, in.ItemRef)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		_, body, changed := p.changes(is, names{})
		if len(changed) == 0 {
			return IssueUpdateResult{Issue: is, Changed: []string{}}, nil
		}
		if err := kit.CheckUnchanged(in.IfUpdatedAt, is.UpdatedAt); err != nil {
			return IssueUpdateResult{}, err
		}
		// The approved write is the one its preview showed: an assignee or milestone the preview refused refuses it
		// here too, nothing sent.
		if _, err := p.resolveNames(ctx, in.ProjectRef); err != nil {
			return IssueUpdateResult{}, err
		}
		out, err := put(ctx, issueKind, in.ItemRef, body, projectIssue)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		return IssueUpdateResult{Issue: out, Changed: changed}, nil
	},
}

// --- gitlab.milestone.get ---

// MilestoneIn names a milestone of a project by its global id.
type MilestoneIn struct {
	ProjectRef
	Milestone int64 `json:"milestone" kelso:"summary" doc:"The milestone's global id (an issue read's milestone.id), not its per-project iid." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// ProjectMilestone is a milestone of a project. Title is free text by whoever made the milestone.
type ProjectMilestone struct {
	ID        int64  `json:"id"`
	IID       int64  `json:"iid"`
	ProjectID int64  `json:"project_id"`
	Title     string `json:"title"`
	// State is active or closed; DueDate YYYY-MM-DD, absent for none.
	State   string `json:"state"`
	DueDate string `json:"due_date,omitempty"`
}

type glProjectMilestone struct {
	ID        int64   `json:"id"`
	IID       int64   `json:"iid"`
	ProjectID int64   `json:"project_id"`
	Title     string  `json:"title"`
	State     string  `json:"state"`
	DueDate   *string `json:"due_date"`
}

// MilestoneGet reads one milestone of a project (GET /projects/{project}/milestones/{milestone}): gitlab.issue.update's
// preview names the milestone it sets by its title. A milestone of another project is not_found.
var MilestoneGet = kit.Op[MilestoneIn, ProjectMilestone]{
	ID: "gitlab.milestone.get", Version: 1, Title: "Get a milestone",
	Summary: "Read milestone {milestone} of GitLab project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in MilestoneIn) (ProjectMilestone, error) {
		var m glProjectMilestone
		if err := do(ctx, ctx.Request("GET", "/projects/{project}/milestones/{milestone}", in.path(in.Milestone)), &m); err != nil {
			return ProjectMilestone{}, err
		}
		if m.ID != in.Milestone || m.ProjectID != in.Project {
			return ProjectMilestone{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "404 Milestone Not Found"}
		}
		return ProjectMilestone{ID: m.ID, IID: m.IID, ProjectID: m.ProjectID, Title: m.Title, State: m.State, DueDate: deref(m.DueDate)}, nil
	},
}

// --- gitlab.project.member.list ---

// MemberListIn lists a project's members, inherited ones included.
type MemberListIn struct {
	kit.PageInput
	ProjectRef
	Users []int64 `json:"users,omitempty" kelso:"summary" doc:"Only these user ids (GitLab's user_ids), at most the connection's max_items." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// Member is a member of a project: the user and GitLab's access level (10 guest, 15 planner, 20 reporter, 30
// developer, 40 maintainer, 50 owner).
type Member struct {
	ID int64 `json:"id"`
	// ProjectID is the project listed.
	ProjectID   int64  `json:"project_id"`
	Username    string `json:"username"`
	Name        string `json:"name,omitempty"`
	State       string `json:"state,omitempty"`
	AccessLevel int    `json:"access_level"`
}

type glMember struct {
	glUser
	AccessLevel int `json:"access_level"`
}

// MemberList lists a project's members with those inherited from its groups (GET /projects/{project}/members/all),
// optionally only some users: gitlab.issue.update's preview names the assignees it sets and refuses a user who isn't
// a member.
var MemberList = kit.Op[MemberListIn, kit.Page[Member]]{
	ID: "gitlab.project.member.list", Version: 1, Title: "List a project's members",
	Summary: "List members of GitLab project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in MemberListIn) (kit.Page[Member], error) {
		if err := checkItems(ctx, "users", len(in.Users)); err != nil {
			return kit.Page[Member]{}, err
		}
		opts := append(pageQuery(in.PageInput, 20), in.path())
		for _, id := range in.Users {
			opts = append(opts, kit.Query("user_ids[]", strconv.FormatInt(id, 10)))
		}
		raw, next, err := list[glMember](ctx, ctx.Request("GET", "/projects/{project}/members/all", opts...))
		if err != nil {
			return kit.Page[Member]{}, err
		}
		page := kit.Page[Member]{Items: make([]Member, 0, len(raw)), Next: next, Complete: true}
		for _, m := range raw {
			if len(in.Users) > 0 && !slices.Contains(in.Users, m.ID) {
				page.Withhold() // not asked for: GitLab filtered by user_ids
				continue
			}
			page.Items = append(page.Items, Member{ID: m.ID, ProjectID: in.Project, Username: m.Username, Name: m.Name, State: m.State, AccessLevel: m.AccessLevel})
		}
		return page, nil
	},
}

// plainTime renders a timestamp as it is, anything else quoted.
func plainTime(s string) string {
	if _, ok := kit.ParseTime(s); ok {
		return s
	}
	return quoteText(s)
}
