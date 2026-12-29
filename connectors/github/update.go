package github

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// --- github.issue.update ---
//
// The field update of an issue or pull request (09 Field updates): PATCH /repos/{owner}/{name}/issues/{number} with
// the fields that differ from what the issue holds now. GitHub's issues API takes no precondition (no If-Match on
// a write), so the op reads the issue (github.issue.get, a declared read) for the approval statement, which shows
// each field's value then and the value it gets, and again in Run: fields that already have the value are left out
// of the request, and when none differs the update succeeds without a write (a retry of one that went through);
// otherwise if_updated_at, which the input requires and the statement carries, refuses the write when the issue
// changed since it was read. A milestone is shown by its title (github.milestone.get), and labels, assignees and
// the milestone need push access, which github.repo.get reports: GitHub drops them silently without it, so the op
// refuses them instead.

// IssueFields are the fields github.issue.update sets, by GitHub's own names. Each member is optional; null clears
// the fields that can be empty.
type IssueFields struct {
	Title            json.RawMessage `json:"title,omitempty" kelso:"free_text" doc:"The title: a string of 1 to 256 characters. Can't be cleared."`
	Body             json.RawMessage `json:"body,omitempty" kelso:"free_text" doc:"The text (Markdown): a string of at most 65536 characters; null clears it."`
	State            json.RawMessage `json:"state,omitempty" doc:"open or closed. Can't be cleared."`
	StateReason      json.RawMessage `json:"state_reason,omitempty" doc:"Why the state changes, with state: completed, not_planned or duplicate (closing), reopened (reopening). GitHub ignores it without a state change."`
	DuplicateIssueID json.RawMessage `json:"duplicate_issue_id,omitempty" doc:"With state_reason duplicate: the id (not the number) of the issue this one duplicates, from github.issue.get's id."`
	Milestone        json.RawMessage `json:"milestone,omitempty" doc:"The milestone's number in this repository; null removes the milestone."`
	Labels           json.RawMessage `json:"labels,omitempty" kelso:"free_text" doc:"The issue's labels: a list of names (1 to 50 characters, no control characters), at most the connection's max_items. They replace the current labels; null or [] removes them all. GitHub creates a label that doesn't exist yet when the caller may."`
	Assignees        json.RawMessage `json:"assignees,omitempty" doc:"The issue's assignees: a list of logins in lower case, at most 10 (GitHub's limit for one request). They replace the current ones; null or [] unassigns everyone. GitHub ignores logins it can't assign."`
}

// IssueUpdateIn sets fields of an issue or pull request.
type IssueUpdateIn struct {
	IssueRef
	Fields      IssueFields `json:"fields" doc:"The fields to set, by GitHub's names: title, body, state, state_reason, duplicate_issue_id, milestone, labels, assignees. A field left out is left alone; null clears it where it can be empty."`
	IfUpdatedAt string      `json:"if_updated_at" kelso:"summary" doc:"The item's last-update time as you read it (its updated_at), required: the approval statement carries it, and the update is refused with conflict, nothing sent, if the item changed since (unless every field already has its value: then nothing is sent and the update succeeds)." jsonschema:"minLength=1,maxLength=64,format=date-time"`
}

// IssueUpdateResult is what github.issue.update returns: the issue after the update, the fields it sent that now
// have their value ([] when every field already had its value and nothing was sent), and the fields it sent that
// GitHub left as they were (assignees GitHub can't assign, which it ignores).
type IssueUpdateResult struct {
	Issue      Issue    `json:"issue"`
	Changed    []string `json:"changed"`
	NotApplied []string `json:"not_applied,omitempty"`
}

// ghIssuePatch is the PATCH body: only the fields that change (a nil member is left out; a JSON null clears).
type ghIssuePatch map[string]any

// issueUpdatePlan is a checked update: the values to send by field, in GitHub's request shape.
type issueUpdatePlan struct {
	title, body, state, stateReason *string
	clearBody                       bool
	duplicate                       *int64
	milestone                       *int // 0: remove
	setMilestone                    bool
	labels, assignees               []string
	setLabels, setAssignees         bool
}

const (
	maxIssueTitle = 256   // GitHub's title limit
	maxIssueBody  = 65536 // GitHub's body limit
	maxAssignees  = 10    // GitHub's limit of assignees in one request
)

// planIssueUpdate checks the fields beyond the schema and decodes them.
func planIssueUpdate(ctx kit.Ctx, f IssueFields) (issueUpdatePlan, error) {
	var p issueUpdatePlan
	set := false
	str := func(name string, v json.RawMessage, nullable bool, want string, check func(string) bool) (*string, bool, error) {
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
		if !check(s) {
			return nil, false, kit.FieldError(name, want)
		}
		return &s, false, nil
	}
	var err error
	if p.title, _, err = str("title", f.Title, false, "a string of 1 to 256 characters, not blank",
		func(s string) bool { return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= maxIssueTitle }); err != nil {
		return p, err
	}
	if p.body, p.clearBody, err = str("body", f.Body, true, "a string of at most 65536 characters, or null",
		func(s string) bool { return utf8.RuneCountInString(s) <= maxIssueBody }); err != nil {
		return p, err
	}
	if p.state, _, err = str("state", f.State, false, "open or closed",
		func(s string) bool { return s == "open" || s == "closed" }); err != nil {
		return p, err
	}
	if p.stateReason, _, err = str("state_reason", f.StateReason, false, "completed, not_planned, duplicate or reopened",
		func(s string) bool {
			return slices.Contains([]string{"completed", "not_planned", "duplicate", "reopened"}, s)
		}); err != nil {
		return p, err
	}
	switch {
	case p.stateReason != nil && p.state == nil:
		return p, kit.FieldError("state_reason", "only with state")
	case p.stateReason != nil && (*p.stateReason == "reopened") != (*p.state == "open"):
		return p, kit.FieldError("state_reason", "reopened goes with state open; completed, not_planned and duplicate with closed")
	}
	if v := f.DuplicateIssueID; v != nil {
		set = true
		var id int64
		if err := kit.DecodeField("duplicate_issue_id", v, &id, "a positive issue id"); err != nil || id < 1 {
			return p, kit.FieldError("duplicate_issue_id", "a positive issue id")
		}
		if p.stateReason == nil || *p.stateReason != "duplicate" {
			return p, kit.FieldError("duplicate_issue_id", "only with state_reason duplicate")
		}
		p.duplicate = &id
	}
	if v := f.Milestone; v != nil {
		set, p.setMilestone = true, true
		if !kit.IsNull(v) {
			var n int
			if err := kit.DecodeField("milestone", v, &n, "a milestone number, or null"); err != nil || n < 1 {
				return p, kit.FieldError("milestone", "a milestone number, or null")
			}
			p.milestone = &n
		}
	}
	list := func(name string, v json.RawMessage, want string, ok func(string) bool) ([]string, error) {
		set = true
		out := []string{}
		if kit.IsNull(v) {
			return out, nil
		}
		if err := kit.DecodeField(name, v, &out, want); err != nil {
			return nil, err
		}
		for _, s := range out {
			if !ok(s) {
				return nil, kit.FieldError(name, want)
			}
		}
		if out == nil {
			out = []string{}
		}
		return out, nil
	}
	if v := f.Labels; v != nil {
		p.setLabels = true
		if p.labels, err = list("labels", v, "a list of label names of 1 to 50 characters without control characters, or null", labelOK); err != nil {
			return p, err
		}
		if err := checkItems(ctx, "fields.labels", len(p.labels)); err != nil {
			return p, err
		}
	}
	if v := f.Assignees; v != nil {
		p.setAssignees = true
		if p.assignees, err = list("assignees", v, "a list of logins in lower case, or null", validOwner); err != nil {
			return p, err
		}
		if len(p.assignees) > maxAssignees {
			return p, kit.FieldError("assignees", "at most 10 (GitHub's limit for one request)")
		}
	}
	if !set {
		return p, kit.NoFields()
	}
	return p, nil
}

// labelOK is a label name GitHub takes and a preview line can show: 1 to 50 characters, no control characters.
func labelOK(s string) bool {
	return s != "" && utf8.ValidString(s) && utf8.RuneCountInString(s) <= 50 && !strings.ContainsFunc(s, unicode.IsControl)
}

// sameSet reports whether two lists hold the same names, compared without case (GitHub's labels and logins).
func sameSet(a, b []string) bool {
	norm := func(l []string) []string {
		out := make([]string, len(l))
		for i, s := range l {
			out[i] = strings.ToLower(s)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

// changes compares the plan with the issue as read: the preview lines of every field named, and the request body
// of those that differ, with their names in GitHub's order. milestone is the new milestone's title as read (the
// preview's), "" when not read.
func (p issueUpdatePlan) changes(is Issue, milestone string) ([]kit.FieldChange, ghIssuePatch, []string) {
	var lines []kit.FieldChange
	body := ghIssuePatch{}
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
	if p.body != nil || p.clearBody {
		after, value := "(empty)", any(nil)
		if p.body != nil {
			after, value = quoteText(*p.body), *p.body
		}
		next := ""
		if p.body != nil {
			next = *p.body
		}
		add("body", emptyOr(is.Body, quoteText(is.Body)), after, is.Body != next, value)
	}
	if p.state != nil {
		// A state reason changes nothing on its own: it is sent with the state, whenever the state is named.
		differs := is.State != *p.state || (p.stateReason != nil && is.StateReason != *p.stateReason)
		add("state", is.State, *p.state, differs, *p.state)
		if p.stateReason != nil {
			add("state_reason", emptyOr(is.StateReason, is.StateReason), *p.stateReason, differs, *p.stateReason)
		}
		if p.duplicate != nil {
			add("duplicate_issue_id", "(not read)", strconv.FormatInt(*p.duplicate, 10), differs, *p.duplicate)
			lines[len(lines)-1].Known = false
		}
	}
	if p.setMilestone {
		before, now := "(none)", 0
		if is.Milestone != nil {
			before, now = strconv.Itoa(is.Milestone.Number)+" "+quoteText(is.Milestone.Title), is.Milestone.Number
		}
		after, value, want := "(none)", any(nil), 0
		if p.milestone != nil {
			after, value, want = strconv.Itoa(*p.milestone), *p.milestone, *p.milestone
			if milestone != "" {
				after += " " + quoteText(milestone)
			}
		}
		add("milestone", before, after, now != want, value)
	}
	if p.setLabels {
		add("labels", listOr(untrustedList(is.Labels, maxPreviewRef)), listOr(untrustedList(p.labels, maxPreviewRef)),
			!sameSet(is.Labels, p.labels), p.labels)
	}
	if p.setAssignees {
		add("assignees", listOr(logins(is.Assignees)), listOr(logins(p.assignees)), !sameSet(is.Assignees, p.assignees), p.assignees)
	}
	return lines, body, changed
}

// quoteText renders a text for an approval statement whole, Go-quoted so newlines and control characters show as
// escapes: an approver signs the value that is sent, so it is never cut.
func quoteText(s string) string { return untrusted(s, utf8.RuneCountInString(s)) }

func emptyOr(s, rendered string) string {
	if s == "" {
		return "(empty)"
	}
	return rendered
}

func listOr(s string) string {
	if s == "" {
		return "(none)"
	}
	return s
}

// readIssueForUpdate reads the issue as github.issue.get answers it, with every field the update compares.
func readIssueForUpdate(ctx kit.Ctx, ref IssueRef) (Issue, error) {
	var is Issue
	err := kit.ReadOp(ctx, IssueGet.ID, IssueIn{IssueRef: ref, View: kit.View{Fields: kit.FieldsFull}}, &is)
	return is, err
}

// issueUpdateRuleFields are the update's computed targets: the repository's, and the labels and assignees it sets,
// so a rule on targets.labels or targets.assignees holds as it does for github.issue.label.add and .assignee.add.
// Values that don't decode add nothing: the update refuses them before anything is sent.
func issueUpdateRuleFields(in IssueUpdateIn) map[string][]string {
	out := in.writeRuleFields()
	for name, v := range map[string]json.RawMessage{"labels": in.Fields.Labels, "assignees": in.Fields.Assignees} {
		var l []string
		if v != nil && !kit.IsNull(v) && json.Unmarshal(v, &l) == nil && len(l) > 0 {
			out[name] = l
		}
	}
	return out
}

// issueUpdateTargets canonicalise the repository, and the labels and assignees an update sets.
var issueUpdateTargets = writeTargets(kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo,
	"labels": CanonicalLabel, "assignees": CanonicalOwner})

// IssueUpdate sets fields of an issue or pull request: title, body, state (with its reason), milestone, labels and
// assignees. Fields that already have the value are not sent; when none differs nothing is (natural idempotency).
var IssueUpdate = kit.Op[IssueUpdateIn, IssueUpdateResult]{
	ID: "github.issue.update", Version: 1, Title: "Update an issue or pull request",
	Summary:    "Update fields of {owner}/{name}#{number} (if unchanged since {if_updated_at})",
	Targets:    issueUpdateTargets,
	RuleFields: issueUpdateRuleFields,
	Preview: func(ctx kit.Ctx, in IssueUpdateIn) (kit.Preview, error) {
		p, err := planIssueUpdate(ctx, in.Fields)
		if err != nil {
			return kit.Preview{}, err
		}
		is, err := readIssueForUpdate(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		if err := p.checkPush(ctx, in.RepoRef, p.pushFields()); err != nil {
			return kit.Preview{}, err
		}
		title, err := p.checkRefs(ctx, in, is)
		if err != nil {
			return kit.Preview{}, err
		}
		lines, _, _ := p.changes(is, title)
		head := "Update " + in.at() + " " + quoteText(is.Title) + ", as read at its update " + updatedAt(is.UpdatedAt)
		if !kit.SameTime(in.IfUpdatedAt, is.UpdatedAt) {
			head += "; it changed since the caller read it (if_updated_at " + updatedAt(in.IfUpdatedAt) +
				"), so the update will be refused unless every field already has its value"
		}
		pv := kit.FieldsPreview(head, lines)
		pv.RiskNotes = []string{"GitHub notifies the participants and new assignees.", automationNote}
		if p.setLabels || p.setAssignees {
			pv.RiskNotes = append(pv.RiskNotes, "Labels and assignees replace the current ones; a label that doesn't exist yet is created.")
		}
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in IssueUpdateIn) (IssueUpdateResult, error) {
		p, err := planIssueUpdate(ctx, in.Fields)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		is, err := readIssueForUpdate(ctx, in.IssueRef)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		_, body, changed := p.changes(is, "")
		if len(changed) == 0 {
			return IssueUpdateResult{Issue: is, Changed: []string{}}, nil
		}
		if err := kit.CheckUnchanged(in.IfUpdatedAt, is.UpdatedAt); err != nil {
			return IssueUpdateResult{}, err
		}
		var push []string
		for _, name := range changed {
			if slices.Contains(p.pushFields(), name) {
				push = append(push, name)
			}
		}
		if err := p.checkPush(ctx, in.RepoRef, push); err != nil {
			return IssueUpdateResult{}, err
		}
		// The approved write is the one its preview showed: a milestone or assignee the preview refused refuses it
		// here too, nothing sent, rather than reaching GitHub with the other fields.
		if _, err := p.checkRefs(ctx, in, is); err != nil {
			return IssueUpdateResult{}, err
		}
		var raw ghIssue
		if err := do(ctx, request(ctx, "PATCH", "/repos/{owner}/{name}/issues/{number}", in.path(in.Number), kit.JSON(body)), &raw); err != nil {
			return IssueUpdateResult{}, err
		}
		after := projectIssue(raw, in.full())
		// The fields GitHub left as they were (it ignores assignees it can't assign) are reported apart, not as
		// changed.
		_, _, still := p.changes(after, "")
		out := IssueUpdateResult{Issue: after, Changed: []string{}}
		for _, name := range changed {
			if slices.Contains(still, name) {
				out.NotApplied = append(out.NotApplied, name)
			} else {
				out.Changed = append(out.Changed, name)
			}
		}
		return out, nil
	},
}

// checkRefs checks the ids the update names, in its Preview and again in its Run, and returns the new milestone's
// title: a milestone the repository doesn't have is refused naming the field, and so is each new assignee GitHub
// can't assign (it refuses a login that names no user, and leaves out one without access), checked while the
// declared reads last.
func (p issueUpdatePlan) checkRefs(ctx kit.Ctx, in IssueUpdateIn, is Issue) (string, error) {
	title := ""
	if p.milestone != nil {
		var m RepoMilestone
		if err := kit.ReadOp(ctx, MilestoneGet.ID, MilestoneIn{RepoRef: in.RepoRef, Number: *p.milestone}, &m); err != nil {
			return "", kit.UnknownRef(err, "milestone", "the repository has no milestone "+strconv.Itoa(*p.milestone))
		}
		if m.Number != *p.milestone || m.Repo != in.full() {
			return "", kit.ErrUpstreamBody
		}
		title = m.Title
	}
	for _, login := range p.assignees {
		if slices.ContainsFunc(is.Assignees, func(a string) bool { return strings.EqualFold(a, login) }) || !kit.CanRead(ctx, 1) {
			continue
		}
		if err := kit.ReadOp(ctx, AssigneeGet.ID, AssigneeIn{RepoRef: in.RepoRef, Login: login}, nil); err != nil {
			return "", kit.UnknownRef(err, "assignees", login+" can't be assigned in the repository (no such user, or no access to it)")
		}
	}
	return title, nil
}

// pushFields are the fields of the plan that need push access: GitHub drops labels, assignees and the milestone
// silently when the caller lacks it.
func (p issueUpdatePlan) pushFields() []string {
	var out []string
	if p.setMilestone {
		out = append(out, "milestone")
	}
	if p.setLabels {
		out = append(out, "labels")
	}
	if p.setAssignees {
		out = append(out, "assignees")
	}
	return out
}

// checkPush refuses fields that need push access when github.repo.get doesn't report it for the caller (push,
// maintain or admin; a repository answer without the caller's permissions counts as none).
func (p issueUpdatePlan) checkPush(ctx kit.Ctx, repo RepoRef, fields []string) error {
	if len(fields) == 0 {
		return nil
	}
	var r Repo
	if err := kit.ReadOp(ctx, RepoGet.ID, RepoIn{RepoRef: repo, View: kit.View{Fields: kit.FieldsStandard}}, &r); err != nil {
		return err
	}
	switch r.Permission {
	case "push", "maintain", "admin":
		return nil
	}
	return kit.FieldError(fields[0], "needs push access to the repository, which this connection doesn't have: GitHub would drop it silently")
}

// --- github.milestone.get ---

// MilestoneIn names a milestone of a repository by its number.
type MilestoneIn struct {
	RepoRef
	Number int `json:"number" kelso:"summary" doc:"Milestone number (an issue's milestone.number)." jsonschema:"minimum=1,maximum=2147483647"`
}

// RepoMilestone is a milestone of a repository. Title is free text by whoever made the milestone.
type RepoMilestone struct {
	// Repo is "owner/name" as asked.
	Repo   string `json:"repo"`
	Number int    `json:"number"`
	Title  string `json:"title"`
	// State is open or closed; DueOn the due date, absent for none.
	State string `json:"state"`
	DueOn string `json:"due_on,omitempty"`
}

type ghRepoMilestone struct {
	Number int     `json:"number"`
	Title  string  `json:"title"`
	State  string  `json:"state"`
	DueOn  *string `json:"due_on"`
}

// MilestoneGet reads one milestone of a repository: github.issue.update's preview names a milestone by its title.
var MilestoneGet = kit.Op[MilestoneIn, RepoMilestone]{
	ID: "github.milestone.get", Version: 1, Title: "Get a milestone", Summary: "Read milestone {number} of repository {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in MilestoneIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in MilestoneIn) (RepoMilestone, error) {
		var m ghRepoMilestone
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/milestones/{number}", in.path(in.Number)), &m); err != nil {
			return RepoMilestone{}, err
		}
		if m.Number != in.Number {
			return RepoMilestone{}, kit.ErrUpstreamBody
		}
		out := RepoMilestone{Repo: in.full(), Number: m.Number, Title: m.Title, State: m.State}
		if m.DueOn != nil {
			out.DueOn = *m.DueOn
		}
		return out, nil
	},
}

// --- github.assignee.get ---

// AssigneeIn names a login in a repository.
type AssigneeIn struct {
	RepoRef
	Login string `json:"login" kelso:"summary" doc:"Login, in lower case." jsonschema:"minLength=1,maxLength=39,pattern=^[a-z0-9][a-z0-9-]*$"`
}

// Assignee is a login that can be assigned to the repository's issues and pull requests.
type Assignee struct {
	// Repo is "owner/name" as asked.
	Repo  string `json:"repo"`
	Login string `json:"login"`
}

// AssigneeGet checks that a login can be assigned in a repository (GET /repos/{owner}/{name}/assignees/{login}: 204,
// or 404 for a login that can't be, or names no user): github.issue.update's preview refuses an assignee GitHub
// would refuse or drop.
var AssigneeGet = kit.Op[AssigneeIn, Assignee]{
	ID: "github.assignee.get", Version: 1, Title: "Check an assignee", Summary: "Check that {login} can be assigned in repository {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in AssigneeIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in AssigneeIn) (Assignee, error) {
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/assignees/{login}", in.path(in.Login)), nil); err != nil {
			return Assignee{}, err
		}
		return Assignee{Repo: in.full(), Login: in.Login}, nil
	},
}

// updatedAt renders an issue's update time for a preview: a timestamp as it is, anything else quoted.
func updatedAt(s string) string {
	if _, ok := kit.ParseTime(s); ok {
		return s
	}
	return quoteText(s)
}
