package jira

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// Every write reads the issue first (readIssue): the project check, and the state a natural-idempotent write
// compares with. Its manifest entry is therefore wire: multi, and approvals bind its arguments (bind), not one
// request. Every preview reads the issue too (the same project check, so no approval card is built for an issue
// outside the project) and names it for a person: its key and summary beside the ids the approval binds.
//
// These reads are declared reads of atlassian.jira.issue.get (and atlassian.jira.issue.transition.list for a transition), never the
// write's own requests (09 Declared reads): a preview may read service content only that way (the gateway screens
// it as the read op's output and refuses a plain request, target_unresolved), and an approved write's only request
// of its own is the write (06 Approval statement, "Declared reads are not the approved request"), so a lookup can't
// use the approval's grant.

// Preview text bounds, in characters.
const (
	maxPreviewSummary = 80
	maxPreviewName    = 64
)

// keyRE is the shape of a project or issue key; anything else is quoted in a preview.
var keyRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}(-[0-9]{1,18})?$`)

// untrusted renders service text for a preview: valid UTF-8, at most maxChars characters, quoted with Go escapes
// so newlines and control characters can't forge preview lines.
func untrusted(s string, maxChars int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	if utf8.RuneCountInString(s) > maxChars {
		s = string([]rune(s)[:maxChars]) + "…"
	}
	return strconv.Quote(s)
}

// key renders a key as it is when it has a key's shape, quoted otherwise.
func key(s string) string {
	if keyRE.MatchString(s) {
		return s
	}
	return untrusted(s, maxPreviewName)
}

// readIssue reads an issue with a declared read of atlassian.jira.issue.get, whose own project check refuses an issue outside
// ref's project (not_found); the answer is checked again here.
func readIssue(ctx kit.Ctx, ref IssueRef) (Issue, error) {
	return readIssueView(ctx, ref, kit.FieldsMinimal)
}

// readIssueView is readIssue with the issue's projection at fields (FieldsStandard adds the reporter).
func readIssueView(ctx kit.Ctx, ref IssueRef, fields kit.Fields) (Issue, error) {
	var is Issue
	if err := kit.ReadOp(ctx, IssueGet.ID, IssueGetIn{IssueRef: ref, View: kit.View{Fields: fields}}, &is); err != nil {
		return Issue{}, err
	}
	if is.ID != ref.Issue || is.ProjectID != ref.Project {
		return Issue{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: msgOtherProject}
	}
	return is, nil
}

// describeIssue reads an issue for a preview (with the project check) and names it:
// KEL-1 "Crash on start" (issue 10101 in project KEL, 10000). The project key is the issue key's.
func describeIssue(ctx kit.Ctx, ref IssueRef) (Issue, string, error) {
	return describeIssueView(ctx, ref, kit.FieldsMinimal)
}

// describeIssueView is describeIssue with the issue read at fields.
func describeIssueView(ctx kit.Ctx, ref IssueRef, fields kit.Fields) (Issue, string, error) {
	is, err := readIssueView(ctx, ref, fields)
	if err != nil {
		return Issue{}, "", err
	}
	project, _, _ := strings.Cut(is.Key, "-")
	return is, key(is.Key) + " " + untrusted(is.Summary, maxPreviewSummary) + " (issue " + ref.Issue +
		" in project " + key(project) + ", " + ref.Project + ")", nil
}

// userName renders a user for a preview: the display name, quoted, and the id; "nobody" for none.
func userName(u *User) string {
	if u == nil || u.ID == "" {
		return "nobody"
	}
	return untrusted(u.Name, maxPreviewName) + " (" + u.ID + ")"
}

// userID is a user's id, "" for none.
func userID(u *User) string {
	if u == nil {
		return ""
	}
	return u.ID
}

// --- atlassian.jira.issue.comment.create ---

// IssueCommentCreateIn is a new comment.
type IssueCommentCreateIn struct {
	IssueRef
	Body string `json:"body" kelso:"summary_trim=60,free_text" doc:"Comment text in Jira wiki markup, on both deployments (Cloud converts it to its document format): [~accountid:…] or [~username] mentions notify that user, and !https://…! embeds an external image every viewer's browser fetches." jsonschema:"minLength=1,maxLength=32767"`
}

// IssueCommentCreate comments on an issue. The comment is visible to everyone who can browse the issue.
var IssueCommentCreate = kit.Op[IssueCommentCreateIn, Comment]{
	ID: "atlassian.jira.issue.comment.create", Version: 1, Title: "Comment on an issue",
	Summary: `Comment on Jira issue {issue} in project {project}: "{body|trim:60}"`,
	Targets: issueTargets,
	Preview: func(ctx kit.Ctx, in IssueCommentCreateIn) (kit.Preview, error) {
		_, issue, err := describeIssue(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Change("", in.Body)
		p.Text = "Comment on " + issue
		p.RiskNotes = []string{
			"Visible to everyone who can browse the issue (on a service desk project, customers too); Jira notifies its watchers.",
			"The body is wiki markup: [~…] mentions notify those users, and !https://…! images are fetched from that site by every viewer's browser.",
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueCommentCreateIn) (Comment, error) {
		if strings.TrimSpace(in.Body) == "" {
			return Comment{}, invalid("body: must not be blank")
		}
		if _, err := readIssue(ctx, in.IssueRef); err != nil {
			return Comment{}, err
		}
		var c jComment
		err := do(ctx, request(ctx, "POST", "/issue/{issue}/comment", kit.Path(in.Issue),
			kit.JSON(map[string]string{"body": in.Body})), &c)
		if err != nil {
			return Comment{}, err
		}
		return projectComment(c), nil
	},
}

// --- atlassian.jira.issue.transition ---

// IssueTransitionIn changes an issue's status.
type IssueTransitionIn struct {
	IssueRef
	Transition string `json:"transition" kelso:"summary,target" doc:"Transition id, from atlassian.jira.issue.transition.list." jsonschema:"minLength=1,maxLength=18,pattern=^[1-9][0-9]*$"`
	To         string `json:"to" kelso:"summary,target" doc:"The status the transition leads to, as atlassian.jira.issue.transition.list names it; the transition is refused if it now leads elsewhere." jsonschema:"minLength=1,maxLength=255"`
}

// TransitionResult is an issue's status after a transition.
type TransitionResult struct {
	ProjectID string `json:"project_id"`
	IssueID   string `json:"issue_id"`
	Key       string `json:"key"`
	// From is the status before; Status the status now (equal to the input's to). Changed is false when the issue
	// was already in that status and nothing was sent.
	From    string `json:"from"`
	Status  string `json:"status"`
	Changed bool   `json:"changed"`
}

// IssueTransition moves an issue through a workflow transition. The approver sees and signs the target status (to),
// and the transition must still lead there when it runs, or nothing is sent (conflict): workflows change, and a
// transition id alone says nothing to a person. An issue already in that status is left alone (natural
// idempotency). A transition into a done status closes the issue.
var IssueTransition = kit.Op[IssueTransitionIn, TransitionResult]{
	ID: "atlassian.jira.issue.transition", Version: 1, Title: "Change an issue's status",
	Summary: `Move Jira issue {issue} in project {project} to "{to}"`,
	Targets: issueTargets,
	Preview: func(ctx kit.Ctx, in IssueTransitionIn) (kit.Preview, error) {
		h, issue, err := describeIssue(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{
			Text: "Move " + issue + " from status " + untrusted(h.Status, maxPreviewName) + " to " +
				untrusted(in.To, maxPreviewName) + " (transition " + in.Transition + ")",
			Before:    untrusted(h.Status, maxPreviewName),
			After:     in.To,
			RiskNotes: []string{"A transition into a done status closes the issue; Jira notifies its watchers and may run workflow post-functions."},
		}, nil
	},
	Run: func(ctx kit.Ctx, in IssueTransitionIn) (TransitionResult, error) {
		h, err := readIssue(ctx, in.IssueRef)
		if err != nil {
			return TransitionResult{}, err
		}
		out := TransitionResult{ProjectID: in.Project, IssueID: in.Issue, Key: h.Key, From: h.Status, Status: h.Status}
		if strings.EqualFold(h.Status, in.To) {
			return out, nil
		}
		var tl Transitions
		if err := kit.ReadOp(ctx, IssueTransitionList.ID, IssueTransitionListIn{IssueRef: in.IssueRef}, &tl); err != nil {
			return TransitionResult{}, err
		}
		ts := tl.Transitions
		i := slices.IndexFunc(ts, func(t Transition) bool { return t.ID == in.Transition })
		switch {
		case i < 0:
			return TransitionResult{}, conflict("the issue doesn't allow that transition now")
		case !strings.EqualFold(ts[i].To, in.To):
			return TransitionResult{}, conflict("the transition no longer leads to the status that was approved")
		}
		err = do(ctx, request(ctx, "POST", "/issue/{issue}/transitions", kit.Path(in.Issue),
			kit.JSON(map[string]any{"transition": map[string]string{"id": in.Transition}})), nil)
		if err != nil {
			return TransitionResult{}, err
		}
		out.Status, out.Changed = ts[i].To, true
		return out, nil
	},
}

// --- atlassian.jira.issue.assign ---

// IssueAssignIn assigns or unassigns an issue.
type IssueAssignIn struct {
	IssueRef
	Assignee string `json:"assignee,omitempty" kelso:"summary,target" doc:"The user to assign: an accountId on Jira Cloud, a user name on Data Center (User.id in outputs). Leave out with unassign. Jira's -1 (the project's default assignee) is not accepted: name the user." jsonschema:"minLength=1,maxLength=128,pattern=^[A-Za-z0-9@._:+][A-Za-z0-9@._:+-]*$"`
	Unassign bool   `json:"unassign,omitempty" kelso:"summary,target" doc:"Remove the assignee instead."`
}

// AssignResult is an issue's assignee after the write.
type AssignResult struct {
	ProjectID string `json:"project_id"`
	IssueID   string `json:"issue_id"`
	Key       string `json:"key"`
	// Assignee is the user id now assigned, "" when unassigned. Changed is false when nothing had to change.
	Assignee string `json:"assignee"`
	Changed  bool   `json:"changed"`
}

// assignCheck checks an assign input beyond its schema: a user or unassign, and never Jira's special "-1" (the
// project's default assignee, which would read as a user id in the preview and the result).
func assignCheck(in IssueAssignIn) string {
	switch {
	case in.Unassign == (in.Assignee != ""):
		return "assignee: give a user or unassign, not both"
	case strings.HasPrefix(in.Assignee, "-"):
		return "assignee: Jira's automatic assignee (-1) is not accepted; name the user"
	}
	return ""
}

// IssueAssign sets or removes an issue's assignee. Jira notifies the new assignee.
var IssueAssign = kit.Op[IssueAssignIn, AssignResult]{
	ID: "atlassian.jira.issue.assign", Version: 1, Title: "Assign an issue",
	Summary: `Set the assignee of Jira issue {issue} in project {project} to "{assignee}" (unassign: {unassign})`,
	Targets: issueTargets,
	Preview: func(ctx kit.Ctx, in IssueAssignIn) (kit.Preview, error) {
		if msg := assignCheck(in); msg != "" {
			return kit.Preview{}, invalid(msg)
		}
		h, issue, err := describeIssueView(ctx, in.IssueRef, kit.FieldsStandard) // the reporter too
		if err != nil {
			return kit.Preview{}, err
		}
		before := userName(h.Assignee)
		if in.Unassign {
			return kit.Preview{Text: "Remove the assignee of " + issue + " (now " + before + ")", Before: before, After: "nobody"}, nil
		}
		// The new assignee is named by the id the approval binds, with the name next to it when the issue read gives
		// it (the current assignee or the reporter): no read op looks up another user.
		after := "user " + in.Assignee // the input schema allows only [A-Za-z0-9@._:+-]
		for _, u := range []*User{h.Assignee, h.Reporter} {
			if userID(u) == in.Assignee {
				after = userName(u)
				break
			}
		}
		return kit.Preview{Text: "Assign " + issue + " to " + after + " (now " + before + ")", Before: before, After: after,
			RiskNotes: []string{"Jira notifies the new assignee."}}, nil
	},
	Run: func(ctx kit.Ctx, in IssueAssignIn) (AssignResult, error) {
		if msg := assignCheck(in); msg != "" {
			return AssignResult{}, invalid(msg)
		}
		h, err := readIssue(ctx, in.IssueRef)
		if err != nil {
			return AssignResult{}, err
		}
		out := AssignResult{ProjectID: in.Project, IssueID: in.Issue, Key: h.Key, Assignee: userID(h.Assignee)}
		if out.Assignee == in.Assignee {
			return out, nil
		}
		var who *string
		if !in.Unassign {
			who = &in.Assignee
		}
		key := "name"
		if Cloud(ctx.Connection()) {
			key = "accountId"
		}
		if err := do(ctx, request(ctx, "PUT", "/issue/{issue}/assignee", kit.Path(in.Issue),
			kit.JSON(map[string]*string{key: who})), nil); err != nil {
			return AssignResult{}, err
		}
		out.Assignee, out.Changed = in.Assignee, true
		return out, nil
	},
}

// --- atlassian.jira.issue.labels.update ---

// IssueLabelsUpdateIn adds and removes labels.
type IssueLabelsUpdateIn struct {
	IssueRef
	Add    []string `json:"add,omitempty" kelso:"summary,target,free_text" doc:"Labels to add (no spaces), at most the connection's max_items." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\s]+$"`
	Remove []string `json:"remove,omitempty" kelso:"summary,target,free_text" doc:"Labels to remove, at most the connection's max_items." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\s]+$"`
}

// LabelsResult is an issue's labels after the write.
type LabelsResult struct {
	ProjectID string   `json:"project_id"`
	IssueID   string   `json:"issue_id"`
	Key       string   `json:"key"`
	Labels    []string `json:"labels"`
	Changed   bool     `json:"changed"`
}

// IssueLabelsUpdate adds and removes an issue's labels; only update.labels is sent, never another field. Adding a
// label the issue has, or removing one it doesn't, changes nothing.
var IssueLabelsUpdate = kit.Op[IssueLabelsUpdateIn, LabelsResult]{
	ID: "atlassian.jira.issue.labels.update", Version: 1, Title: "Add and remove an issue's labels",
	Summary: "Update labels of Jira issue {issue} in project {project}: +{add} -{remove}",
	Targets: issueTargets,
	Preview: func(ctx kit.Ctx, in IssueLabelsUpdateIn) (kit.Preview, error) {
		if err := checkLabelCounts(ctx, in); err != nil {
			return kit.Preview{}, err
		}
		h, issue, err := describeIssue(ctx, in.IssueRef)
		if err != nil {
			return kit.Preview{}, err
		}
		have := make([]string, len(h.Labels))
		for i, l := range h.Labels {
			have[i] = untrusted(l, maxPreviewName)
		}
		p := kit.Preview{Text: "Labels of " + issue, Before: strings.Join(have, " ")}
		if len(in.Add) > 0 {
			p.Text += "\nAdd: " + strings.Join(in.Add, ", ")
		}
		if len(in.Remove) > 0 {
			p.Text += "\nRemove: " + strings.Join(in.Remove, ", ")
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueLabelsUpdateIn) (LabelsResult, error) {
		if len(in.Add)+len(in.Remove) == 0 {
			return LabelsResult{}, invalid("labels: give at least one label to add or remove")
		}
		if err := checkLabelCounts(ctx, in); err != nil {
			return LabelsResult{}, err
		}
		for _, l := range in.Add {
			if slices.Contains(in.Remove, l) {
				return LabelsResult{}, invalid("labels: a label can't be both added and removed")
			}
		}
		h, err := readIssue(ctx, in.IssueRef)
		if err != nil {
			return LabelsResult{}, err
		}
		have := slices.Clone(h.Labels)
		var ops []map[string]string
		want := slices.Clone(have)
		for _, l := range in.Add {
			if !slices.Contains(want, l) {
				ops = append(ops, map[string]string{"add": l})
				want = append(want, l)
			}
		}
		for _, l := range in.Remove {
			if i := slices.Index(want, l); i >= 0 {
				ops = append(ops, map[string]string{"remove": l})
				want = slices.Delete(want, i, i+1)
			}
		}
		out := LabelsResult{ProjectID: in.Project, IssueID: in.Issue, Key: h.Key, Labels: want}
		if out.Labels == nil {
			out.Labels = []string{}
		}
		if len(ops) == 0 {
			return out, nil
		}
		body := map[string]any{"update": map[string]any{"labels": ops}}
		if err := do(ctx, request(ctx, "PUT", "/issue/{issue}", kit.Path(in.Issue), kit.JSON(body)), nil); err != nil {
			return LabelsResult{}, err
		}
		out.Changed = true
		return out, nil
	},
}
