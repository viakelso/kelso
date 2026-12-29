package github

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// The common writes on issues and pull requests: close and reopen, labels, assignees and
// reactions. A pull request's number works for each: GitHub treats every pull request as an issue. Comments are
// github.issue.comment.create.
//
// Each write sends one request whose body the op builds from typed fields, so the approval's request hash pins it
// (wire single) and the bound body members (the manifest's bind) show in the approval statement. GitHub itself has
// no command syntax in these fields (labels, logins and reactions are plain values, and the state is fixed by the
// op), but a repository's automation reads them: a label (ok-to-test, auto-merge, deploy), an assignment (a bot
// account that starts work) or a state change (an issues: closed workflow) can start workflows and bots. So labels
// and assignees are policy targets (rules can allow or deny specific ones) and the previews say so. Previews quote
// every text someone else chose (untrusted), so a label name can't forge a line of the approver's card.
//
// A pull request's number reaches these ops as an issue number, and nothing before the policy decision can tell
// the two apart (Describe sends no request), so rules written for github.pull.* don't cover them: a policy for pull
// requests names the github.issue.* writes too (see the package doc).

// automationNote is the risk note of the writes a repository's automation can react to.
const automationNote = "Labels, assignments and state changes can start the repository's automation (workflows, bots)."

// Close reasons GitHub records.
const (
	ReasonCompleted  = "completed"
	ReasonNotPlanned = "not_planned"
)

// IssueCloseIn closes an issue or pull request.
type IssueCloseIn struct {
	IssueRef
	Reason string `json:"reason,omitempty" kelso:"summary" doc:"Why: completed (default) or not_planned. Ignored for a pull request." jsonschema:"enum=completed|not_planned"`
}

func (in IssueCloseIn) reason() string {
	if in.Reason == "" {
		return ReasonCompleted
	}
	return in.Reason
}

// ghStateIn is the body of a close or reopen. state_reason is sent only on close.
type ghStateIn struct {
	State       string `json:"state"`
	StateReason string `json:"state_reason,omitempty"`
}

// at is "owner/name#number".
func (r IssueRef) at() string { return r.full() + "#" + strconv.Itoa(r.Number) }

// patchState sends the state change and projects the issue GitHub returns.
func patchState(ctx kit.Ctx, ref IssueRef, body ghStateIn) (Issue, error) {
	var is ghIssue
	if err := do(ctx, request(ctx, "PATCH", "/repos/{owner}/{name}/issues/{number}", ref.path(ref.Number), kit.JSON(body)), &is); err != nil {
		return Issue{}, err
	}
	return projectIssue(is, ref.full()), nil
}

// IssueClose closes an issue (or a pull request, without merging it). Closing a closed issue changes nothing on
// GitHub, so a retry is safe.
var IssueClose = kit.Op[IssueCloseIn, Issue]{
	ID: "github.issue.close", Version: 1, Title: "Close an issue or pull request",
	Summary: "Close {owner}/{name}#{number}",
	Targets: writeTargets(repoTargets), RuleFields: func(in IssueCloseIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in IssueCloseIn) (kit.Preview, error) {
		// The preview can't read the issue (Describe sends no request), so it asserts no before-state: it says what
		// happens when the issue is already closed instead.
		return kit.Preview{
			Text: "Close " + in.at() + " as " + in.reason() + ". If it is already closed it stays closed and GitHub " +
				"records this reason. A pull request is closed without merging, and the reason is ignored.",
			RiskNotes: []string{"GitHub notifies the participants; reopening is possible.", automationNote},
		}, nil
	},
	Run: func(ctx kit.Ctx, in IssueCloseIn) (Issue, error) {
		return patchState(ctx, in.IssueRef, ghStateIn{State: "closed", StateReason: in.reason()})
	},
}

// IssueReopenIn reopens an issue or pull request.
type IssueReopenIn struct {
	IssueRef
}

// IssueReopen reopens a closed issue or an unmerged pull request; GitHub refuses a merged one (invalid_input).
var IssueReopen = kit.Op[IssueReopenIn, Issue]{
	ID: "github.issue.reopen", Version: 1, Title: "Reopen an issue or pull request",
	Summary: "Reopen {owner}/{name}#{number}",
	Targets: writeTargets(repoTargets), RuleFields: func(in IssueReopenIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in IssueReopenIn) (kit.Preview, error) {
		return kit.Preview{
			Text:      "Reopen " + in.at() + ". If it is already open nothing changes.",
			RiskNotes: []string{"GitHub notifies the participants.", automationNote},
		}, nil
	},
	Run: func(ctx kit.Ctx, in IssueReopenIn) (Issue, error) {
		return patchState(ctx, in.IssueRef, ghStateIn{State: "open"})
	},
}

// --- labels ---

// Labels is an issue's labels after a change.
type Labels struct {
	Repo   string   `json:"repo"` // "owner/name" in lower case
	Number int      `json:"number"`
	Labels []string `json:"labels"`
}

func projectLabels(ref IssueRef, raw []ghLabel) Labels {
	out := Labels{Repo: ref.full(), Number: ref.Number, Labels: make([]string, 0, len(raw))}
	for _, l := range raw {
		out.Labels = append(out.Labels, l.Name)
	}
	return out
}

// IssueLabelAddIn adds labels to an issue.
type IssueLabelAddIn struct {
	IssueRef
	Labels []string `json:"labels" kelso:"target" doc:"Label names to add, at most the connection's max_items; GitHub creates a label that doesn't exist yet when the caller may." jsonschema:"minItems=1,minLength=1,maxLength=50,pattern=^[^\\x00-\\x1f\\x7f]+$"`
}

// IssueLabelAdd adds labels to an issue or pull request; labels it already has stay. It returns all its labels.
var IssueLabelAdd = kit.Op[IssueLabelAddIn, Labels]{
	ID: "github.issue.label.add", Version: 1, Title: "Add labels to an issue or pull request",
	Summary: "Add labels to {owner}/{name}#{number}",
	Targets: writeTargets(labelsTargets), RuleFields: func(in IssueLabelAddIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(ctx kit.Ctx, in IssueLabelAddIn) (kit.Preview, error) {
		if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
			return kit.Preview{}, err
		}
		return kit.Preview{
			Text:      "Add labels to " + in.at() + ": " + untrustedList(in.Labels, maxPreviewRef),
			RiskNotes: []string{"A label that doesn't exist yet is created in the repository.", automationNote},
		}, nil
	},
	Run: func(ctx kit.Ctx, in IssueLabelAddIn) (Labels, error) {
		if err := checkItems(ctx, "labels", len(in.Labels)); err != nil {
			return Labels{}, err
		}
		var raw []ghLabel
		err := do(ctx, request(ctx, "POST", "/repos/{owner}/{name}/issues/{number}/labels", in.path(in.Number),
			kit.JSON(map[string][]string{"labels": in.Labels})), &raw)
		if err != nil {
			return Labels{}, err
		}
		return projectLabels(in.IssueRef, raw), nil
	},
}

// labelsTargets canonicalise the repository and the label names to add (a rule on targets.labels holds if any of
// them matches, 07).
var labelsTargets = kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo, "labels": CanonicalLabel}

// labelTargets canonicalise the repository and the label name to remove, which must fit one path segment.
var labelTargets = kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo, "label": canonicalRemovableLabel}

// CanonicalLabel canonicalises a label name for policy matching: GitHub compares label names without case, so the
// canonical form is lower case ("Bug" and "bug" are one label). The request carries the name as given, which GitHub
// matches the same way.
func CanonicalLabel(_ kit.Ctx, v string) (string, error) {
	if v == "" || utf8.RuneCountInString(v) > 50 || !utf8.ValidString(v) || strings.ContainsFunc(v, unicode.IsControl) {
		return "", errBadTarget
	}
	return strings.ToLower(v), nil
}

// canonicalRemovableLabel is CanonicalLabel for a label the op puts in the URL path: GitHub's remove request names
// the label in the path, and the kit sends only plain segments (kit.PlainSegment: no "/", "\", ";" or "%XX"), so
// a label such as "area/api" is refused before anyone approves a call that can't run. The input pattern refuses
// every such label first (a superset: any "%", and names of dots only), so the op answers invalid_input for all of
// them; this check is the backstop that keeps the target and the path in step.
func canonicalRemovableLabel(ctx kit.Ctx, v string) (string, error) {
	if !kit.PlainSegment(v) {
		return "", errBadTarget
	}
	return CanonicalLabel(ctx, v)
}

// IssueLabelRemoveIn removes one label from an issue.
type IssueLabelRemoveIn struct {
	IssueRef
	Label string `json:"label" kelso:"summary,target" doc:"The label name to remove; a name with /, \\, ; or %, or of dots only, can't be removed with this op." jsonschema:"minLength=1,maxLength=50,pattern=^[^\\x00-\\x1f\\x7f/\\\\;%]*[^\\x00-\\x1f\\x7f/\\\\;%.][^\\x00-\\x1f\\x7f/\\\\;%]*$"`
}

// IssueLabelRemove removes one label from an issue or pull request and returns the labels left. A label the issue
// doesn't have is not_found. A label whose name isn't one plain path segment ("area/api", "a;b", "50%25") can't be
// removed yet: the input is refused before the policy decision (a later option is a read plus PUT …/labels).
var IssueLabelRemove = kit.Op[IssueLabelRemoveIn, Labels]{
	ID: "github.issue.label.remove", Version: 1, Title: "Remove a label from an issue or pull request",
	Summary: "Remove a label from {owner}/{name}#{number}",
	Targets: writeTargets(labelTargets), RuleFields: func(in IssueLabelRemoveIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in IssueLabelRemoveIn) (kit.Preview, error) {
		return kit.Preview{Text: "Remove the label " + untrusted(in.Label, maxPreviewRef) + " from " + in.at() + "."}, nil
	},
	Run: func(ctx kit.Ctx, in IssueLabelRemoveIn) (Labels, error) {
		var raw []ghLabel
		if err := do(ctx, request(ctx, "DELETE", "/repos/{owner}/{name}/issues/{number}/labels/{label}", in.path(in.Number, in.Label)), &raw); err != nil {
			return Labels{}, err
		}
		return projectLabels(in.IssueRef, raw), nil
	},
}

// --- assignees ---

// IssueAssigneesIn names logins to assign or unassign.
type IssueAssigneesIn struct {
	IssueRef
	Assignees []string `json:"assignees" kelso:"target" doc:"Logins, in lower case, at most 10 (GitHub's limit for one request)." jsonschema:"minItems=1,maxItems=10,minLength=1,maxLength=39,pattern=^[a-z0-9][a-z0-9-]*$"`
}

// assigneeTargets canonicalise the repository and the assignees (logins compare without case).
var assigneeTargets = kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo, "assignees": CanonicalOwner}

// IssueAssigneeAdd assigns people to an issue or pull request. GitHub ignores logins it can't assign (no access)
// instead of refusing them: the returned issue's assignees say who is assigned.
var IssueAssigneeAdd = kit.Op[IssueAssigneesIn, Issue]{
	ID: "github.issue.assignee.add", Version: 1, Title: "Assign people to an issue or pull request",
	Summary: "Assign people to {owner}/{name}#{number}",
	Targets: writeTargets(assigneeTargets), RuleFields: func(in IssueAssigneesIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in IssueAssigneesIn) (kit.Preview, error) {
		return kit.Preview{
			Text:      "Assign " + logins(in.Assignees) + " to " + in.at() + ".",
			RiskNotes: []string{"GitHub notifies the people assigned.", automationNote},
		}, nil
	},
	Run: func(ctx kit.Ctx, in IssueAssigneesIn) (Issue, error) {
		var is ghIssue
		err := do(ctx, request(ctx, "POST", "/repos/{owner}/{name}/issues/{number}/assignees", in.path(in.Number),
			kit.JSON(map[string][]string{"assignees": in.Assignees})), &is)
		if err != nil {
			return Issue{}, err
		}
		return projectIssue(is, in.full()), nil
	},
}

// IssueAssigneeRemove unassigns people from an issue or pull request with GitHub's own unassign request, a DELETE
// whose JSON body names the logins (the route declares delete_body). It is one request (wire single): the approval's
// request hash pins the logins, so nobody else can be unassigned or assigned. Logins not assigned are ignored; the
// returned issue shows who stays assigned.
var IssueAssigneeRemove = kit.Op[IssueAssigneesIn, Issue]{
	ID: "github.issue.assignee.remove", Version: 1, Title: "Unassign people from an issue or pull request",
	Summary: "Unassign people from {owner}/{name}#{number}",
	Targets: writeTargets(assigneeTargets), RuleFields: func(in IssueAssigneesIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in IssueAssigneesIn) (kit.Preview, error) {
		return kit.Preview{
			Text:      "Unassign " + logins(in.Assignees) + " from " + in.at() + ". Logins not assigned are ignored.",
			RiskNotes: []string{automationNote},
		}, nil
	},
	Run: func(ctx kit.Ctx, in IssueAssigneesIn) (Issue, error) {
		var is ghIssue
		err := do(ctx, request(ctx, "DELETE", "/repos/{owner}/{name}/issues/{number}/assignees", in.path(in.Number),
			kit.JSON(map[string][]string{"assignees": in.Assignees})), &is)
		if err != nil {
			return Issue{}, err
		}
		return projectIssue(is, in.full()), nil
	},
}

// --- reactions ---

// Reaction is a reaction on an issue, a pull request or a comment.
type Reaction struct {
	ID      int64  `json:"id"`
	Content string `json:"content"`
	Author  string `json:"author"`
	// Existed is true when the caller had already reacted with this emoji (GitHub answers 200, not 201).
	Existed bool `json:"existed,omitempty"`
}

type ghReaction struct {
	ID      int64  `json:"id"`
	Content string `json:"content"`
	User    ghUser `json:"user"`
}

// IssueReactionIn reacts to an issue or pull request.
type IssueReactionIn struct {
	IssueRef
	Content string `json:"content" kelso:"summary" doc:"The reaction: +1, -1, laugh, confused, heart, hooray, rocket or eyes." jsonschema:"enum=+1|-1|laugh|confused|heart|hooray|rocket|eyes"`
}

func react(ctx kit.Ctx, req *kit.Request) (Reaction, error) {
	resp, err := doRaw(ctx, req)
	if err != nil {
		return Reaction{}, err
	}
	var r ghReaction
	if err := decode(ctx, resp, &r); err != nil {
		return Reaction{}, err
	}
	return Reaction{ID: r.ID, Content: r.Content, Author: r.User.Login, Existed: resp.Status == 200}, nil
}

// IssueReactionCreate reacts to an issue or pull request with one of GitHub's eight emoji.
var IssueReactionCreate = kit.Op[IssueReactionIn, Reaction]{
	ID: "github.issue.reaction.create", Version: 1, Title: "React to an issue or pull request",
	Summary: "React {content} to {owner}/{name}#{number}",
	Targets: writeTargets(repoTargets), RuleFields: func(in IssueReactionIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in IssueReactionIn) (kit.Preview, error) {
		return kit.Preview{Text: "React " + in.Content + " to " + in.at() + "."}, nil
	},
	Run: func(ctx kit.Ctx, in IssueReactionIn) (Reaction, error) {
		return react(ctx, request(ctx, "POST", "/repos/{owner}/{name}/issues/{number}/reactions", in.path(in.Number),
			kit.JSON(map[string]string{"content": in.Content})))
	},
}

// CommentReactionIn reacts to an issue or pull request comment.
type CommentReactionIn struct {
	RepoRef
	CommentID int64  `json:"comment_id" kelso:"summary,target" doc:"The comment's id (a comment's id field)." jsonschema:"minimum=1,maximum=9007199254740991"`
	Content   string `json:"content" kelso:"summary" doc:"The reaction: +1, -1, laugh, confused, heart, hooray, rocket or eyes." jsonschema:"enum=+1|-1|laugh|confused|heart|hooray|rocket|eyes"`
}

// CommentReactionCreate reacts to a comment on an issue or pull request.
var CommentReactionCreate = kit.Op[CommentReactionIn, Reaction]{
	ID: "github.issue.comment.reaction.create", Version: 1, Title: "React to a comment",
	Summary: "React {content} to comment {comment_id} in {owner}/{name}",
	Targets: writeTargets(repoTargets), RuleFields: func(in CommentReactionIn) map[string][]string { return in.writeRuleFields() },
	Preview: func(_ kit.Ctx, in CommentReactionIn) (kit.Preview, error) {
		return kit.Preview{Text: "React " + in.Content + " to comment " + strconv.FormatInt(in.CommentID, 10) + " in " + in.full() + "."}, nil
	},
	Run: func(ctx kit.Ctx, in CommentReactionIn) (Reaction, error) {
		return react(ctx, request(ctx, "POST", "/repos/{owner}/{name}/issues/comments/{comment_id}/reactions", in.path(in.CommentID),
			kit.JSON(map[string]string{"content": in.Content})))
	},
}
