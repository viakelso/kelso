package linear

import (
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Every write addresses an issue by its identifier. It first resolves the identifier (IssueRef) with a declared read
// of linear.issue.get (09 Declared reads): the issue's id, after the issue read's own check that its team's current
// key is the identifier's (else not_found, "moved", and nothing is written). The mutation then names the issue by
// its id, so it lands on the issue that was checked. A declared read is not part of the approved request: an
// approved write's only request of its own is the mutation (06 Approval statement, "Declared reads are not the
// approved request"); a lookup sent as the op's own request used the approval's one grant, and the mutation was
// then refused approval_closed.

// resolve returns the id of the issue an identifier names, read with linear.issue.get.
func resolve(ctx kit.Ctx, identifier string) (string, error) {
	var is Issue
	err := kit.ReadOp(ctx, IssueGet.ID, IssueGetIn{IssueRef: IssueRef{Issue: identifier}, View: kit.View{Fields: kit.FieldsMinimal}}, &is)
	if err != nil {
		return "", err
	}
	if !uuidRE.MatchString(is.ID) || is.Identifier != identifier {
		return "", &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
	}
	return is.ID, nil
}

// writeNote is the risk note every issue change carries.
const writeNote = "Linear notifies the issue's subscribers of the change."

// --- linear.comment.create ---

// CommentCreateIn is a new comment.
type CommentCreateIn struct {
	IssueRef
	Body string `json:"body" kelso:"summary_trim=60,free_text" doc:"Comment text (Markdown; @mentions notify people)." jsonschema:"minLength=1,maxLength=65536,pattern=\\S"`
}

func previewComment(_ kit.Ctx, in CommentCreateIn) (kit.Preview, error) {
	return kit.Preview{After: in.Body, Text: "Comment on Linear issue " + in.Issue,
		RiskNotes: []string{"Everyone who can see the issue can read the comment; Linear notifies its subscribers and the people it mentions."}}, nil
}

// CommentCreate comments on an issue. It is at most once.
var CommentCreate = kit.Op[CommentCreateIn, Comment]{
	ID: "linear.comment.create", Version: 1, Title: "Comment on an issue",
	Summary:    `Comment on Linear issue {issue}: "{body|trim:60}"`,
	Targets:    issueTargets,
	RuleFields: func(in CommentCreateIn) map[string][]string { return issueRuleFields(in.Issue) },
	Preview:    previewComment,
	Run: func(ctx kit.Ctx, in CommentCreateIn) (Comment, error) {
		id, err := resolve(ctx, in.Issue)
		if err != nil {
			return Comment{}, err
		}
		var raw struct {
			Result struct {
				Success bool       `json:"success"`
				Comment *lnComment `json:"comment"`
			} `json:"commentCreate"`
		}
		if err := gql(ctx, docCommentCreate, map[string]any{"issue": id, "body": in.Body}, &raw); err != nil {
			return Comment{}, err
		}
		if !raw.Result.Success || raw.Result.Comment == nil {
			return Comment{}, kit.ErrUpstreamBody
		}
		return projectComment(*raw.Result.Comment), nil
	},
}

// --- issue updates ---

// issueUpdate sends one issueUpdate mutation for a resolved issue, with the document's variables, and projects the
// updated issue.
func issueUpdate(ctx kit.Ctx, d doc, identifier string, vars map[string]any) (Issue, error) {
	id, err := resolve(ctx, identifier)
	if err != nil {
		return Issue{}, err
	}
	var raw struct {
		Result struct {
			Success bool     `json:"success"`
			Issue   *lnIssue `json:"issue"`
		} `json:"issueUpdate"`
	}
	vars["id"] = id
	if err := gql(ctx, d, vars, &raw); err != nil {
		return Issue{}, err
	}
	if !raw.Result.Success || raw.Result.Issue == nil {
		return Issue{}, kit.ErrUpstreamBody
	}
	return projectIssue(*raw.Result.Issue), nil
}

// IssueStateIn moves an issue to a workflow state.
type IssueStateIn struct {
	IssueRef
	State string `json:"state" kelso:"summary,target" doc:"Workflow state id of the issue's team (linear.state.list)." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// IssueStateUpdate moves an issue to a workflow state of its team: the status change. A completed or canceled state
// closes the issue. Setting the state it has is a no-op at Linear, so the write is naturally idempotent.
var IssueStateUpdate = kit.Op[IssueStateIn, Issue]{
	ID: "linear.issue.state.update", Version: 1, Title: "Change an issue's state",
	Summary:    "Move Linear issue {issue} to workflow state {state}",
	Targets:    targets("state"),
	RuleFields: func(in IssueStateIn) map[string][]string { return issueRuleFields(in.Issue) },
	Preview: func(_ kit.Ctx, in IssueStateIn) (kit.Preview, error) {
		return kit.Preview{Text: "Move Linear issue " + in.Issue + " to the workflow state " + in.State,
			RiskNotes: []string{"A completed or canceled state closes the issue.", writeNote}}, nil
	},
	Run: func(ctx kit.Ctx, in IssueStateIn) (Issue, error) {
		return issueUpdate(ctx, docIssueSetState, in.Issue, map[string]any{"state": in.State})
	},
}

// IssueAssigneeIn assigns an issue, or removes its assignee.
type IssueAssigneeIn struct {
	IssueRef
	Assignee string `json:"assignee,omitempty" kelso:"summary,target" doc:"User id to assign (linear.user.list). Omit it, and set unassign, to remove the assignee." jsonschema:"maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Unassign bool   `json:"unassign,omitempty" kelso:"summary" doc:"Remove the issue's assignee (without assignee)."`
}

func (in IssueAssigneeIn) check() error {
	if (in.Assignee == "") == !in.Unassign {
		return invalidInput("give either assignee or unassign")
	}
	return nil
}

// IssueAssigneeUpdate assigns an issue to a user, or removes its assignee.
var IssueAssigneeUpdate = kit.Op[IssueAssigneeIn, Issue]{
	ID: "linear.issue.assignee.update", Version: 1, Title: "Assign an issue",
	Summary:    "Assign Linear issue {issue} to {assignee} (unassign: {unassign})",
	Targets:    targets("assignee"),
	RuleFields: func(in IssueAssigneeIn) map[string][]string { return issueRuleFields(in.Issue) },
	Preview: func(_ kit.Ctx, in IssueAssigneeIn) (kit.Preview, error) {
		if err := in.check(); err != nil {
			return kit.Preview{}, err
		}
		p := kit.Preview{Text: "Assign Linear issue " + in.Issue + " to the user " + in.Assignee, RiskNotes: []string{
			"Linear notifies the new assignee.", writeNote}}
		if in.Unassign {
			p = kit.Preview{Text: "Remove the assignee of Linear issue " + in.Issue, RiskNotes: []string{writeNote}}
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in IssueAssigneeIn) (Issue, error) {
		if err := in.check(); err != nil {
			return Issue{}, err
		}
		var assignee any = in.Assignee
		if in.Unassign {
			assignee = nil
		}
		return issueUpdate(ctx, docIssueSetAssignee, in.Issue, map[string]any{"assignee": assignee})
	},
}

// IssueLabelsIn adds and removes an issue's labels.
type IssueLabelsIn struct {
	IssueRef
	Add    []string `json:"add,omitempty" kelso:"summary" doc:"Label ids to add (linear.label.list), at most the connection's max_items." jsonschema:"maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Remove []string `json:"remove,omitempty" kelso:"summary" doc:"Label ids to remove, at most the connection's max_items." jsonschema:"maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// check refuses an update that names no label, more than the connection's max_items to add or to remove, or a
// label it both adds and removes.
func (in IssueLabelsIn) check(ctx kit.Ctx) error {
	if len(in.Add)+len(in.Remove) == 0 {
		return invalidInput("give labels to add or to remove")
	}
	if err := checkItems(ctx, "add", len(in.Add)); err != nil {
		return err
	}
	if err := checkItems(ctx, "remove", len(in.Remove)); err != nil {
		return err
	}
	for _, a := range in.Add {
		for _, r := range in.Remove {
			if a == r {
				return invalidInput("a label is both added and removed")
			}
		}
	}
	return nil
}

// IssueLabelsUpdate adds and removes labels of an issue; the other labels stay.
var IssueLabelsUpdate = kit.Op[IssueLabelsIn, Issue]{
	ID: "linear.issue.labels.update", Version: 1, Title: "Change an issue's labels",
	Summary:    "Change labels of Linear issue {issue}: add {add}, remove {remove}",
	Targets:    issueTargets,
	RuleFields: func(in IssueLabelsIn) map[string][]string { return issueRuleFields(in.Issue) },
	Preview: func(ctx kit.Ctx, in IssueLabelsIn) (kit.Preview, error) {
		if err := in.check(ctx); err != nil {
			return kit.Preview{}, err
		}
		var parts []string
		if len(in.Add) > 0 {
			parts = append(parts, "add the labels "+strings.Join(in.Add, ", "))
		}
		if len(in.Remove) > 0 {
			parts = append(parts, "remove the labels "+strings.Join(in.Remove, ", "))
		}
		return kit.Preview{Text: "On Linear issue " + in.Issue + ": " + strings.Join(parts, "; "), RiskNotes: []string{writeNote}}, nil
	},
	Run: func(ctx kit.Ctx, in IssueLabelsIn) (Issue, error) {
		if err := in.check(ctx); err != nil {
			return Issue{}, err
		}
		vars := map[string]any{}
		if len(in.Add) > 0 {
			vars["add"] = in.Add
		}
		if len(in.Remove) > 0 {
			vars["remove"] = in.Remove
		}
		return issueUpdate(ctx, docIssueSetLabels, in.Issue, vars)
	},
}

// --- linear.reaction.create ---

// ReactionIn is an emoji reaction on an issue, or on one of its comments.
type ReactionIn struct {
	IssueRef
	Comment string `json:"comment,omitempty" kelso:"summary,target" doc:"React to this comment of the issue (its id) instead of the issue." jsonschema:"maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Emoji   string `json:"emoji" kelso:"summary" doc:"Emoji short name without colons (+1, eyes, tada)." jsonschema:"minLength=1,maxLength=40,pattern=^[a-z0-9_+-]+$"`
}

// Reaction is what a reaction returns.
type Reaction struct {
	ID      string `json:"id"`
	Emoji   string `json:"emoji"`
	Issue   string `json:"issue"`
	Comment string `json:"comment,omitempty"`
}

// ReactionCreate reacts with an emoji to an issue or one of its comments. A comment must be on the named issue (so
// the team rule that holds for the issue holds for the comment). At most once.
var ReactionCreate = kit.Op[ReactionIn, Reaction]{
	ID: "linear.reaction.create", Version: 1, Title: "React to an issue or comment",
	Summary:    "React :{emoji}: on Linear issue {issue} (comment {comment})",
	Targets:    targets("comment"),
	RuleFields: func(in ReactionIn) map[string][]string { return issueRuleFields(in.Issue) },
	Preview: func(_ kit.Ctx, in ReactionIn) (kit.Preview, error) {
		what := "Linear issue " + in.Issue
		if in.Comment != "" {
			what = "the comment " + in.Comment + " on Linear issue " + in.Issue
		}
		return kit.Preview{Text: "React with :" + in.Emoji + ": to " + what,
			RiskNotes: []string{"The reaction shows your name to everyone who can see the issue."}}, nil
	},
	Run: func(ctx kit.Ctx, in ReactionIn) (Reaction, error) {
		issue, err := resolve(ctx, in.Issue)
		if err != nil {
			return Reaction{}, err
		}
		vars := map[string]any{"emoji": in.Emoji, "issue": issue}
		if in.Comment != "" {
			// The comment must be on the issue: linear.comment.get refuses one that isn't (not_found).
			var c Comment
			err := kit.ReadOp(ctx, CommentGet.ID, CommentGetIn{IssueRef: in.IssueRef, Comment: in.Comment,
				View: kit.View{Fields: kit.FieldsMinimal}}, &c)
			if err != nil {
				return Reaction{}, err
			}
			vars = map[string]any{"emoji": in.Emoji, "comment": in.Comment}
		}
		var raw struct {
			Result struct {
				Success  bool `json:"success"`
				Reaction *struct {
					ID    string `json:"id"`
					Emoji string `json:"emoji"`
				} `json:"reaction"`
			} `json:"reactionCreate"`
		}
		if err := gql(ctx, docReactionCreate, vars, &raw); err != nil {
			return Reaction{}, err
		}
		if !raw.Result.Success || raw.Result.Reaction == nil {
			return Reaction{}, kit.ErrUpstreamBody
		}
		return Reaction{ID: raw.Result.Reaction.ID, Emoji: raw.Result.Reaction.Emoji, Issue: in.Issue, Comment: in.Comment}, nil
	},
}
