package gitlab

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// The common writes on issues and merge requests (09 Initial connectors: note, close and reopen, labels, assignees,
// award emoji). Each kind of item has the same five writes; the builders here make them for issues and merge
// requests, so the two can't drift apart.

// itemKind is what differs between issues and merge requests.
type itemKind struct {
	seg   string // the path segment: "issues", "merge_requests"
	noun  string // "issue", "merge request"
	sigil string // "#" for issues, "!" for merge requests
}

var (
	issueKind = itemKind{seg: "issues", noun: "issue", sigil: "#"}
	mrKind    = itemKind{seg: "merge_requests", noun: "merge request", sigil: "!"}
)

// route is the item's route template.
func (k itemKind) route(suffix string) string {
	return "/projects/{project}/" + k.seg + "/{iid}" + suffix
}

// name is "issue #12 of project 42".
func (k itemKind) name(r ItemRef) string {
	return k.noun + " " + k.sigil + strconv.FormatInt(r.IID, 10) + " of project " + strconv.FormatInt(r.Project, 10)
}

// summary is the summary template's item part.
func (k itemKind) summary() string {
	return k.noun + " " + k.sigil + "{iid} of GitLab project {project}"
}

// invalid is a refusal before anything is sent: the kit's invalid_input, whose reason (fixed text) the caller sees.
// A *kit.Error would be a service error, and the gateway never shows a service's own text.
func invalid(msg string) *kit.CallError {
	return &kit.CallError{Code: problem.InvalidInput, Reason: msg}
}

// put sends the item's PUT with body and projects the answer.
func put[R, Out any](ctx kit.Ctx, k itemKind, r ItemRef, body any, project func(R) Out) (Out, error) {
	var raw R
	if err := do(ctx, ctx.Request("PUT", k.route(""), r.path(), kit.JSON(body)), &raw); err != nil {
		var zero Out
		return zero, err
	}
	return project(raw), nil
}

// --- close and reopen ---

// StateIn closes or reopens an issue or merge request.
type StateIn struct {
	ItemRef
}

// stateOp builds a close (event "close") or reopen (event "reopen") op: PUT {"state_event": event}. Closing an
// issue that is already closed, or reopening an open one, changes nothing and answers the item as it is. A merge
// request that is merged can't be reopened or closed; GitLab answers it unchanged, so the output says so.
func stateOp[R, Out any](k itemKind, id, title, event string, project func(R) Out) kit.Op[StateIn, Out] {
	verb := map[string]string{"close": "Close", "reopen": "Reopen"}[event]
	return kit.Op[StateIn, Out]{
		ID: id, Version: 1, Title: title, Summary: verb + " " + k.summary(), Targets: projectTargets,
		Preview: func(_ kit.Ctx, in StateIn) (kit.Preview, error) {
			return kit.Preview{
				Text:      verb + " " + k.name(in.ItemRef),
				RiskNotes: []string{"GitLab notifies the " + k.noun + "'s participants; it can be undone by " + undo(event) + "."},
			}, nil
		},
		Run: func(ctx kit.Ctx, in StateIn) (Out, error) {
			return put(ctx, k, in.ItemRef, map[string]string{"state_event": event}, project)
		},
	}
}

func undo(event string) string {
	if event == "close" {
		return "reopening it"
	}
	return "closing it again"
}

// --- labels ---

// LabelsIn adds and removes labels of an issue or merge request.
type LabelsIn struct {
	ItemRef
	Add    []string `json:"add,omitempty" kelso:"free_text" doc:"Labels to add (no commas or control characters), at most the connection's max_items. A label the project doesn't have is created." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\x2C\\x00-\\x1f\\x7f]+$"`
	Remove []string `json:"remove,omitempty" doc:"Labels to remove (no commas or control characters), at most the connection's max_items." jsonschema:"minLength=1,maxLength=255,pattern=^[^\\x2C\\x00-\\x1f\\x7f]+$"`
}

// labelsOp builds a labels op: PUT {"add_labels": "a,b", "remove_labels": "c"}. Labels not named keep their state.
func labelsOp[R, Out any](k itemKind, id, title string, project func(R) Out) kit.Op[LabelsIn, Out] {
	return kit.Op[LabelsIn, Out]{
		ID: id, Version: 1, Title: title, Summary: "Change the labels of " + k.summary(), Targets: projectTargets,
		Preview: func(ctx kit.Ctx, in LabelsIn) (kit.Preview, error) {
			if err := checkLabels(ctx, in); err != nil {
				return kit.Preview{}, err
			}
			lines := []string{"Change the labels of " + k.name(in.ItemRef)}
			if len(in.Add) > 0 {
				lines = append(lines, "Add: "+quoteLabels(in.Add))
			}
			if len(in.Remove) > 0 {
				lines = append(lines, "Remove: "+quoteLabels(in.Remove))
			}
			return kit.Preview{Text: strings.Join(lines, "\n"),
				RiskNotes: []string{"A label the project doesn't have yet is created, visible to everyone who can see the project."}}, nil
		},
		Run: func(ctx kit.Ctx, in LabelsIn) (Out, error) {
			if err := checkLabels(ctx, in); err != nil {
				var zero Out
				return zero, err
			}
			body := map[string]string{}
			if len(in.Add) > 0 {
				body["add_labels"] = joinLabels(in.Add)
			}
			if len(in.Remove) > 0 {
				body["remove_labels"] = joinLabels(in.Remove)
			}
			return put(ctx, k, in.ItemRef, body, project)
		},
	}
}

// checkLabels refuses a change that names no label or more than the connection's max_items to add or to remove,
// adds and removes the same one, or names a label with a character that isn't printable (controls, line and
// paragraph separators, bidi and other format characters): a label reaches a preview line, where a newline or a
// reordering mark could forge another line for the approver.
func checkLabels(ctx kit.Ctx, in LabelsIn) error {
	if len(in.Add) == 0 && len(in.Remove) == 0 {
		return invalid("name labels to add or remove")
	}
	if err := checkItems(ctx, "add", len(in.Add)); err != nil {
		return err
	}
	if err := checkItems(ctx, "remove", len(in.Remove)); err != nil {
		return err
	}
	for _, l := range slices.Concat(in.Add, in.Remove) {
		if !printableLabel(l) {
			return invalid("a label name has a control, separator or formatting character")
		}
	}
	for _, a := range in.Add {
		if slices.Contains(in.Remove, a) {
			return invalid("a label can't be both added and removed")
		}
	}
	return nil
}

// printableLabel reports whether a label name is non-empty valid UTF-8 of printable characters and spaces only.
func printableLabel(l string) bool {
	if l == "" || !utf8.ValidString(l) {
		return false
	}
	for _, r := range l {
		if r != ' ' && !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

// quoteLabels renders label names for a preview line, each quoted, so a name can't pass for the line's punctuation.
func quoteLabels(ls []string) string {
	q := make([]string, 0, len(ls))
	for _, l := range ls {
		q = append(q, strconv.Quote(l))
	}
	return strings.Join(q, ", ")
}

// joinLabels is GitLab's comma-separated label list (the input patterns refuse commas).
func joinLabels(ls []string) string { return strings.Join(ls, ",") }

// --- assignees ---

// AssigneesIn sets the assignees of an issue or merge request.
type AssigneesIn struct {
	ItemRef
	AssigneeIDs []int64 `json:"assignee_ids" kelso:"summary" doc:"Numeric user ids of the new assignees, at most the connection's max_items; they replace the current ones. An empty list unassigns everyone." jsonschema:"minimum=1,maximum=9007199254740991"`
}

// assigneesOp builds an assignees op: PUT {"assignee_ids": […]}, which replaces the assignees.
func assigneesOp[R, Out any](k itemKind, id, title string, project func(R) Out) kit.Op[AssigneesIn, Out] {
	return kit.Op[AssigneesIn, Out]{
		ID: id, Version: 1, Title: title, Summary: "Set the assignees of " + k.summary() + " to {assignee_ids}",
		Targets: projectTargets,
		Preview: func(ctx kit.Ctx, in AssigneesIn) (kit.Preview, error) {
			if err := checkItems(ctx, "assignee_ids", len(in.AssigneeIDs)); err != nil {
				return kit.Preview{}, err
			}
			text := "Unassign everyone from " + k.name(in.ItemRef)
			if len(in.AssigneeIDs) > 0 {
				ids := make([]string, 0, len(in.AssigneeIDs))
				for _, id := range in.AssigneeIDs {
					ids = append(ids, strconv.FormatInt(id, 10))
				}
				text = fmt.Sprintf("Set the assignees of %s to the users with ids %s (replacing the current ones)",
					k.name(in.ItemRef), strings.Join(ids, ", "))
			}
			return kit.Preview{Text: text, RiskNotes: []string{"GitLab notifies the new assignees."}}, nil
		},
		Run: func(ctx kit.Ctx, in AssigneesIn) (Out, error) {
			if err := checkItems(ctx, "assignee_ids", len(in.AssigneeIDs)); err != nil {
				var zero Out
				return zero, err
			}
			ids := in.AssigneeIDs
			if ids == nil {
				ids = []int64{}
			}
			return put(ctx, k, in.ItemRef, map[string][]int64{"assignee_ids": ids}, project)
		},
	}
}

// --- award emoji ---

// ReactIn awards an emoji to an issue or merge request.
type ReactIn struct {
	ItemRef
	Name string `json:"name" kelso:"summary" doc:"The emoji's name without colons, as GitLab names it: thumbsup, tada, eyes." jsonschema:"minLength=1,maxLength=64,pattern=^[a-z0-9_+-]+$"`
}

// Award is an award emoji.
type Award struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	User      string `json:"user"`
	CreatedAt string `json:"created_at,omitempty"`
}

type glAward struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	User      glUser `json:"user"`
	CreatedAt string `json:"created_at"`
}

// reactOp builds a react op: POST {"name": …} to the item's award_emoji. A second award of the same emoji by the
// same user is conflict (ErrorFor).
func reactOp(k itemKind, id, title string) kit.Op[ReactIn, Award] {
	return kit.Op[ReactIn, Award]{
		ID: id, Version: 1, Title: title, Summary: "React :{name}: to " + k.summary(), Targets: projectTargets,
		Preview: func(_ kit.Ctx, in ReactIn) (kit.Preview, error) {
			return kit.Preview{Text: "React :" + in.Name + ": to " + k.name(in.ItemRef),
				RiskNotes: []string{"Visible to everyone who can see the " + k.noun + "."}}, nil
		},
		Run: func(ctx kit.Ctx, in ReactIn) (Award, error) {
			var a glAward
			err := do(ctx, ctx.Request("POST", k.route("/award_emoji"), in.path(), kit.JSON(map[string]string{"name": in.Name})), &a)
			if err != nil {
				return Award{}, err
			}
			return Award{ID: a.ID, Name: a.Name, User: a.User.Username, CreatedAt: a.CreatedAt}, nil
		},
	}
}
