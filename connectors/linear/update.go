package linear

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// --- linear.issue.update ---
//
// The field update of an issue (09 Field updates): one issueUpdate mutation whose inline input names every field
// the op can set, each from its own scalar variable, so the pinned document fixes what a grant can change (team,
// parent, project and the rest are not in it); a field whose variable is left out stays unset. The fields object
// takes IssueUpdateInput's own names. Linear's API takes no precondition on a write, so the op reads the issue
// (linear.issue.get) for the approval statement, which shows each field's value then and the value it gets, and
// again in Run: fields that already have the value are left out of the mutation, and when none differs the update
// succeeds without a write (a retry of one that went through); otherwise if_updated_at, which the input requires and
// the statement carries, refuses the write when the issue changed since it was read. The statement names the state,
// the assignee and the labels it sets (linear.state.list, linear.user.list, linear.label.list: one page of each, the
// largest Linear serves; an id on none of them is refused when the list is whole, and shown without its name when
// it isn't). The estimate is not a field of this update: the issue reads don't carry it, so a retry couldn't tell an
// estimate already set from one to send.

// IssueFields are the fields linear.issue.update sets, by IssueUpdateInput's names. Each member is optional; null
// clears the fields that can be empty.
type IssueFields struct {
	Title       json.RawMessage `json:"title,omitempty" kelso:"free_text" doc:"The title: a string of 1 to 255 characters. Can't be cleared."`
	Description json.RawMessage `json:"description,omitempty" kelso:"free_text" doc:"The description (Markdown; @mentions notify people): a string; null clears it (sent as \"\", which is what clears a description on Linear)."`
	DueDate     json.RawMessage `json:"dueDate,omitempty" doc:"The due date, YYYY-MM-DD; null removes it."`
	StateID     json.RawMessage `json:"stateId,omitempty" doc:"A workflow state id of the issue's team (linear.state.list). Can't be cleared; a completed or canceled state closes the issue."`
	AssigneeID  json.RawMessage `json:"assigneeId,omitempty" doc:"The user id to assign (linear.user.list); null removes the assignee."`
	Priority    json.RawMessage `json:"priority,omitempty" doc:"0 (no priority), 1 (urgent), 2 (high), 3 (medium) or 4 (low). Can't be cleared: 0 is no priority."`
	LabelIDs    json.RawMessage `json:"labelIds,omitempty" doc:"The issue's labels: label ids (linear.label.list), at most the connection's max_items. They replace the current labels; null or [] removes them all."`
}

// IssueUpdateIn sets fields of an issue.
type IssueUpdateIn struct {
	IssueRef
	Fields      IssueFields `json:"fields" doc:"The fields to set, by Linear's IssueUpdateInput names: title, description, dueDate, stateId, assigneeId, priority, labelIds. A field left out is left alone; null clears it where it can be empty."`
	IfUpdatedAt string      `json:"if_updated_at" kelso:"summary" doc:"The item's last-update time as you read it (its updated_at), required: the approval statement carries it, and the update is refused with conflict, nothing sent, if the item changed since (unless every field already has its value: then nothing is sent and the update succeeds)." jsonschema:"minLength=1,maxLength=64,format=date-time"`
}

// IssueUpdateResult is what linear.issue.update returns: the issue after the update and the fields it sent ([]
// when every field already had its value and nothing was sent).
type IssueUpdateResult struct {
	Issue   Issue    `json:"issue"`
	Changed []string `json:"changed"`
}

// docIssueUpdate is the field update's mutation: every settable field inline, each from one variable.
var docIssueUpdate = issueUpdateDoc("IssueUpdate",
	`$title: String, $description: String, $dueDate: TimelessDate, $stateId: String, $assigneeId: String, `+
		`$priority: Int, $labelIds: [String!]`,
	`title: $title, description: $description, dueDate: $dueDate, stateId: $stateId, assigneeId: $assigneeId, `+
		`priority: $priority, labelIds: $labelIds`)

// maxIssueTitle is Linear's title bound.
const maxIssueTitle = 255

// issueField is one checked field: its variable value (nil clears) and its preview rendering.
type issueField struct {
	name  string
	value any
	after string
}

// planIssueUpdate checks the fields beyond the schema and decodes them, in IssueUpdateInput's order.
func planIssueUpdate(ctx kit.Ctx, f IssueFields) ([]issueField, error) {
	var out []issueField
	str := func(name string, v json.RawMessage, nullable bool, want string, ok func(string) bool, render func(string) string) error {
		if v == nil {
			return nil
		}
		if kit.IsNull(v) {
			if !nullable {
				return kit.FieldError(name, "can't be cleared")
			}
			out = append(out, issueField{name: name, after: "(none)"})
			return nil
		}
		var s string
		if err := kit.DecodeField(name, v, &s, want); err != nil {
			return err
		}
		if !ok(s) {
			return kit.FieldError(name, want)
		}
		out = append(out, issueField{name: name, value: s, after: render(s)})
		return nil
	}
	isUUID := func(s string) bool { return uuidRE.MatchString(s) }
	plain := func(s string) string { return s }
	if err := str("title", f.Title, false, "a string of 1 to 255 characters, not blank",
		func(s string) bool { return strings.TrimSpace(s) != "" && utf8.RuneCountInString(s) <= maxIssueTitle }, quoteText); err != nil {
		return nil, err
	}
	if err := str("description", f.Description, true, "a string, or null", utf8.ValidString, quoteText); err != nil {
		return nil, err
	}
	if n := len(out); n > 0 && out[n-1].name == "description" && out[n-1].value == nil {
		// Linear ignores a null description; "" is what clears it.
		out[n-1].value, out[n-1].after = "", "(empty)"
	}
	if err := str("dueDate", f.DueDate, true, "a date YYYY-MM-DD, or null", func(s string) bool {
		_, err := time.Parse(time.DateOnly, s)
		return err == nil
	}, plain); err != nil {
		return nil, err
	}
	if err := str("stateId", f.StateID, false, "a workflow state id", isUUID, plain); err != nil {
		return nil, err
	}
	if err := str("assigneeId", f.AssigneeID, true, "a user id, or null", isUUID, plain); err != nil {
		return nil, err
	}
	if v := f.Priority; v != nil {
		if kit.IsNull(v) {
			return nil, kit.FieldError("priority", "can't be cleared: 0 is no priority")
		}
		var p int
		if err := kit.DecodeField("priority", v, &p, "0, 1, 2, 3 or 4"); err != nil || p < 0 || p > 4 {
			return nil, kit.FieldError("priority", "0, 1, 2, 3 or 4")
		}
		out = append(out, issueField{name: "priority", value: p, after: priorityText(p)})
	}
	if v := f.LabelIDs; v != nil {
		ids := []string{}
		if !kit.IsNull(v) {
			if err := kit.DecodeField("labelIds", v, &ids, "a list of label ids, or null"); err != nil {
				return nil, err
			}
		}
		for _, id := range ids {
			if !isUUID(id) {
				return nil, kit.FieldError("labelIds", "a list of label ids, or null")
			}
		}
		if err := checkItems(ctx, "fields.labelIds", len(ids)); err != nil {
			return nil, err
		}
		ids = sortedIDs(ids)
		after := strings.Join(ids, ", ")
		if after == "" {
			after = "(none)"
		}
		out = append(out, issueField{name: "labelIds", value: ids, after: after})
	}
	if len(out) == 0 {
		return nil, kit.NoFields()
	}
	return out, nil
}

func sortedIDs(ids []string) []string {
	out := slices.Clone(ids)
	slices.Sort(out)
	return slices.Compact(out)
}

// priorityNames are Linear's names of its fixed priority values (IssueUpdateInput's priority: 0 to 4).
var priorityNames = []string{"No priority", "Urgent", "High", "Medium", "Low"}

// priorityText renders a priority for a preview: the number sent with Linear's name for it.
func priorityText(p int) string {
	if p >= 0 && p < len(priorityNames) {
		return strconv.Itoa(p) + " (" + priorityNames[p] + ")"
	}
	return strconv.Itoa(p)
}

// quoteText renders a text whole, Go-quoted so newlines and control characters show as escapes: an approver signs
// the value that is sent, so it is never cut.
func quoteText(s string) string { return strconv.Quote(strings.ToValidUTF8(s, "�")) }

// current is a field's value on the issue as read, rendered for a preview, and whether the planned value differs.
func current(is Issue, f issueField) (before string, differs bool) {
	switch f.name {
	case "title":
		return quoteText(is.Title), f.value != is.Title
	case "description":
		v, _ := f.value.(string)
		if is.Description == "" {
			return "(empty)", v != ""
		}
		return quoteText(is.Description), v != is.Description
	case "dueDate":
		v, _ := f.value.(string)
		if is.DueDate == "" {
			return "(none)", v != ""
		}
		return is.DueDate, v != is.DueDate
	case "stateId":
		return is.State.ID + " " + quoteText(is.State.Name), f.value != is.State.ID
	case "assigneeId":
		v, _ := f.value.(string)
		if is.Assignee == nil {
			return "(none)", v != ""
		}
		return is.Assignee.ID + " " + quoteText(is.Assignee.Name), v != is.Assignee.ID
	case "priority":
		return priorityText(is.Priority), f.value != is.Priority
	case "labelIds":
		var now []string
		names := map[string]string{}
		for _, l := range is.Labels {
			now = append(now, l.ID)
			names[l.ID] = l.Name
		}
		v, _ := f.value.([]string)
		return idsWithNames(sortedIDs(now), names), !slices.Equal(sortedIDs(now), v)
	}
	return "", true
}

// idsWithNames renders ids, each with its name when one was read, else marked (name not read).
func idsWithNames(ids []string, names map[string]string) string {
	if len(ids) == 0 {
		return "(none)"
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = id
		if n, ok := names[id]; ok {
			out[i] += " " + quoteText(n)
		} else {
			out[i] += " (name not read)"
		}
	}
	return strings.Join(out, ", ")
}

// checkLabelsRead refuses labelIds on an issue with more labels than its read returns: the update couldn't tell the
// labels it sets from those the issue has, nor show them.
func checkLabelsRead(is Issue, plan []issueField) error {
	if _, cut := is.Truncated["labels"]; !cut {
		return nil
	}
	if slices.ContainsFunc(plan, func(f issueField) bool { return f.name == "labelIds" }) {
		return kit.FieldError("labelIds", "the issue has more labels than its read returns; change them with linear.issue.labels.update")
	}
	return nil
}

// nameIDs renders the new state, assignee and labels with their names (nameRefs), refusing an id that is none.
func nameIDs(ctx kit.Ctx, team string, plan []issueField) error {
	for i := range plan {
		f := &plan[i]
		var ids []string
		switch v := f.value.(type) {
		case string:
			if f.name == "stateId" || f.name == "assigneeId" {
				ids = []string{v}
			}
		case []string:
			ids = v
		}
		if len(ids) == 0 {
			continue
		}
		after, rule, err := nameRefs(ctx, team, f.name, ids)
		if err != nil {
			return err
		}
		if rule != "" {
			return kit.FieldError(f.name, rule)
		}
		f.after = after
	}
	return nil
}

// nameRefs renders the ids one field of an issue names (stateId, assigneeId or labelIds, Linear's input names) with
// their names, from one page of the field's list (the largest Linear serves). An id on none is refused when the list
// is whole (wholeList; Linear would refuse it too): rule then says what it isn't. It is shown without a name, marked,
// when the list goes on or the run has no declared read left for it (kit.ReadsLeft).
func nameRefs(ctx kit.Ctx, team, field string, ids []string) (text, rule string, err error) {
	names := map[string]string{}
	whole := false
	page := kit.PageInput{Limit: 100}
	if !kit.CanRead(ctx, 1) {
		return idsWithNames(ids, names), "", nil
	}
	switch field {
	case "stateId":
		var p StatePage
		if err := kit.ReadOp(ctx, StateList.ID, StateListIn{PageInput: page, TeamIn: TeamIn{Team: team}}, &p); err != nil {
			return "", "", err
		}
		for _, s := range p.Items {
			names[s.ID] = s.Name
		}
		whole = wholeList(p.Next, p.PageState)
	case "assigneeId":
		var p kit.Page[User]
		if err := kit.ReadOp(ctx, UserList.ID, TeamListIn{PageInput: page}, &p); err != nil {
			return "", "", err
		}
		for _, u := range p.Items {
			names[u.ID] = u.Name
		}
		whole = wholeList(p.Next, p.PageState)
	case "labelIds":
		var p LabelPage
		if err := kit.ReadOp(ctx, LabelList.ID, StateListIn{PageInput: page, TeamIn: TeamIn{Team: team}}, &p); err != nil {
			return "", "", err
		}
		for _, l := range p.Items {
			names[l.ID] = l.Name
		}
		whole = wholeList(p.Next, p.PageState)
	}
	for _, id := range ids {
		if _, ok := names[id]; !ok && whole {
			return "", "not " + map[string]string{"stateId": "a workflow state of the issue's team (linear.state.list)",
				"assigneeId": "a user of the workspace (linear.user.list)",
				"labelIds":   "a label of the issue's team or the workspace (linear.label.list)"}[field], nil
		}
	}
	return idsWithNames(ids, names), "", nil
}

// wholeList reports whether a list page holds every item: no next, and nothing behind a cursor kelso can't carry
// or cut by the service (service_cap, service_timeout). Items it withheld (another team's, no usable id) are none an
// update could name.
func wholeList(next string, ps kit.PageState) bool {
	return next == "" && !ps.Incomplete.Has(kit.IncompleteServiceCap) && !ps.Incomplete.Has(kit.IncompleteServiceTimeout)
}

// readIssueForUpdate reads the issue whole with linear.issue.get, after its check that the identifier's team is the
// issue's (else not_found).
func readIssueForUpdate(ctx kit.Ctx, identifier string) (Issue, error) {
	var is Issue
	err := kit.ReadOp(ctx, IssueGet.ID, IssueGetIn{IssueRef: IssueRef{Issue: identifier}, View: kit.View{Fields: kit.FieldsFull}}, &is)
	if err != nil {
		return Issue{}, err
	}
	if !uuidRE.MatchString(is.ID) || is.Identifier != identifier {
		return Issue{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
	}
	return is, nil
}

// changes compares the plan with the issue: preview lines for every field, and the variables and names of those
// that differ.
func changes(is Issue, plan []issueField) ([]kit.FieldChange, map[string]any, []string) {
	var lines []kit.FieldChange
	vars := map[string]any{}
	var changed []string
	for _, f := range plan {
		before, differs := current(is, f)
		lines = append(lines, kit.FieldChange{Name: f.name, Before: before, After: f.after, Known: true})
		if differs {
			vars[f.name] = f.value
			changed = append(changed, f.name)
		}
	}
	return lines, vars, changed
}

// issueUpdateRuleFields are the update's computed targets: the issue's team, and the state and assignee it sets, so
// a rule on targets.state or targets.assignee holds as for linear.issue.state.update and .assignee.update.
func issueUpdateRuleFields(in IssueUpdateIn) map[string][]string {
	out := issueRuleFields(in.Issue)
	if out == nil {
		out = map[string][]string{}
	}
	for name, v := range map[string]json.RawMessage{"state": in.Fields.StateID, "assignee": in.Fields.AssigneeID} {
		var s string
		if v != nil && json.Unmarshal(v, &s) == nil && s != "" {
			out[name] = []string{s}
		}
	}
	return out
}

// IssueUpdate sets fields of an issue: title, description, due date, state, assignee, priority and labels. Fields that already have the value are not sent; when none differs nothing is (natural idempotency).
var IssueUpdate = kit.Op[IssueUpdateIn, IssueUpdateResult]{
	ID: "linear.issue.update", Version: 1, Title: "Update an issue",
	Summary:    "Update fields of Linear issue {issue} (if unchanged since {if_updated_at})",
	Targets:    targets("state", "assignee"),
	RuleFields: issueUpdateRuleFields,
	Preview: func(ctx kit.Ctx, in IssueUpdateIn) (kit.Preview, error) {
		plan, err := planIssueUpdate(ctx, in.Fields)
		if err != nil {
			return kit.Preview{}, err
		}
		is, err := readIssueForUpdate(ctx, in.Issue)
		if err != nil {
			return kit.Preview{}, err
		}
		if err := checkLabelsRead(is, plan); err != nil {
			return kit.Preview{}, err
		}
		if err := nameIDs(ctx, is.Team, plan); err != nil {
			return kit.Preview{}, err
		}
		lines, _, _ := changes(is, plan)
		head := "Update Linear issue " + in.Issue + " " + quoteText(is.Title) + ", as read at its update " + is.UpdatedAt
		if !kit.SameTime(in.IfUpdatedAt, is.UpdatedAt) {
			head += "; it changed since the caller read it (if_updated_at " + quoteTime(in.IfUpdatedAt) +
				"), so the update will be refused unless every field already has its value"
		}
		pv := kit.FieldsPreview(head, lines)
		pv.RiskNotes = []string{"A completed or canceled state closes the issue; labels replace the current ones.", writeNote}
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in IssueUpdateIn) (IssueUpdateResult, error) {
		plan, err := planIssueUpdate(ctx, in.Fields)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		is, err := readIssueForUpdate(ctx, in.Issue)
		if err != nil {
			return IssueUpdateResult{}, err
		}
		if err := checkLabelsRead(is, plan); err != nil {
			return IssueUpdateResult{}, err
		}
		_, vars, changed := changes(is, plan)
		if len(changed) == 0 {
			return IssueUpdateResult{Issue: is, Changed: []string{}}, nil
		}
		if err := kit.CheckUnchanged(in.IfUpdatedAt, is.UpdatedAt); err != nil {
			return IssueUpdateResult{}, err
		}
		// The approved write is the one its preview showed: an id the preview refused refuses it here too, nothing
		// sent.
		if err := nameIDs(ctx, is.Team, plan); err != nil {
			return IssueUpdateResult{}, err
		}
		var raw struct {
			Result struct {
				Success bool     `json:"success"`
				Issue   *lnIssue `json:"issue"`
			} `json:"issueUpdate"`
		}
		vars["id"] = is.ID
		if err := gql(ctx, docIssueUpdate, vars, &raw); err != nil {
			return IssueUpdateResult{}, err
		}
		if !raw.Result.Success || raw.Result.Issue == nil {
			return IssueUpdateResult{}, kit.ErrUpstreamBody
		}
		return IssueUpdateResult{Issue: projectIssue(*raw.Result.Issue), Changed: changed}, nil
	},
}

// quoteTime renders a caller's timestamp: as it is when it parses, else quoted.
func quoteTime(s string) string {
	if _, ok := kit.ParseTime(s); ok {
		return s
	}
	return quoteText(s)
}
