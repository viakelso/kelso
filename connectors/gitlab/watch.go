package gitlab

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Watch kinds (09 Watch specs, 23 Per connector). The broker polls with the manifest's poll specs and runs no code
// of this package; the gateway calls Canonicalize when a watch is created and Normalize on each page of an accepted
// batch.
//
//	gitlab.issue.changed  issues of a project by updated_after: issue.created, issue.updated, issue.closed
//	gitlab.mr.changed     merge requests of a project by updated_after: pull.created, pull.updated, pull.closed, pull.merged
//	gitlab.note.created   new notes on a project's issues and merge requests: issue.commented, pull.commented
//	gitlab.todo.changed   new to-dos of the account: notification.mentioned, notification.review_requested,
//	                      notification.updated
//
// The issue and merge request kinds watch a project, the account's involvement (assignee, author; reviewer for
// merge requests) across its projects, or both: the same arguments as their list ops, each shape polled with its
// own request (the manifest's variants).
//
// What a poll sees is an item's current state, not the change that led to it, so the normalisers classify by state
// and times: an item whose created_at equals its updated_at (within a second) was created; a closed (merged) item
// whose closed_at (merged_at) is within ChangeWindow of its updated_at was closed (merged) by that change; anything
// else is an update. A reopen can't be told from an update (GitLab clears closed_at), so it is an update, and so is a
// state the vocabulary doesn't know (a locked merge request), with "state" in changes. GitLab's lists don't show
// deleted items, so no kind reports deletions. Each event's version is the item's updated_at (created_at for
// notes) as GitLab wrote it: equal versions give one event id.

// Watch kind names.
const (
	KindIssueChanged = "gitlab.issue.changed"
	KindMRChanged    = "gitlab.mr.changed"
	KindNoteCreated  = "gitlab.note.created"
	KindTodoChanged  = "gitlab.todo.changed"
)

// Item types (the read ops' manifest identity types).
const (
	ItemIssue = "gitlab.issue"
	ItemMR    = "gitlab.mr"
	ItemNote  = "gitlab.note"
	ItemTodo  = "gitlab.todo"
)

// Event types of the to-do kind (pkg/latency's vocabulary).
const (
	EventNotifMentioned      = "notification.mentioned"
	EventNotifReviewRequired = "notification.review_requested"
	EventNotifUpdated        = "notification.updated"
)

// ChangeWindow is how close closed_at or merged_at must be to updated_at for a version to be the close or the merge.
const ChangeWindow = 5 * time.Second

// ErrPage is returned by Normalize for a page that is not a successful JSON list: the batch carries something the
// poll spec can't have produced. Items within a list that don't parse are skipped instead.
var ErrPage = errors.New("gitlab: a watch page is not a JSON list of items")

// Watches returns the connector's watch kinds, in the manifest's order.
func Watches() []kit.WatchKind {
	return []kit.WatchKind{issueWatch, mrWatch, noteWatch, todoWatch}
}

const projectDoc = `"description":"Numeric project id, as the project's overview page shows it (not its path)."`

// projectArgsSchema is the note kind's arguments' JSON Schema: the project, by numeric id.
var projectArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"project":{"type":"integer","minimum":1,"maximum":9007199254740991,` + projectDoc + `}},` +
	`"required":["project"],"additionalProperties":false}`)

// involvementArgsSchema is the issue and merge request kinds' arguments' JSON Schema: a project, an involvement of
// the account, or both. account is the reviewer's numeric user id, which Canonicalize fills from the connection's
// pinned account (a given one must be that account).
func involvementArgsSchema(involvements string, account bool) json.RawMessage {
	acct := ""
	if account {
		acct = `,"account":{"type":"integer","minimum":1,"maximum":9007199254740991,` +
			`"description":"With involvement reviewer: the connection's account's numeric user id (filled in when absent)."}`
	}
	return json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
		`"properties":{"project":{"type":"integer","minimum":1,"maximum":9007199254740991,` + projectDoc + `},` +
		`"involvement":{"enum":[` + involvements + `],"description":"Only items the connection's account is involved in this way."}` +
		acct + `},"minProperties":1,"additionalProperties":false}`)
}

// noArgsSchema is the JSON Schema of a kind without arguments.
var noArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object","additionalProperties":false}`)

// watchKind is one of the kinds: its spec (with its arguments' schema), its argument canonicaliser and its per-item
// normaliser.
type watchKind struct {
	spec  kit.WatchSpec
	canon func(ctx kit.Ctx, args map[string]any) (map[string]any, error)
	// item turns one raw list element into an event; false skips it.
	item func(raw json.RawMessage) (kit.Event, bool)
}

func (w watchKind) Spec() kit.WatchSpec {
	s := w.spec
	s.Args = append(json.RawMessage(nil), w.spec.Args...)
	s.Events = append([]string(nil), w.spec.Events...)
	return s
}

// Canonicalize checks and canonicalises a watch's arguments; anything it doesn't accept is invalid_input. It never
// calls the service: a project path is not resolved (see CanonicalProject).
func (w watchKind) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	return w.canon(ctx, args)
}

// canonProject accepts {"project": id}, the id as a JSON number or a decimal string, and returns {"project": id}
// with the id as an int64.
func canonProject(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	for k := range args {
		if k != "project" {
			return nil, invalid("unknown watch argument; the only one is project")
		}
	}
	id, ok := projectArg(args["project"])
	if !ok {
		return nil, invalid("project is a numeric project id")
	}
	return map[string]any{"project": id}, nil
}

// canonInvolvement returns the canonicaliser of a kind that takes {project?, involvement?, account?}: at least one
// of project and involvement; an involvement of the kind's set; account only with reviewer, and then always the
// connection's pinned account (filled in when absent, refused when it names another user, target_unresolved when the
// connection's account isn't known). The result has the same keys as the request variant it selects.
func canonInvolvement(involvements ...string) func(kit.Ctx, map[string]any) (map[string]any, error) {
	return func(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
		out := map[string]any{}
		for k, v := range args {
			switch k {
			case "project":
				id, ok := projectArg(v)
				if !ok {
					return nil, invalid("project is a numeric project id")
				}
				out["project"] = id
			case "involvement":
				s, ok := v.(string)
				if !ok || !slices.Contains(involvements, s) {
					return nil, invalid("involvement is one of " + strings.Join(involvements, ", "))
				}
				out["involvement"] = s
			case "account":
				if args["involvement"] != InvolvementReviewer {
					return nil, invalid("account is only for involvement reviewer")
				}
			default:
				return nil, invalid("unknown watch argument; the arguments are project, involvement and account")
			}
		}
		if len(out) == 0 {
			return nil, errNoScope
		}
		if out["involvement"] == InvolvementReviewer {
			var given int64
			if v, ok := args["account"]; ok {
				if given, ok = projectArg(v); !ok {
					return nil, invalid("account is a numeric user id")
				}
			}
			id, err := reviewer(ctx, given)
			if err != nil {
				return nil, err
			}
			out["account"] = id
		}
		return out, nil
	}
}

// canonNoArgs accepts only the empty arguments.
func canonNoArgs(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	if len(args) != 0 {
		return nil, invalid("this watch kind takes no arguments")
	}
	return map[string]any{}, nil
}

// projectArg reads a project id from a decoded JSON value.
func projectArg(v any) (int64, bool) {
	switch t := v.(type) {
	case int64:
		return t, t > 0 && t <= maxProjectID
	case int:
		return int64(t), t > 0 && int64(t) <= maxProjectID
	case float64:
		if t != math.Trunc(t) || t < 1 || t > maxProjectID {
			return 0, false
		}
		return int64(t), true
	case json.Number:
		return parseID(t.String())
	case string:
		return parseID(t)
	}
	return 0, false
}

// Normalize turns one raw page (a JSON list as the poll returned it) into events, in the page's order. It never
// calls the service. A page that is not a successful JSON list is ErrPage; list elements that don't parse or lack
// an id or a valid time are unusable (kit.UnusableItem); those that aren't the kind's items are left out.
func (w watchKind) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status == 304 {
		return nil, nil
	}
	if page.Status != 0 && (page.Status < 200 || page.Status > 299) {
		return nil, ErrPage
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(bytes.TrimSpace(page.Body), &raws); err != nil {
		return nil, ErrPage
	}
	events := make([]kit.Event, 0, len(raws))
	for _, r := range raws {
		if ev, ok := w.item(r); ok {
			events = append(events, ev)
		}
	}
	return events, nil
}

// --- times ---

// glTime parses GitLab's ISO 8601 times ("2026-01-15T09:30:00.000Z", or with an offset).
func glTime(s string) (time.Time, bool) {
	if s == "" || len(s) > 40 {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return time.Time{}, false
	}
	return t.UTC(), true
}

// near reports whether a time string is within d of t.
func near(s *string, t time.Time, d time.Duration) bool {
	if s == nil {
		return false
	}
	at, ok := glTime(*s)
	if !ok {
		return false
	}
	diff := t.Sub(at)
	return diff >= -d && diff <= d
}

// itemJSON projects an item at the standard preset and encodes it.
func itemJSON[T any](v T) (json.RawMessage, bool) {
	kit.Project(&v, kit.FieldsStandard)
	b, err := json.Marshal(v)
	return b, err == nil
}

func actorOf(u *glUser) *kit.Actor {
	if u == nil || u.ID == 0 {
		return nil
	}
	return &kit.Actor{ID: strconv.FormatInt(u.ID, 10), Name: u.Username}
}

// --- gitlab.issue.changed ---

// glIssueEvent is an issue as the poll reads it, with who closed it.
type glIssueEvent struct {
	glIssue
	ClosedBy *glUser `json:"closed_by"`
}

var issueWatch = watchKind{
	spec: kit.WatchSpec{Kind: KindIssueChanged, Op: "gitlab.issue.list@1", Item: ItemIssue,
		Args:   involvementArgsSchema(`"assignee","author"`, false),
		Events: []string{"issue.created", "issue.updated", "issue.closed"}},
	canon: canonInvolvement(InvolvementAssignee, InvolvementAuthor),
	item: func(raw json.RawMessage) (kit.Event, bool) {
		var is glIssueEvent
		if json.Unmarshal(raw, &is) != nil || is.ID <= 0 {
			return kit.UnusableItem(), true
		}
		updated, ok1 := glTime(is.UpdatedAt)
		_, ok2 := glTime(is.CreatedAt)
		if !ok1 || !ok2 {
			return kit.UnusableItem(), true
		}
		ev := kit.Event{Type: "issue.updated", Version: is.UpdatedAt, Time: updated,
			Subject: kit.Subject{Type: ItemIssue, ID: strconv.FormatInt(is.ID, 10), URL: is.WebURL, Title: is.Title}}
		switch {
		case is.State == "closed" && near(is.ClosedAt, updated, ChangeWindow):
			ev.Type, ev.Changes, ev.Actor = "issue.closed", []string{"state"}, actorOf(is.ClosedBy)
			if is.MovedToID != nil {
				ev.Changes = append(ev.Changes, "moved_to")
			}
		case is.State == "opened" && near(&is.CreatedAt, updated, time.Second):
			ev.Type, ev.Actor = "issue.created", actorOf(&is.Author)
		case is.State != "opened" && is.State != "closed":
			ev.Changes = []string{"state"}
		}
		item, ok := itemJSON(summarizeIssue(is.glIssue))
		if !ok {
			return kit.UnusableItem(), true
		}
		ev.Item = item
		return ev, true
	},
}

// --- gitlab.mr.changed ---

// glMREvent is a merge request as the poll reads it, with who merged or closed it.
type glMREvent struct {
	glMR
	MergeUser *glUser `json:"merge_user"`
	MergedBy  *glUser `json:"merged_by"` // deprecated by GitLab in favour of merge_user
	ClosedBy  *glUser `json:"closed_by"`
}

var mrWatch = watchKind{
	spec: kit.WatchSpec{Kind: KindMRChanged, Op: "gitlab.mr.list@1", Item: ItemMR,
		Args:   involvementArgsSchema(`"assignee","author","reviewer"`, true),
		Events: []string{"pull.created", "pull.updated", "pull.closed", "pull.merged"}},
	canon: canonInvolvement(InvolvementAssignee, InvolvementAuthor, InvolvementReviewer),
	item: func(raw json.RawMessage) (kit.Event, bool) {
		var m glMREvent
		if json.Unmarshal(raw, &m) != nil || m.ID <= 0 {
			return kit.UnusableItem(), true
		}
		updated, ok1 := glTime(m.UpdatedAt)
		_, ok2 := glTime(m.CreatedAt)
		if !ok1 || !ok2 {
			return kit.UnusableItem(), true
		}
		ev := kit.Event{Type: "pull.updated", Version: m.UpdatedAt, Time: updated,
			Subject: kit.Subject{Type: ItemMR, ID: strconv.FormatInt(m.ID, 10), URL: m.WebURL, Title: m.Title}}
		switch {
		case m.State == "merged" && near(m.MergedAt, updated, ChangeWindow):
			ev.Type, ev.Changes = "pull.merged", []string{"state"}
			ev.Actor = actorOf(m.MergeUser)
			if ev.Actor == nil {
				ev.Actor = actorOf(m.MergedBy)
			}
		case m.State == "closed" && near(m.ClosedAt, updated, ChangeWindow):
			ev.Type, ev.Changes, ev.Actor = "pull.closed", []string{"state"}, actorOf(m.ClosedBy)
		case m.State == "opened" && near(&m.CreatedAt, updated, time.Second):
			ev.Type, ev.Actor = "pull.created", actorOf(&m.Author)
		case m.State != "opened" && m.State != "closed" && m.State != "merged":
			ev.Changes = []string{"state"}
		}
		item, ok := itemJSON(summarizeMR(m.glMR))
		if !ok {
			return kit.UnusableItem(), true
		}
		ev.Item = item
		return ev, true
	},
}

// --- gitlab.note.created ---

// The note kind's listing is descending (sort=desc): GitLab's event list can't be filtered by a time (after has day
// precision and excludes the whole day), and ascending it would start at the project's oldest note. The broker reads
// the newest pages, takes the newest created_at as the since cursor, drops what its seen-set and the cursor say it
// delivered, and marks a gap when it stops at pages.max or the oldest note it read is still newer than the committed
// cursor (cursor.order: descending), so a burst or a late poll is a gap event, never silent loss.

var noteWatch = watchKind{
	spec: kit.WatchSpec{Kind: KindNoteCreated, Op: "gitlab.note.list@1", Item: ItemNote, Args: projectArgsSchema,
		Events: []string{"issue.commented", "pull.commented"}},
	canon: canonProject,
	item: func(raw json.RawMessage) (kit.Event, bool) {
		var e glEvent
		if json.Unmarshal(raw, &e) != nil {
			return kit.UnusableItem(), true
		}
		if !strings.HasPrefix(e.ActionName, "commented") || e.Note != nil && e.Note.NoteableType != "" && noteOn(e.Note.NoteableType) == "" {
			return kit.Event{}, false // no comment, or one on what the kind doesn't report (a commit, a snippet)
		}
		at, ok := glTime(e.CreatedAt)
		if !ok {
			return kit.UnusableItem(), true
		}
		a, ok := activity(e)
		if !ok {
			return kit.UnusableItem(), true
		}
		typ := "issue.commented"
		if a.Note.On == NoteOnMR {
			typ = "pull.commented"
		}
		author := e.Author
		if e.Note.Author.ID != 0 {
			author = e.Note.Author
		}
		item, ok := itemJSON(a)
		if !ok {
			return kit.UnusableItem(), true
		}
		return kit.Event{Type: typ, Version: e.CreatedAt, Time: at, Actor: actorOf(&author),
			Subject: kit.Subject{Type: ItemNote, ID: strconv.FormatInt(a.Note.ID, 10), Title: a.Title}, Item: item}, true
	},
}

// --- gitlab.todo.changed ---

// todoEvent classifies a to-do by why it was raised: a mention or a direct address is notification.mentioned, a
// review request or a required approval notification.review_requested, anything else (an assignment, a failed
// pipeline, an unmergeable merge request, …) notification.updated.
func todoEvent(action string) string {
	switch action {
	case "mentioned", "directly_addressed":
		return EventNotifMentioned
	case "review_requested", "approval_required":
		return EventNotifReviewRequired
	}
	return EventNotifUpdated
}

// todoWatch reports each to-do of the account's when it is raised. Its version is created_at, so a to-do marked
// done (which moves updated_at) is not reported again; the poll lists pending to-dos only.
var todoWatch = watchKind{
	spec: kit.WatchSpec{Kind: KindTodoChanged, Op: "gitlab.todo.list@1", Item: ItemTodo, Args: noArgsSchema,
		Events: []string{EventNotifMentioned, EventNotifReviewRequired, EventNotifUpdated}},
	canon: canonNoArgs,
	item: func(raw json.RawMessage) (kit.Event, bool) {
		var t glTodo
		if json.Unmarshal(raw, &t) != nil || t.ID <= 0 {
			return kit.UnusableItem(), true
		}
		at, ok := glTime(t.CreatedAt)
		if !ok {
			return kit.UnusableItem(), true
		}
		item, ok := itemJSON(projectTodo(t))
		if !ok {
			return kit.UnusableItem(), true
		}
		return kit.Event{Type: todoEvent(t.ActionName), Version: t.CreatedAt, Time: at, Actor: actorOf(&t.Author),
			Subject: kit.Subject{Type: ItemTodo, ID: strconv.FormatInt(t.ID, 10), URL: t.TargetURL, Title: t.Target.Title},
			Item:    item}, true
	},
}
