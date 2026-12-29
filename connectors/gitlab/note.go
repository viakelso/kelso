package gitlab

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

type glNote struct {
	ID           int64  `json:"id"`
	Body         string `json:"body"`
	Author       glUser `json:"author"`
	System       bool   `json:"system"`
	Internal     bool   `json:"internal"`
	Confidential bool   `json:"confidential"`  // the older name of internal
	NoteableType string `json:"noteable_type"` //nolint:misspell // GitLab's field name
	NoteableIID  *int64 `json:"noteable_iid"`  //nolint:misspell // GitLab's field name
	CreatedAt    string `json:"created_at"`
	UpdatedAt    string `json:"updated_at"`
}

// What a note is on, as Note.On names it.
const (
	NoteOnIssue = "issue"
	NoteOnMR    = "merge_request"
)

// noteOn maps the type GitLab gives a note's parent ("Issue", "MergeRequest") to NoteOnIssue or NoteOnMR, and
// anything else (commits, snippets, epics, designs) to "".
func noteOn(t string) string {
	switch t {
	case "Issue":
		return NoteOnIssue
	case "MergeRequest":
		return NoteOnMR
	}
	return ""
}

// Note is the projection of a note (a comment, or a system note GitLab writes for a change).
type Note struct {
	ID     int64  `json:"id"` // unique on the GitLab host; the item identity
	Author string `json:"author"`
	Body   string `json:"body"`
	// System notes are written by GitLab for changes ("added ~bug label"); their text still quotes what people
	// typed, so it is free text like any body.
	System bool `json:"system,omitempty"`
	// Internal notes are visible only to project members with at least the Reporter role.
	Internal  bool   `json:"internal,omitempty"`
	On        string `json:"on,omitempty"`  // NoteOnIssue or NoteOnMR
	IID       int64  `json:"iid,omitempty"` // the iid of the issue or merge request it is on
	ProjectID int64  `json:"project_id"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty" kelso:"view=full"`
}

func projectNote(n glNote, project int64) Note {
	out := Note{ID: n.ID, Author: n.Author.Username, Body: n.Body, System: n.System, Internal: n.Internal || n.Confidential,
		On: noteOn(n.NoteableType), ProjectID: project, CreatedAt: n.CreatedAt, UpdatedAt: n.UpdatedAt}
	if n.NoteableIID != nil {
		out.IID = *n.NoteableIID
	}
	return out
}

// --- note lists of one issue or merge request ---

// NoteListIn lists the notes of an issue or merge request.
type NoteListIn struct {
	kit.PageInput
	ItemRef
	kit.View
	Sort string `json:"sort,omitempty" kelso:"summary" doc:"asc (default, oldest first) or desc." jsonschema:"enum=asc|desc"`
}

func noteListOp(k itemKind, id, title string) kit.Op[NoteListIn, kit.Page[Note]] {
	return kit.Op[NoteListIn, kit.Page[Note]]{
		ID: id, Version: 1, Title: title, Summary: "List notes on " + k.summary(), Targets: projectTargets,
		Run: func(ctx kit.Ctx, in NoteListIn) (kit.Page[Note], error) {
			sort := in.Sort
			if sort == "" {
				sort = "asc"
			}
			opts := append(pageQuery(in.PageInput, 20), in.path(), kit.Query("order_by", "created_at"), kit.Query("sort", sort))
			raw, next, err := list[glNote](ctx, ctx.Request("GET", k.route("/notes"), opts...))
			if err != nil {
				return kit.Page[Note]{}, err
			}
			page := kit.Page[Note]{Items: make([]Note, 0, len(raw)), Next: next, Complete: true}
			for _, n := range raw {
				page.Items = append(page.Items, projectNote(n, in.Project))
			}
			return page, nil
		},
	}
}

// IssueNoteList lists the notes of an issue, oldest first, system notes included.
var IssueNoteList = noteListOp(issueKind, "gitlab.issue.note.list", "List notes on an issue")

// MRNoteList lists the notes of a merge request, oldest first, system notes and diff notes included.
var MRNoteList = noteListOp(mrKind, "gitlab.mr.note.list", "List notes on a merge request")

// --- adding a note ---

// NoteCreateIn is a new note.
type NoteCreateIn struct {
	ItemRef
	Body     string `json:"body" kelso:"summary_trim=60,free_text" doc:"Note text (Markdown). A line that starts with / is refused: GitLab would run it as a quick action (close, label, merge, move…), which this op must not do; write the slash after other text or in inline code on a line that starts with something else." jsonschema:"minLength=1,maxLength=100000"`
	Internal bool   `json:"internal,omitempty" kelso:"summary" doc:"An internal note, visible only to project members with at least the Reporter role."`
}

// errQuickAction refuses a note body GitLab could run as quick actions. Its text is fixed: the body is never quoted.
func errQuickAction() *kit.CallError {
	return invalid("the note has a line starting with \"/\", which GitLab runs as a quick action " +
		"(close, label, assign, merge, approve, move…); quick actions are refused: put other text before the slash")
}

func noteCreateOp(k itemKind, id, title string) kit.Op[NoteCreateIn, Note] {
	return kit.Op[NoteCreateIn, Note]{
		ID: id, Version: 1, Title: title, Summary: `Comment on ` + k.summary() + `: "{body|trim:60}"`, Targets: projectTargets,
		Preview: func(_ kit.Ctx, in NoteCreateIn) (kit.Preview, error) {
			if HasQuickActionLine(in.Body) {
				return kit.Preview{}, errQuickAction()
			}
			p := kit.Preview{After: in.Body, Text: "Comment on " + k.name(in.ItemRef),
				RiskNotes: []string{"Visible to everyone who can see the " + k.noun + "; GitLab notifies its participants."}}
			if in.Internal {
				p.Text = "Internal comment on " + k.name(in.ItemRef)
				p.RiskNotes = []string{"Visible to project members with at least the Reporter role; GitLab notifies them."}
			}
			return p, nil
		},
		Run: func(ctx kit.Ctx, in NoteCreateIn) (Note, error) {
			if HasQuickActionLine(in.Body) {
				return Note{}, errQuickAction()
			}
			body := map[string]any{"body": in.Body}
			if in.Internal {
				body["internal"] = true
			}
			resp, err := ctx.DoRaw(ctx.Request("POST", k.route("/notes"), in.path(), kit.JSON(body)))
			if err != nil {
				return Note{}, err
			}
			// 202 is GitLab's answer to a body it ran as quick actions only: commands ran and no note exists. The
			// guard above makes that unreachable; if it happens anyway it is an error, never a created note.
			if resp != nil && resp.Status == statusAccepted {
				return Note{}, &kit.Error{Class: kit.ErrInvalidInput, Status: resp.Status,
					Message: "GitLab ran the note as quick actions and created no note"}
			}
			var n glNote
			if err := decode(ctx, resp, &n); err != nil {
				return Note{}, err
			}
			if n.ID <= 0 {
				// A 2xx means the note may exist; the op is at_most_once, so this is an unknown outcome, never a
				// transient error an agent would retry into a second comment.
				return Note{}, &kit.CallError{Code: problem.UnknownOutcome, Reason: "GitLab did not confirm the note"}
			}
			return projectNote(n, in.Project), nil
		},
	}
}

// HasQuickActionLine reports whether a note body has a line GitLab could run as a quick action. GitLab deletes
// carriage returns, then runs "/name" at the start of a line, skipping code, HTML and quote blocks
// (Gitlab::QuickActions::Extractor). This check is deliberately wider, so a change in GitLab's parser or in its
// list of commands can't open a gap: every line, split both after deleting carriage returns and at every line
// break (\r, \n, \v, \f, U+0085, U+2028, U+2029), whose first character after spaces and invisible format
// characters is "/" counts, whatever the name and inside code blocks too.
func HasQuickActionLine(body string) bool {
	return slashLine(strings.ReplaceAll(body, "\r", ""), func(r rune) bool { return r == '\n' }) ||
		slashLine(body, func(r rune) bool {
			switch r {
			case '\r', '\n', '\v', '\f', 0x85, 0x2028, 0x2029:
				return true
			}
			return false
		})
}

// slashLine reports whether a line of s (split where brk is true) starts with "/" after blanks.
func slashLine(s string, brk func(rune) bool) bool {
	start := true
	for _, r := range s {
		switch {
		case brk(r):
			start = true
		case !start:
		case unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError:
		case r == '/':
			return true
		default:
			start = false
		}
	}
	return false
}

// IssueNoteCreate comments on an issue.
var IssueNoteCreate = noteCreateOp(issueKind, "gitlab.issue.note.create", "Comment on an issue")

// MRNoteCreate comments on a merge request.
var MRNoteCreate = noteCreateOp(mrKind, "gitlab.mr.note.create", "Comment on a merge request")

// --- gitlab.note.list: the newest notes of a project ---

// glEvent is an entry of a project's event list (only the fields a note event needs).
type glEvent struct {
	ID          int64   `json:"id"`
	ProjectID   int64   `json:"project_id"`
	ActionName  string  `json:"action_name"`
	TargetTitle *string `json:"target_title"`
	CreatedAt   string  `json:"created_at"`
	Author      glUser  `json:"author"`
	Note        *glNote `json:"note"`
}

// NoteActivity is a note in a project's activity: the note, its project and the title of the issue or merge request
// it is on. Its identity is the note's id (/note/id in the manifest).
type NoteActivity struct {
	Note      Note   `json:"note"`
	ProjectID int64  `json:"project_id"`
	Title     string `json:"title,omitempty"` // the issue's or merge request's title: free text, its author unknown here
}

// activity projects a note event, or reports false for an event that carries no note on an issue or merge request.
func activity(e glEvent) (NoteActivity, bool) {
	if e.Note == nil || e.Note.ID == 0 || noteOn(e.Note.NoteableType) == "" {
		return NoteActivity{}, false
	}
	n := projectNote(*e.Note, e.ProjectID)
	if n.Author == "" {
		n.Author = e.Author.Username
	}
	return NoteActivity{Note: n, ProjectID: e.ProjectID, Title: deref(e.TargetTitle)}, true
}

// NoteListProjectIn lists the newest notes of a project.
type NoteListProjectIn struct {
	kit.PageInput
	ProjectRef
	kit.View
}

// NoteList lists the newest notes on a project's issues and merge requests, newest first, from the project's event
// list. Notes on commits, snippets and designs are left out. It is the read op of the gitlab.note.created watch kind.
var NoteList = kit.Op[NoteListProjectIn, kit.Page[NoteActivity]]{
	ID: "gitlab.note.list", Version: 1, Title: "List the newest notes of a project",
	Summary: "List recent notes in GitLab project {project}", Targets: projectTargets,
	Run: func(ctx kit.Ctx, in NoteListProjectIn) (kit.Page[NoteActivity], error) {
		opts := append(pageQuery(in.PageInput, 20), in.path(), kit.Query("target_type", "note"),
			kit.Query("action", "commented"), kit.Query("sort", "desc"))
		raw, next, err := list[glEvent](ctx, ctx.Request("GET", "/projects/{project}/events", opts...))
		if err != nil {
			return kit.Page[NoteActivity]{}, err
		}
		page := kit.Page[NoteActivity]{Items: make([]NoteActivity, 0, len(raw)), Next: next, Complete: true}
		for _, e := range raw {
			a, ok := activity(e)
			if !ok {
				page.Withhold() // an event without a usable note, or a note on what kelso doesn't read
				continue
			}
			page.Items = append(page.Items, a)
		}
		return page, nil
	},
}
