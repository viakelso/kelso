package confluence

import (
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Every write reads first, with declared reads (09 Declared reads), never with the write's own requests: the page
// (atlassian.confluence.page.get, its space check) for a page's writes, and the space and the parent page for a new
// page. A preview reads the same and names what changes for a person: the page's title beside the ids the approval
// binds, the body as it will be. An approved write's only request of its own is the write.

// Preview text bounds, in characters.
const (
	maxPreviewTitle = 80
	maxPreviewName  = 64
)

// untrusted renders service or caller text for a preview: valid UTF-8, at most maxChars characters, quoted with Go
// escapes so newlines and control characters can't forge preview lines.
func untrusted(s string, maxChars int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if utf8.RuneCountInString(s) > maxChars {
		s = string([]rune(s)[:maxChars]) + "…"
	}
	return strconv.Quote(s)
}

// invalid is a refusal of input the schema can't express, before anything is sent. The reason is fixed text.
func invalid(msg string) *kit.CallError {
	return &kit.CallError{Code: problem.InvalidInput, Reason: msg}
}

// readPage reads a page with a declared read of atlassian.confluence.page.get, whose own space check refuses a page
// outside ref's space (not_found); the answer is checked again here.
func readPage(ctx kit.Ctx, ref PageRef, fields kit.Fields) (Page, error) {
	var p Page
	if err := kit.ReadOp(ctx, PageGet.ID, PageGetIn{PageRef: ref, View: kit.View{Fields: fields}}, &p); err != nil {
		return Page{}, err
	}
	if p.ID != ref.Page || p.SpaceID != ref.Space {
		return Page{}, notInSpace()
	}
	return p, nil
}

// pageName names a page for a preview: page "Release process" (1002).
func pageName(p Page) string {
	return "page " + untrusted(p.Title, maxPreviewTitle) + " (" + p.ID + ")"
}

// spaceName names a space for a preview: space "Engineering" (ENG, 98305).
func spaceName(s Space) string {
	return "space " + untrusted(s.Name, maxPreviewName) + " (" + untrusted(s.Key, maxPreviewName) + ", " + s.ID + ")"
}

// writablePage reads a page a write changes or writes under (with the space check) and refuses one that isn't
// current: v2's page read also answers archived, draft and trashed pages, and an edit sent with status current
// would publish or restore one, which is not what the approver was asked.
func writablePage(ctx kit.Ctx, ref PageRef, fields kit.Fields) (Page, error) {
	p, err := readPage(ctx, ref, fields)
	if err != nil {
		return Page{}, err
	}
	if p.Status != "" && p.Status != "current" {
		return Page{}, invalid("the page is not current (archived, draft or trashed): kelso writes only to current pages")
	}
	return p, nil
}

// describePage reads a page for a preview (with the space and status checks) and names it.
func describePage(ctx kit.Ctx, ref PageRef) (Page, string, error) {
	p, err := writablePage(ctx, ref, kit.FieldsMinimal)
	if err != nil {
		return Page{}, "", err
	}
	return p, pageName(p) + " in space " + p.SpaceID, nil
}

// storageNote is the risk note of a body in storage format.
const storageNote = "The body is Confluence storage format (XHTML): its links and images point wherever it says, and " +
	"user mentions notify those people."

// --- atlassian.confluence.page.create ---

// PageCreateIn is a new page.
type PageCreateIn struct {
	SpaceRef
	Title  string `json:"title" kelso:"summary_trim=60,free_text" doc:"The page's title, unique in its space." jsonschema:"minLength=1,maxLength=255"`
	Body   string `json:"body" kelso:"summary_trim=60,free_text" doc:"The page's body in Confluence storage format (XHTML, e.g. <p>Text</p>)." jsonschema:"minLength=1"`
	Parent string `json:"parent,omitempty" kelso:"summary,target,wire=parentId" doc:"Id of the page to create it under, in the same space; without it the page goes under the space's homepage, as Confluence places it." jsonschema:"minLength=1,maxLength=19,pattern=^[1-9][0-9]*$"`
}

// PageCreate creates a published page in a space, under a parent page of that space when one is named, else under
// the space's homepage (where Confluence puts a page without a parent). The request always names the parent, so the
// approval binds the space and the parent the approver saw (bind: spaceId, parentId).
var PageCreate = kit.Op[PageCreateIn, Page]{
	ID: "atlassian.confluence.page.create", Version: 1, Title: "Create a page",
	Summary: `Create Confluence page "{title|trim:60}" in space {space}`,
	Targets: kit.Targets{"space": CanonicalSpace, "parent": CanonicalPage},
	Preview: func(ctx kit.Ctx, in PageCreateIn) (kit.Preview, error) {
		s, parent, err := createParent(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		where := "under " + pageName(parent)
		if in.Parent == "" {
			where = "under the space's homepage, " + pageName(parent)
		}
		p := kit.Change("", in.Body)
		p.Text = "Create page " + untrusted(in.Title, maxPreviewTitle) + " in " + spaceName(s) + ", " + where
		p.RiskNotes = []string{"Published at once: visible to everyone who can view the space, and Confluence notifies the space's watchers.", storageNote}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in PageCreateIn) (Page, error) {
		if err := cloudOnly(ctx); err != nil {
			return Page{}, err
		}
		if strings.TrimSpace(in.Title) == "" || strings.TrimSpace(in.Body) == "" {
			return Page{}, invalid("title and body must not be blank")
		}
		_, parent, err := createParent(ctx, in)
		if err != nil {
			return Page{}, err
		}
		body := map[string]any{"spaceId": in.Space, "parentId": parent.ID, "status": "current", "title": in.Title,
			"body": map[string]string{"representation": "storage", "value": in.Body}}
		var p jPage
		if err := do(ctx, request(ctx, "POST", "/pages", kit.JSON(body)), &p); err != nil {
			return Page{}, err
		}
		return projectPage(p, ctx.Connection().Config["host"]), nil
	},
}

// createParent reads the space of a new page and its parent: the named one (a current page of that space), else the
// space's homepage. A space without a homepage needs a named parent.
func createParent(ctx kit.Ctx, in PageCreateIn) (Space, Page, error) {
	var s Space
	if err := kit.ReadOp(ctx, SpaceGet.ID, SpaceGetIn{SpaceRef: in.SpaceRef, View: kit.View{Fields: kit.FieldsStandard}}, &s); err != nil {
		return Space{}, Page{}, err
	}
	id := in.Parent
	if id == "" {
		if s.Homepage == "" {
			return Space{}, Page{}, invalid("the space has no homepage: name a parent page")
		}
		id = s.Homepage
	}
	parent, err := writablePage(ctx, PageRef{SpaceRef: in.SpaceRef, Page: id}, kit.FieldsMinimal)
	if err != nil {
		return Space{}, Page{}, err
	}
	return s, parent, nil
}

// --- atlassian.confluence.page.update ---

// PageUpdateIn changes a page's title, body or both, at the version the caller read.
type PageUpdateIn struct {
	PageRef
	Version int    `json:"version" kelso:"summary" doc:"The page's version as atlassian.confluence.page.get returned it: the update is refused if the page has changed since." jsonschema:"minimum=1"`
	Title   string `json:"title,omitempty" kelso:"summary_trim=60,free_text" doc:"The new title; without it the title stays." jsonschema:"maxLength=255"`
	Body    string `json:"body,omitempty" kelso:"summary_trim=60,free_text" doc:"The whole new body in Confluence storage format (XHTML); it replaces the old body. Without it the body stays."`
	Message string `json:"message,omitempty" kelso:"free_text" doc:"A note stored with the new version (the page history shows it)." jsonschema:"maxLength=255"`
}

// errUpdateEmpty refuses an update that changes nothing.
var errUpdateEmpty = invalid("give a new title, a new body or both")

// errVersionMoved is the update's refusal when the page moved past the caller's version: the caller didn't see the
// change, so it must read the page again.
func errVersionMoved(now int) *kit.Error {
	return &kit.Error{Class: kit.ErrConflict, Message: "the page is at version " + strconv.Itoa(now) +
		", not the version given: read it again (atlassian.confluence.page.get) and redo the change on that version"}
}

// updated returns the page's new title and body (the current ones where in leaves them out) and whether either
// changes.
func updated(cur Page, in PageUpdateIn) (title, body string, changes bool) {
	title, body = cur.Title, cur.Body
	if in.Title != "" {
		title = in.Title
	}
	if in.Body != "" {
		body = in.Body
	}
	return title, body, title != cur.Title || body != cur.Body
}

// PageUpdate replaces a page's title, body or both. It reads the page (its body included) and refuses with conflict,
// before writing, when the page's version is no longer the one the caller gave; an update that changes nothing
// writes nothing (natural idempotency: a repeat of an applied update finds the version moved on and is refused).
var PageUpdate = kit.Op[PageUpdateIn, Page]{
	ID: "atlassian.confluence.page.update", Version: 1, Title: "Edit a page",
	Summary: "Edit Confluence page {page} in space {space} at version {version}",
	Targets: pageTargets,
	Preview: func(ctx kit.Ctx, in PageUpdateIn) (kit.Preview, error) {
		if in.Title == "" && in.Body == "" {
			return kit.Preview{}, errUpdateEmpty
		}
		cur, err := writablePage(ctx, in.PageRef, kit.FieldsStandard)
		if err != nil {
			return kit.Preview{}, err
		}
		if cur.Version != in.Version {
			return kit.Preview{}, errVersionMoved(cur.Version)
		}
		title, body, changes := updated(cur, in)
		name := pageName(cur) + " in space " + cur.SpaceID
		if !changes {
			return kit.Preview{Text: "No change to " + name + ": it already has this title and body, so nothing is written"}, nil
		}
		var p kit.Preview
		if body != cur.Body {
			p = kit.Change(cur.Body, body)
		}
		p.Text = "Edit " + name + ", version " + strconv.Itoa(cur.Version) + " to " + strconv.Itoa(cur.Version+1)
		if title != cur.Title {
			p.Text += "; title " + untrusted(cur.Title, maxPreviewTitle) + " becomes " + untrusted(title, maxPreviewTitle)
		}
		if body != cur.Body {
			p.Text += "; the body is replaced (before and after below)"
		} else {
			p.Text += "; the body stays"
		}
		if in.Message != "" {
			p.Text += "; version note " + untrusted(in.Message, maxPreviewTitle)
		}
		p.RiskNotes = []string{"Visible to everyone who can view the page; Confluence notifies its watchers. The old version stays in the page history, with the version note if there is one.", storageNote}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in PageUpdateIn) (Page, error) {
		if err := cloudOnly(ctx); err != nil {
			return Page{}, err
		}
		if in.Title == "" && in.Body == "" {
			return Page{}, errUpdateEmpty
		}
		if (in.Title != "" && strings.TrimSpace(in.Title) == "") || (in.Body != "" && strings.TrimSpace(in.Body) == "") {
			return Page{}, invalid("title and body must not be blank")
		}
		cur, err := writablePage(ctx, in.PageRef, kit.FieldsStandard)
		if err != nil {
			return Page{}, err
		}
		if cur.Version != in.Version {
			return Page{}, errVersionMoved(cur.Version)
		}
		title, body, changes := updated(cur, in)
		if !changes {
			return cur, nil
		}
		version := map[string]any{"number": cur.Version + 1}
		if in.Message != "" {
			version["message"] = in.Message
		}
		req := map[string]any{"id": in.Page, "status": "current", "title": title,
			"body": map[string]string{"representation": "storage", "value": body}, "version": version}
		var p jPage
		if err := do(ctx, request(ctx, "PUT", "/pages/{page}", kit.Path(in.Page), kit.JSON(req)), &p); err != nil {
			return Page{}, err
		}
		return projectPage(p, ctx.Connection().Config["host"]), nil
	},
}

// --- atlassian.confluence.page.comment.create ---

// PageCommentCreateIn is a new footer comment.
type PageCommentCreateIn struct {
	PageRef
	Body string `json:"body" kelso:"summary_trim=60,free_text" doc:"Comment text in Confluence storage format (XHTML, e.g. <p>Text</p>)." jsonschema:"minLength=1"`
}

// PageCommentCreate adds a footer comment to a page. It is visible to everyone who can view the page.
var PageCommentCreate = kit.Op[PageCommentCreateIn, Comment]{
	ID: "atlassian.confluence.page.comment.create", Version: 1, Title: "Comment on a page",
	Summary: `Comment on Confluence page {page} in space {space}: "{body|trim:60}"`,
	Targets: pageTargets,
	Preview: func(ctx kit.Ctx, in PageCommentCreateIn) (kit.Preview, error) {
		_, page, err := describePage(ctx, in.PageRef)
		if err != nil {
			return kit.Preview{}, err
		}
		p := kit.Change("", in.Body)
		p.Text = "Comment on " + page
		p.RiskNotes = []string{"Visible to everyone who can view the page; Confluence notifies its watchers.", storageNote}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in PageCommentCreateIn) (Comment, error) {
		if err := cloudOnly(ctx); err != nil {
			return Comment{}, err
		}
		if strings.TrimSpace(in.Body) == "" {
			return Comment{}, invalid("body: must not be blank")
		}
		if _, err := writablePage(ctx, in.PageRef, kit.FieldsMinimal); err != nil {
			return Comment{}, err
		}
		var c jComment
		err := do(ctx, request(ctx, "POST", "/footer-comments", kit.JSON(map[string]any{
			"pageId": in.Page, "body": map[string]string{"representation": "storage", "value": in.Body}})), &c)
		if err != nil {
			return Comment{}, err
		}
		if c.PageID != "" && c.PageID != in.Page {
			return Comment{}, kit.ErrUpstreamBody // the answer is about another page: not retried, as a write
		}
		out := projectComment(c)
		if out.Body == "" {
			out.Body = in.Body // Confluence answers the body only when asked for a format
		}
		return out, nil
	},
}
