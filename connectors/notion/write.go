package notion

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// Every write reads the page first when it runs: the page and database checks, and for the status update the current
// value the natural idempotency compares with. These reads are declared reads (09 Declared reads) of the read op
// whose route they are (notion.page.get, notion.database.get; a reply runs notion.discussion.get), never the write's
// own requests:
// an approved write's only request of its own is the write (06 Approval statement, "Declared reads are not the
// approved request"), so a lookup can't use the approval's grant (before 1.3.0 it did, and the approved write was
// refused approval_closed). The approval statement binds the page where the write's request carries it (the status
// update's PATCH /pages/{page}); the other arguments are bound by the held input the gateway runs. Previews look nothing up: the gateway renders them before the
// policy decision, with a Ctx that can't send. They are rendered from the input alone (the page and database ids, the
// text, the property and option names) and say so; what Run then reads only refuses (not_found, invalid_input),
// never changes what was approved.
//
// Text the writes send is plain text in rich text objects. Notion's API interprets nothing in it: no Markdown, no
// mentions (a mention is its own rich text type, which the writes never send), no links (a link is an annotation,
// never sent). Control characters other than newline and tab are refused.

// Notion limits one rich text object's content to 2000 characters (UTF-16 code units) and an array to 100
// objects. Chunks are cut at chunkRunes runes, which is at most 2000 UTF-16 units.
const chunkRunes = 1000

// richText splits text into rich text objects of at most chunkRunes runes.
func richText(s string) []map[string]any {
	var out []map[string]any
	for s != "" {
		n, i := 0, 0
		for i < len(s) && n < chunkRunes {
			_, size := utf8.DecodeRuneInString(s[i:])
			i += size
			n++
		}
		out = append(out, map[string]any{"type": "text", "text": map[string]string{"content": s[:i]}})
		s = s[i:]
	}
	return out
}

// bodyOK reports whether s is text a write may send: valid UTF-8, not blank, without control characters other than
// newline and tab.
func bodyOK(s string) bool {
	if !utf8.ValidString(s) || strings.TrimSpace(s) == "" {
		return false
	}
	for _, r := range s {
		if (r < 0x20 && r != '\n' && r != '\t') || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return true
}

// target names a write's page for a preview from the input alone: the ids are the schema's canonical spelling, so
// they print as they are; anything else is quoted.
func target(ref PageRef) string {
	id := func(s string) string {
		if isID(s) {
			return s
		}
		return untrusted(s, 40)
	}
	s := "Notion page " + id(ref.Page)
	if ref.Database != "" {
		return s + " in database " + id(ref.Database)
	}
	return s + " (any parent: the call names no database)"
}

// --- notion.comment.create ---

// CommentCreateIn is a new comment on a page, or a reply in one of its discussions.
type CommentCreateIn struct {
	PageRef
	Discussion string `json:"discussion,omitempty" kelso:"summary,target" doc:"Reply in this discussion of the page (a discussion id from notion.comment.list) instead of starting a new one." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Body       string `json:"body" kelso:"summary_trim=60,free_text" doc:"Comment text, sent as plain text: Notion renders no Markdown, mentions or links in it." jsonschema:"minLength=1,maxLength=8000"`
}

// CommentResult is the comment a write created, with the page's database ("" outside any database), its scope
// partition.
type CommentResult struct {
	Comment
	Database string `json:"database,omitempty"`
}

// commentCheck reads the page a comment goes to (notion.page.get), or for a reply the discussion on the page
// (notion.discussion.get, which checks the page too), and returns the page's database.
func commentCheck(ctx kit.Ctx, in CommentCreateIn) (string, error) {
	if !bodyOK(in.Body) {
		return "", invalid("body: text, not blank, without control characters other than newline and tab")
	}
	if in.Discussion != "" {
		var d Discussion
		err := kit.ReadOp(ctx, DiscussionGet.ID, DiscussionGetIn{PageRef: in.PageRef, Discussion: in.Discussion,
			View: kit.View{Fields: kit.FieldsMinimal}}, &d)
		if err != nil {
			return "", err
		}
		if d.ID != in.Discussion || d.PageID != in.Page || (d.Database != "" && !isID(d.Database)) {
			return "", errNoDiscussion
		}
		if len(d.Items) == 0 { // past the comments one check reads: not known to be missing, so not not_found
			return "", errDiscussionBeyond
		}
		return d.Database, nil
	}
	p, err := checkPageVia(ctx, PageGet.ID, in.PageRef)
	if err != nil {
		return "", err
	}
	return pageDatabase(p), nil
}

// CommentCreate comments on a page, or replies in one of its discussions. Everyone who can see the page reads it;
// the integration is its author.
var CommentCreate = kit.Op[CommentCreateIn, CommentResult]{
	ID: "notion.comment.create", Version: 1, Title: "Comment on a page",
	Summary: `Comment on Notion page {page}: "{body|trim:60}"`,
	Targets: targets("discussion"),
	Preview: func(_ kit.Ctx, in CommentCreateIn) (kit.Preview, error) {
		if !bodyOK(in.Body) {
			return kit.Preview{}, invalid("body: text, not blank, without control characters other than newline and tab")
		}
		p := kit.Change("", in.Body)
		p.Text = "Comment on " + target(in.PageRef)
		if in.Discussion != "" {
			p.Text = "Reply in discussion " + in.Discussion + " on " + target(in.PageRef)
		}
		p.RiskNotes = []string{"Visible to everyone who can see the page, on the web too if the page is published; the integration is shown as its author."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in CommentCreateIn) (CommentResult, error) {
		db, err := commentCheck(ctx, in)
		if err != nil {
			return CommentResult{}, err
		}
		body := map[string]any{"rich_text": richText(in.Body)}
		if in.Discussion != "" {
			body["discussion_id"] = in.Discussion
		} else {
			body["parent"] = map[string]string{"page_id": in.Page}
		}
		var c nComment
		if err := do(ctx, request(ctx, "POST", "/comments", kit.JSON(body)), &c); err != nil {
			return CommentResult{}, err
		}
		return CommentResult{Comment: projectComment(c), Database: db}, nil
	},
}

// --- notion.page.status.update ---

// PageStatusUpdateIn sets a page's status.
type PageStatusUpdateIn struct {
	PageRef
	Property string `json:"property" kelso:"summary,target" doc:"The name of the page's status property (as notion.page.get lists it), or of a select property named Status in a database that predates status properties." jsonschema:"minLength=1,maxLength=100"`
	Status   string `json:"status" kelso:"summary,target" doc:"The option to set, by its exact name (notion.database.get lists the options). It must exist: no option is created." jsonschema:"minLength=1,maxLength=100"`
}

// StatusResult is a page's status after the write.
type StatusResult struct {
	PageID string `json:"page_id"`
	// Database is the page's database, the result's scope partition.
	Database string `json:"database"`
	Property string `json:"property"`
	// From is the option before ("" for none); Status the option now. Changed is false when the page already had it
	// and nothing was sent.
	From    string `json:"from"`
	Status  string `json:"status"`
	Changed bool   `json:"changed"`
}

// statusPlan is what a status update reads before it writes.
type statusPlan struct {
	page     nPage
	propID   string
	propType string // status or select
	from     string
	optionID string
}

// settableStatus reports whether a page property may be set by notion.page.status.update: a status property, or a
// select property named "Status" (any case), which databases made before Notion had status properties use as one.
// Other select properties (a visibility, a category) are not a status: setting them is a property update this
// connector doesn't offer.
func settableStatus(name string, v nPropValue) bool {
	switch v.Type {
	case "status":
		return true
	case "select":
		return strings.EqualFold(strings.TrimSpace(name), "status")
	}
	return false
}

// planStatus reads the page and its database: the property must be the page's status property (settableStatus),
// and the option one of the database's options for it, by exact name.
func planStatus(ctx kit.Ctx, in PageStatusUpdateIn) (statusPlan, error) {
	if !textOK(in.Property) || !textOK(in.Status) {
		return statusPlan{}, invalid("property and status: printable text")
	}
	p, err := checkPageVia(ctx, PageGet.ID, in.PageRef)
	if err != nil {
		return statusPlan{}, err
	}
	v, ok := p.Properties[in.Property]
	if !ok || !settableStatus(in.Property, v) || v.ID == "" {
		return statusPlan{}, invalid("property: the page has no status property of that name")
	}
	if p.Parent.Type != "database_id" || !isID(p.Parent.DatabaseID) {
		return statusPlan{}, invalid("property: only a page in a database has a status")
	}
	d, err := getDatabaseVia(ctx, DatabaseGet.ID, p.Parent.DatabaseID)
	if err != nil {
		return statusPlan{}, err
	}
	plan := statusPlan{page: p, propID: v.ID, propType: v.Type}
	if cur := v.Status; v.Type == "status" && cur != nil {
		plan.from = cur.Name
	}
	if cur := v.Select; v.Type == "select" && cur != nil {
		plan.from = cur.Name
	}
	for _, sp := range d.Properties {
		if sp.ID != v.ID || sp.Type != v.Type {
			continue
		}
		for _, o := range sp.options() {
			if o.Name == in.Status && o.ID != "" {
				plan.optionID = o.ID
				return plan, nil
			}
		}
	}
	return statusPlan{}, invalid("status: not an option of that property")
}

// PageStatusUpdate sets a page's status property (or a select property named Status) to one of its options. The
// option is sent by its id, so the write never creates an option. A page that already has the option is left
// alone (natural idempotency).
var PageStatusUpdate = kit.Op[PageStatusUpdateIn, StatusResult]{
	ID: "notion.page.status.update", Version: 1, Title: "Set a page's status",
	Summary: `Set "{property}" of Notion page {page} to "{status}"`,
	Targets: pageTargets,
	Preview: func(_ kit.Ctx, in PageStatusUpdateIn) (kit.Preview, error) {
		if !textOK(in.Property) || !textOK(in.Status) {
			return kit.Preview{}, invalid("property and status: printable text")
		}
		return kit.Preview{
			Text: "Set " + untrusted(in.Property, maxPreviewName) + " of " + target(in.PageRef) + " to " +
				untrusted(in.Status, maxPreviewName) + "; the current value is read when it runs, and a page that already has it is left alone",
			After:     in.Status,
			RiskNotes: []string{"A done status may close the page on boards and in automations that watch the database."},
		}, nil
	},
	Run: func(ctx kit.Ctx, in PageStatusUpdateIn) (StatusResult, error) {
		plan, err := planStatus(ctx, in)
		if err != nil {
			return StatusResult{}, err
		}
		out := StatusResult{PageID: in.Page, Database: pageDatabase(plan.page), Property: in.Property, From: plan.from, Status: plan.from}
		if plan.from == in.Status {
			return out, nil
		}
		body := map[string]any{"properties": map[string]any{
			plan.propID: map[string]any{plan.propType: map[string]string{"id": plan.optionID}},
		}}
		var p nPage
		if err := do(ctx, request(ctx, "PATCH", "/pages/{page}", kit.Path(in.Page), kit.JSON(body)), &p); err != nil {
			return StatusResult{}, err
		}
		if p.ID != in.Page {
			return StatusResult{}, kit.ErrUpstreamBody
		}
		out.Status, out.Changed = in.Status, true
		return out, nil
	},
}

// --- notion.block.append ---

// BlockAppendIn appends blocks of text to a page.
type BlockAppendIn struct {
	PageRef
	Type   string   `json:"type,omitempty" kelso:"summary,target" doc:"The kind of block each text becomes: paragraph (default), bulleted_list_item, numbered_list_item or to_do (unchecked)." jsonschema:"enum=paragraph|bulleted_list_item|numbered_list_item|to_do"`
	Blocks []string `json:"blocks" kelso:"free_text" doc:"The texts to append, one block each, in order, sent as plain text: Notion renders no Markdown, mentions or links in them. At most the connection's max_items, and at most 100 (Notion's limit for one request); each at most 2000 characters (Notion's limit for one text)." jsonschema:"minItems=1,maxItems=100,minLength=1,maxLength=2000"`
}

// AppendResult is what an append added.
type AppendResult struct {
	PageID string `json:"page_id"`
	// Database is the database the page is a row of ("" outside any database), the blocks' scope partition.
	Database  string        `json:"database,omitempty"`
	Blocks    []Block       `json:"blocks"`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// blockType returns the input's block type, paragraph by default.
func blockType(t string) string {
	if t == "" {
		return "paragraph"
	}
	return t
}

// maxAppendBody bounds an append's encoded request body, below the manifest's max_request_bytes (262144) with room
// for the request's other bytes: an input the schema accepts but the broker would refuse is refused before the
// approval, not after it.
const maxAppendBody = 200_000

// appendBody is the request body of an append.
func appendBody(in BlockAppendIn) map[string]any {
	t := blockType(in.Type)
	children := make([]map[string]any, len(in.Blocks))
	for i, text := range in.Blocks {
		content := map[string]any{"rich_text": richText(text)}
		if t == "to_do" {
			content["checked"] = false
		}
		children[i] = map[string]any{"object": "block", "type": t, t: content}
	}
	return map[string]any{"children": children}
}

// appendCheck checks an append's input beyond its schema: its blocks against the connection's max_items, its
// encoded size included.
func appendCheck(ctx kit.Ctx, in BlockAppendIn) error {
	if err := kit.CheckCount(ctx.Connection(), cfgMaxItems, defaultMaxItems, "blocks", len(in.Blocks)); err != nil {
		return err
	}
	switch blockType(in.Type) {
	case "paragraph", "bulleted_list_item", "numbered_list_item", "to_do":
	default:
		return invalid("type: paragraph, bulleted_list_item, numbered_list_item or to_do")
	}
	for _, b := range in.Blocks {
		if !bodyOK(b) {
			return invalid("blocks: text, not blank, without control characters other than newline and tab")
		}
	}
	b, err := json.Marshal(appendBody(in))
	if err != nil || len(b) > maxAppendBody {
		return invalid("blocks: too much text for one append; split it into several")
	}
	return nil
}

// appendPreview shows each block on its own line, numbered and quoted, so a newline in one block can't pass for
// the start of another.
func appendPreview(blocks []string) string {
	lines := make([]string, len(blocks))
	for i, b := range blocks {
		lines[i] = strconv.Itoa(i+1) + ". " + strconv.Quote(b)
	}
	return strings.Join(lines, "\n")
}

// BlockAppend appends blocks of plain text at the end of a page. Everyone who can see the page reads them.
var BlockAppend = kit.Op[BlockAppendIn, AppendResult]{
	ID: "notion.block.append", Version: 1, Title: "Append text to a page",
	Summary: "Append blocks to Notion page {page}",
	Targets: pageTargets,
	Preview: func(ctx kit.Ctx, in BlockAppendIn) (kit.Preview, error) {
		if err := appendCheck(ctx, in); err != nil {
			return kit.Preview{}, err
		}
		pv := kit.Change("", appendPreview(in.Blocks))
		pv.Text = "Append " + strconv.Itoa(len(in.Blocks)) + " " + blockType(in.Type) + " block(s) to " + target(in.PageRef)
		pv.RiskNotes = []string{"Visible to everyone who can see the page, on the web too if the page is published."}
		return pv, nil
	},
	Run: func(ctx kit.Ctx, in BlockAppendIn) (AppendResult, error) {
		if err := appendCheck(ctx, in); err != nil {
			return AppendResult{}, err
		}
		p, err := checkPageVia(ctx, PageGet.ID, in.PageRef)
		if err != nil {
			return AppendResult{}, err
		}
		var raw nList[nBlock]
		err = do(ctx, request(ctx, "PATCH", "/blocks/{block}/children", kit.Path(in.Page), kit.JSON(appendBody(in))), &raw)
		if err != nil {
			return AppendResult{}, err
		}
		out := AppendResult{PageID: in.Page, Database: pageDatabase(p), Blocks: make([]Block, 0, len(raw.Results))}
		for _, b := range raw.Results {
			if b.Object == "block" && isID(b.ID) {
				out.Blocks = append(out.Blocks, projectBlock(b))
			}
		}
		if len(out.Blocks) < len(raw.Results) {
			out.Truncated.Cut("blocks", len(raw.Results)) // not a block, or an id that can't go into a path
		}
		return out, nil
	},
}
