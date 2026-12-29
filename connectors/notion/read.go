package notion

import (
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Page sizes: Notion answers at most 100 objects a page.
const (
	defaultLimit = 50
	maxLimit     = 100
)

// listOpts are a paginated GET's query options.
func listOpts(in kit.PageInput) []kit.RequestOption {
	return []kit.RequestOption{kit.Query("page_size", kit.Limit(in.Limit, defaultLimit, maxLimit)), kit.QueryIf("start_cursor", in.Cursor)}
}

// pageBody adds page_size and start_cursor to a paginated POST's body.
func pageBody(body map[string]any, in kit.PageInput) map[string]any {
	body["page_size"] = kit.Limit(in.Limit, defaultLimit, maxLimit)
	if in.Cursor != "" {
		body["start_cursor"] = in.Cursor
	}
	return body
}

// --- notion.page.search, notion.database.search ---

// SearchIn searches pages or databases by title.
type SearchIn struct {
	kit.PageInput
	kit.View
	Query string `json:"query,omitempty" kelso:"summary_trim=80,summary_safe" doc:"Text the title contains; empty lists everything shared with the integration." jsonschema:"maxLength=200"`
}

// searchBody is the search request: one object type, most recently edited first.
func searchBody(in SearchIn, object string) map[string]any {
	body := map[string]any{
		"filter": map[string]string{"property": "object", "value": object},
		"sort":   map[string]string{"direction": "descending", "timestamp": "last_edited_time"},
	}
	if in.Query != "" {
		body["query"] = in.Query
	}
	return pageBody(body, in.PageInput)
}

// PageSearch searches the pages shared with the integration by title, most recently edited first. Notion's search
// is eventually consistent: a page edited seconds ago may be missing or out of order.
var PageSearch = kit.Op[SearchIn, kit.Page[Page]]{
	ID: "notion.page.search", Version: 1, Title: "Search pages", Summary: `Search Notion pages: "{query|trim:80}"`,
	Run: func(ctx kit.Ctx, in SearchIn) (kit.Page[Page], error) {
		var raw nList[nPage]
		if err := do(ctx, request(ctx, "POST", "/search", kit.JSON(searchBody(in, "page"))), &raw); err != nil {
			return kit.Page[Page]{}, err
		}
		out := kit.Page[Page]{Items: make([]Page, 0, len(raw.Results)), Complete: true}
		out.Next = raw.rest(&out.PageState)
		for _, p := range raw.Results {
			if p.Object != "page" || !isID(p.ID) {
				out.Withhold() // not a page, or an id that can't go into a path
				continue
			}
			out.Items = append(out.Items, projectPage(p))
		}
		return out, nil
	},
}

// DatabaseSearch searches the databases shared with the integration by title, most recently edited first.
var DatabaseSearch = kit.Op[SearchIn, kit.Page[Database]]{
	ID: "notion.database.search", Version: 1, Title: "Search databases", Summary: `Search Notion databases: "{query|trim:80}"`,
	Run: func(ctx kit.Ctx, in SearchIn) (kit.Page[Database], error) {
		var raw nList[nDatabase]
		if err := do(ctx, request(ctx, "POST", "/search", kit.JSON(searchBody(in, "database"))), &raw); err != nil {
			return kit.Page[Database]{}, err
		}
		out := kit.Page[Database]{Items: make([]Database, 0, len(raw.Results)), Complete: true}
		out.Next = raw.rest(&out.PageState)
		for _, d := range raw.Results {
			if d.Object != "database" || !isID(d.ID) {
				out.Withhold() // not a database, or an id that can't go into a path
				continue
			}
			out.Items = append(out.Items, projectDatabase(d))
		}
		return out, nil
	},
}

// --- notion.page.get ---

// PageGetIn reads a page.
type PageGetIn struct {
	PageRef
	kit.View
}

// PageGet reads one page with its properties (not its content: notion.block.list). An id that isn't a page, or a
// page outside the named database, is not_found.
var PageGet = kit.Op[PageGetIn, Page]{
	ID: "notion.page.get", Version: 1, Title: "Get a page", Summary: "Read Notion page {page} (database {database})",
	Targets: pageTargets,
	Run: func(ctx kit.Ctx, in PageGetIn) (Page, error) {
		p, err := checkPage(ctx, in.PageRef)
		if err != nil {
			return Page{}, err
		}
		return projectPage(p), nil
	},
}

// --- notion.database.get ---

// DatabaseGetIn reads a database.
type DatabaseGetIn struct {
	DatabaseRef
	kit.View
}

// DatabaseGet reads one database: its title, description and properties with their options (the status names
// notion.page.status.update accepts).
var DatabaseGet = kit.Op[DatabaseGetIn, Database]{
	ID: "notion.database.get", Version: 1, Title: "Get a database", Summary: "Read Notion database {database}",
	Targets: databaseTargets,
	Run: func(ctx kit.Ctx, in DatabaseGetIn) (Database, error) {
		d, err := getDatabase(ctx, in.Database)
		if err != nil {
			return Database{}, err
		}
		return projectDatabase(d), nil
	},
}

// getDatabase reads a database and refuses an answer that isn't that database.
func getDatabase(ctx kit.Ctx, id string) (nDatabase, error) {
	return getDatabaseVia(ctx, "", id)
}

// getDatabaseVia is getDatabase, its request sent as a declared read of readOp when readOp isn't "" (see via).
func getDatabaseVia(ctx kit.Ctx, readOp, id string) (nDatabase, error) {
	var d nDatabase
	if err := via(ctx, readOp, request(ctx, "GET", "/databases/{database}", kit.Path(id)), &d); err != nil {
		return nDatabase{}, err
	}
	if d.Object != "database" || d.ID != id {
		return nDatabase{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "database not found"}
	}
	return d, nil
}

// --- notion.database.query ---

// DatabaseQueryIn lists a database's pages.
type DatabaseQueryIn struct {
	kit.PageInput
	DatabaseRef
	kit.View
	Status      string `json:"status,omitempty" kelso:"summary" doc:"Only pages whose status property (the database's property of type status) is this option, by name; see notion.database.get." jsonschema:"maxLength=100"`
	EditedAfter string `json:"edited_after,omitempty" kelso:"summary" doc:"Only pages edited after this time (RFC 3339). Notion keeps edit times to the minute." jsonschema:"maxLength=40"`
}

// DatabaseQuery lists a database's pages, most recently edited first, optionally only those in one status or edited
// after a time. Pages the answer places in another database are dropped.
var DatabaseQuery = kit.Op[DatabaseQueryIn, kit.Page[Page]]{
	ID: "notion.database.query", Version: 1, Title: "List a database's pages",
	Summary: `List pages of Notion database {database} (status "{status}", edited after {edited_after})`,
	Targets: databaseTargets,
	Run: func(ctx kit.Ctx, in DatabaseQueryIn) (kit.Page[Page], error) {
		var and []any
		if in.Status != "" {
			if !textOK(in.Status) {
				return kit.Page[Page]{}, invalid("status: an option name of printable text")
			}
			// The filter names the status property by its id, from the database's schema.
			d, err := getDatabase(ctx, in.Database)
			if err != nil {
				return kit.Page[Page]{}, err
			}
			id, ok := statusProperty(d)
			if !ok {
				return kit.Page[Page]{}, invalid("status: the database has no status property")
			}
			and = append(and, map[string]any{"property": id, "status": map[string]string{"equals": in.Status}})
		}
		if in.EditedAfter != "" {
			t, err := time.Parse(time.RFC3339, in.EditedAfter)
			if err != nil {
				return kit.Page[Page]{}, invalid("edited_after: an RFC 3339 time")
			}
			and = append(and, map[string]any{"timestamp": "last_edited_time",
				"last_edited_time": map[string]string{"after": t.UTC().Format(time.RFC3339)}})
		}
		body := map[string]any{"sorts": []map[string]string{{"timestamp": "last_edited_time", "direction": "descending"}}}
		switch len(and) {
		case 1:
			body["filter"] = and[0]
		case 2:
			body["filter"] = map[string]any{"and": and}
		}
		var raw nList[nPage]
		err := do(ctx, request(ctx, "POST", "/databases/{database}/query", kit.Path(in.Database), kit.JSON(pageBody(body, in.PageInput))), &raw)
		if err != nil {
			return kit.Page[Page]{}, err
		}
		out := kit.Page[Page]{Items: make([]Page, 0, len(raw.Results)), Complete: true}
		out.Next = raw.rest(&out.PageState)
		for _, p := range raw.Results {
			if p.Object != "page" || !isID(p.ID) || p.Parent.Type != "database_id" || p.Parent.DatabaseID != in.Database {
				out.Withhold() // not a row of this database as Notion answered it: outside what the policy decided on
				continue
			}
			out.Items = append(out.Items, projectPage(p))
		}
		return out, nil
	},
}

// statusProperty returns the id of a database's status property: the one property of type status (Notion allows
// one per database).
func statusProperty(d nDatabase) (string, bool) {
	for _, p := range d.Properties {
		if p.Type == "status" && p.ID != "" {
			return p.ID, true
		}
	}
	return "", false
}

// textOK reports whether s is printable text without control characters.
func textOK(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return false
		}
	}
	return s != ""
}

// --- notion.block.list ---

// BlockListIn lists a page's blocks, or a nested block's children.
type BlockListIn struct {
	kit.PageInput
	PageRef
	kit.View
	Block string `json:"block,omitempty" kelso:"summary,target" doc:"A block of the page whose children to list (one with has_children); empty lists the page's own blocks. It must lie within the page and not be a subpage or a database: list a subpage's content through the subpage." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// BlockPage is a page of blocks.
type BlockPage struct {
	PageID string `json:"page_id"`
	// Database is the database the page is a row of ("" outside any database), the blocks' scope partition.
	Database string  `json:"database,omitempty"`
	BlockID  string  `json:"block_id,omitempty"`
	Items    []Block `json:"items"`
	Next     string  `json:"next,omitempty"`
	kit.PageState
}

// maxDepth bounds the walk from a nested block up to its page: one request a level, so with the page check and the
// children list the walk stays within one run's request cap (kit.MaxRequests), the safety bound against op code
// that loops. Notion documents no nesting limit; a block deeper than this answers not_found.
const maxDepth = kit.MaxRequests - 2

// walkUp checks that block lies within page: following parents from the block reaches the page through blocks only,
// none of them a subpage or a database. Anything else is not_found.
func walkUp(ctx kit.Ctx, page, block string) error {
	id := block
	for range maxDepth {
		var b nBlock
		if err := do(ctx, request(ctx, "GET", "/blocks/{block}", kit.Path(id)), &b); err != nil {
			return err
		}
		if b.Object != "block" || b.ID != id || b.Type == "child_page" || b.Type == "child_database" {
			return errNotInPage
		}
		switch b.Parent.Type {
		case "page_id":
			if b.Parent.PageID != page {
				return errNotInPage
			}
			return nil
		case "block_id":
			if !isID(b.Parent.BlockID) {
				return errNotInPage
			}
			id = b.Parent.BlockID
		default:
			return errNotInPage
		}
	}
	return errNotInPage
}

// BlockList lists a page's content: its blocks in order, or the children of one of its nested blocks. Text is plain
// text; formatting, files and embeds are left out.
var BlockList = kit.Op[BlockListIn, BlockPage]{
	ID: "notion.block.list", Version: 1, Title: "List a page's content", Summary: "Read the content of Notion page {page} (block {block})",
	Targets: targets("block"),
	Run: func(ctx kit.Ctx, in BlockListIn) (BlockPage, error) {
		p, err := checkPage(ctx, in.PageRef)
		if err != nil {
			return BlockPage{}, err
		}
		parent := in.Page
		if in.Block != "" && in.Block != in.Page {
			if err := walkUp(ctx, in.Page, in.Block); err != nil {
				return BlockPage{}, err
			}
			parent = in.Block
		}
		var raw nList[nBlock]
		if err := do(ctx, request(ctx, "GET", "/blocks/{block}/children", append([]kit.RequestOption{kit.Path(parent)}, listOpts(in.PageInput)...)...), &raw); err != nil {
			return BlockPage{}, err
		}
		out := BlockPage{PageID: in.Page, Database: pageDatabase(p), Items: make([]Block, 0, len(raw.Results)), Complete: true}
		out.Next = raw.rest(&out.PageState)
		if parent != in.Page {
			out.BlockID = parent
		}
		for _, b := range raw.Results {
			if b.Object != "block" || !isID(b.ID) {
				out.Withhold() // not a block, or an id that can't go into a path
				continue
			}
			out.Items = append(out.Items, listedFile(projectBlock(b), b, parent, in.Page, out.Database)) // blockFile
		}
		return out, nil
	},
}

// --- notion.comment.list ---

// CommentListIn lists a page's comments.
type CommentListIn struct {
	kit.PageInput
	PageRef
	kit.View
}

// CommentPage is a page of comments.
type CommentPage struct {
	PageID string `json:"page_id"`
	// Database is the database the page is a row of ("" outside any database), the comments' scope partition.
	Database string    `json:"database,omitempty"`
	Items    []Comment `json:"items"`
	Next     string    `json:"next,omitempty"`
	kit.PageState
}

// CommentList lists the open comments on a page (Notion lists no resolved comments), oldest first. Comments on
// blocks within the page (inline comments) are not listed.
var CommentList = kit.Op[CommentListIn, CommentPage]{
	ID: "notion.comment.list", Version: 1, Title: "List a page's comments", Summary: "Read comments on Notion page {page}",
	Targets: pageTargets,
	Run: func(ctx kit.Ctx, in CommentListIn) (CommentPage, error) {
		p, err := checkPage(ctx, in.PageRef)
		if err != nil {
			return CommentPage{}, err
		}
		raw, err := listComments(ctx, in.Page, in.PageInput)
		if err != nil {
			return CommentPage{}, err
		}
		out := CommentPage{PageID: in.Page, Database: pageDatabase(p), Items: make([]Comment, 0, len(raw.Results)), Complete: true}
		out.Next = raw.rest(&out.PageState)
		for _, c := range raw.Results {
			if !onPage(c, in.Page) {
				out.Withhold() // a comment Notion answered for another page or a block: outside what the policy decided on
				continue
			}
			out.Items = append(out.Items, projectComment(c))
		}
		return out, nil
	},
}

// listComments reads one page of a page's comments.
func listComments(ctx kit.Ctx, page string, in kit.PageInput) (nList[nComment], error) {
	var raw nList[nComment]
	err := do(ctx, request(ctx, "GET", "/comments", append([]kit.RequestOption{kit.Query("block_id", page)}, listOpts(in)...)...), &raw)
	return raw, err
}

// onPage reports whether a comment is a top-level comment of the page.
func onPage(c nComment, page string) bool {
	return c.Object == "comment" && isID(c.ID) && c.Parent.Type == "page_id" && c.Parent.PageID == page
}

// --- notion.discussion.get ---

// DiscussionGetIn reads one discussion of a page.
type DiscussionGetIn struct {
	PageRef
	Discussion string `json:"discussion" kelso:"summary,target" doc:"Discussion id (from notion.comment.list)." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	kit.PageInput
	kit.View
}

// Discussion is one discussion of a page: its open comments, oldest first.
type Discussion struct {
	ID     string `json:"id"`
	PageID string `json:"page_id"`
	// Database is the database the page is a row of ("" outside any database), the comments' scope partition.
	Database string `json:"database,omitempty"`
	kit.Page[Comment]
}

// maxDiscussionPages bounds the requests of comments one call sends: with the page check, within the gateway's
// eight declared reads per run when another op reads it (a reply's check).
const maxDiscussionPages = 7

// DiscussionGet reads one discussion of a page, after the page check: Notion lists a page's comments, not one
// discussion's, so a call reads up to maxDiscussionPages requests of them (limit each, default and at most Notion's
// 100) and keeps the discussion's. When the page has more comments, next reads on from there, so a discussion past
// what one call reads is reached and never mistaken for a missing one: not_found only when every comment of the page
// was read and none is the discussion's.
var DiscussionGet = kit.Op[DiscussionGetIn, Discussion]{
	ID: "notion.discussion.get", Version: 1, Title: "Get a discussion of a page",
	Summary: "Read discussion {discussion} on Notion page {page}",
	Targets: targets("discussion"),
	Run: func(ctx kit.Ctx, in DiscussionGetIn) (Discussion, error) {
		p, err := checkPage(ctx, in.PageRef)
		if err != nil {
			return Discussion{}, err
		}
		out := Discussion{ID: in.Discussion, PageID: in.Page, Database: pageDatabase(p),
			Page: kit.Page[Comment]{Items: []Comment{}, Complete: true}}
		list := kit.PageInput{Limit: kit.Limit(in.Limit, maxLimit, maxLimit), Cursor: in.Cursor}
		var rest kit.PageState // the state of the last list read, which ends the loop
		for range maxDiscussionPages {
			raw, err := listComments(ctx, in.Page, list)
			if err != nil {
				return Discussion{}, err
			}
			for _, c := range raw.Results {
				switch {
				case !onPage(c, in.Page):
					out.Withhold() // a comment Notion answered for another page or a block: outside what the policy decided on
				case c.DiscussionID == in.Discussion:
					out.Items = append(out.Items, projectComment(c))
				}
			}
			// has_more without a cursor kelso can carry ends the read short (service_cap), never whole
			if list.Cursor = raw.rest(&rest); list.Cursor == "" {
				break
			}
		}
		out.Next = list.Cursor
		switch {
		case rest.Incomplete.Has(kit.IncompleteServiceCap):
			out.Short(kit.IncompleteServiceCap)
		case out.Next != "":
			out.Complete = false
		case len(out.Items) == 0 && in.Cursor == "":
			return Discussion{}, errNoDiscussion
		}
		return out, nil
	},
}
