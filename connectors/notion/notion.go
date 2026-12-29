// Package notion is the Notion connector's Go side (09 Connectors): typed ops over
// Notion's REST API on connectors/kit, and the notion.page.changed watch kind (23 Events and watches). Its manifest is
// api/manifests/notion/v1.yaml; the gateway and the broker load the generated JSON, and the broker enforces its
// routes and fence without trusting this code.
//
// Ops:
//
//	notion.page.search          pages shared with the integration, by title, most recently edited first
//	notion.database.search      databases shared with the integration, by title
//	notion.page.get             one page with its properties
//	notion.database.get         one database with its properties and their options
//	notion.database.query       a database's pages, optionally by status and last edit
//	notion.block.list           a page's content (its blocks), or a nested block's children
//	notion.comment.list         comments on a page
//	notion.comment.create       comment on a page, or reply in one of its discussions (outward, at most once)
//	notion.page.status.update   set a page's status property (or a select named Status) to one of its options
//	notion.page.update          set a page's property values by property name or id (09 Field updates)
//	notion.block.append         append paragraphs, bullets or to-dos to a page (outward, at most once)
//
// # Version header
//
// Notion refuses every request without a Notion-Version header. The manifest fixes it (headers.fixed): the broker
// sets it on every request it sends for the connector, the account probe and polls included. Op code never sends it,
// so a compromised gateway can't pick another API version whose request or response shapes the manifest's routes and
// field maps don't describe.
//
// # Targets
//
// Pages, databases, blocks and discussions are named by their ids, UUIDs in Notion's spelling: lower case with
// hyphens (CanonicalID). Inputs take only that spelling; the canonicalisers also take the 32 hex digits of a Notion
// URL, in any case, so a rule written either way matches. Every op that addresses a page reads the page first
// (checkPage, GET /pages/{page}), before it returns or writes anything:
//
//   - an id that isn't a page (a block or a database) is not_found, so a rule on targets.page can't be bypassed by
//     naming a block of the page as the page;
//   - when the input names a database, a page whose parent is another database (or no database) is not_found. A
//     page op that names none has no database target, which the policy's targets matcher (07) counts as every
//     database: a deny or ask on a database also covers every page op that names no database, so pages outside any
//     database are unreachable for the ops such a rule covers, and an allow list of databases refuses those ops;
//   - notion.block.list's nested block must lie within the page, below no other page (walkUp), and must not itself
//     be a page or a database: a subpage's content is reached through the subpage, under its own target.
//
// A rule names pages, not trees: a subpage is a page of its own, matched by its own id, as Notion shares it.
//
// # Errors
//
// Notion answers errors as {"object": "error", "status", "code", "message"}. They are classified by the code
// (ErrorFor), and the message is fixed text per code, never Notion's own: a validation message quotes the request's
// values (a page title, a comment) and an object_not_found message the id.
//
// # Tests
//
// The tests cover the behaviour the design states (09 Initial connectors: page/database targets; 23 Per connector:
// search sorted by last edit time, coarse page-level changes): the catalog (TestCatalog), the conformance kit's
// golden cases, read safety, secrets and targets (TestConformance), the page and database checks (TestPageChecks),
// errors (TestErrorFor, FuzzErrorFor), rich text and properties (TestProperties, FuzzNormalize), and the watch kind's
// normaliser on fixture pages and against the fake's change script (watch_test.go).
//
// Like every connector, the package imports only connectors/kit, api/problem and the standard library. It never sees
// a credential.
package notion

import (
	"regexp"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ID is the connector id; Major its manifest major version.
const (
	ID    = "notion"
	Major = 1
)

// Connector returns the Notion connector's Go side.
func Connector() kit.Connector {
	return kit.Connector{ID: ID, Major: Major, Ops: Ops(), Watches: Watches()}
}

// Ops returns every op of the connector, in catalog order.
func Ops() []kit.AnyOp {
	return []kit.AnyOp{
		PageSearch, DatabaseSearch,
		PageGet, DatabaseGet, DatabaseQuery,
		UserGet, // names for field updates (1.10.0, update.go)
		BlockList, CommentList, DiscussionGet,
		BlockGet, FileDownload, // download.go
		CommentCreate, PageStatusUpdate, PageUpdate, BlockAppend,
		FileUpload, // file uploads (upload.go)
	}
}

// --- targets ---

type constError string

func (e constError) Error() string { return string(e) }

const errNotID = constError("notion: not a Notion id")

var (
	uuidRE    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	compactRE = regexp.MustCompile(`^[0-9a-f]{32}$`)
)

// CanonicalID canonicalises a Notion id: a UUID, with or without hyphens and in any case, becomes lower case with
// hyphens ("1A2B…" and "1a2b…-…" are one target). Anything else, non-ASCII included, is refused.
func CanonicalID(_ kit.Ctx, v string) (string, error) {
	for i := range len(v) {
		if v[i] >= 0x80 {
			return "", errNotID
		}
	}
	k := strings.ToLower(v)
	switch {
	case uuidRE.MatchString(k):
		return k, nil
	case compactRE.MatchString(k):
		return k[:8] + "-" + k[8:12] + "-" + k[12:16] + "-" + k[16:20] + "-" + k[20:], nil
	}
	return "", errNotID
}

// isID reports whether v is an id in the canonical spelling.
func isID(v string) bool { return uuidRE.MatchString(v) }

// --- inputs shared by ops ---

// PageRef names a page, and optionally the database it must be in.
type PageRef struct {
	Page     string `json:"page" kelso:"summary,target" doc:"Page id (a UUID, lower case with hyphens, as the search and query ops return it)." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Database string `json:"database,omitempty" kelso:"summary,target" doc:"The database the page must be in (its parent), when a policy allows only some databases; the call is not_found otherwise." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

// DatabaseRef names a database.
type DatabaseRef struct {
	Database string `json:"database" kelso:"summary,target" doc:"Database id (a UUID, lower case with hyphens, as notion.database.search returns it)." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
}

var (
	pageTargets     = kit.Targets{"page": CanonicalID, "database": CanonicalID}
	databaseTargets = kit.Targets{"database": CanonicalID}
)

// targets returns pageTargets with more id targets.
func targets(idFields ...string) kit.Targets {
	t := kit.Targets{"page": CanonicalID, "database": CanonicalID}
	for _, f := range idFields {
		t[f] = CanonicalID
	}
	return t
}

// --- requests ---

// request builds a request; the broker adds the fixed Notion-Version header.
func request(ctx kit.Ctx, method, path string, opts ...kit.RequestOption) *kit.Request {
	return ctx.Request(method, path, opts...)
}

// Fixed refusals. They read like Notion's own not_found, so a caller learns nothing about objects outside what it
// named.
var (
	errNotPage      = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "page not found"}
	errOtherDB      = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "page not found in that database"}
	errNotInPage    = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "block not found in that page"}
	errNoDiscussion = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "discussion not found on that page"}
)

// invalid is a refusal of input the schema can't express: the kit's invalid_input, whose fixed-text reason the
// caller sees (a *kit.Error is a service error, whose text the gateway never shows).
func invalid(msg string) *kit.CallError {
	return &kit.CallError{Code: problem.InvalidInput, Reason: msg}
}

// errDiscussionBeyond refuses a reply whose discussion the check didn't reach: the page has more comments than one
// notion.discussion.get call reads, and the discussion's are past them. It is a conflict, not not_found: the
// discussion may well be there.
var errDiscussionBeyond = &kit.CallError{Code: problem.Conflict,
	Reason: "discussion: not among the comments a reply's check reads on that page (notion.discussion.get pages on with its cursor)"}

// pageDatabase returns the id of the database a page is a row of, "" for a page outside any database: the scope
// partition (field maps' scope.database) of everything an op returns about the page.
func pageDatabase(p nPage) string {
	if p.Parent.Type == "database_id" {
		return idOnly(p.Parent.DatabaseID)
	}
	return ""
}

// checkPage reads a page and refuses anything but that page in ref's database (when ref names one), with not_found.
func checkPage(ctx kit.Ctx, ref PageRef) (nPage, error) {
	return checkPageVia(ctx, "", ref)
}

// checkPageVia is checkPage, its request sent as a declared read of readOp when readOp isn't "" (see via).
func checkPageVia(ctx kit.Ctx, readOp string, ref PageRef) (nPage, error) {
	var p nPage
	if err := via(ctx, readOp, request(ctx, "GET", "/pages/{page}", kit.Path(ref.Page)), &p); err != nil {
		return nPage{}, err
	}
	if p.Object != "page" || p.ID != ref.Page {
		return nPage{}, errNotPage
	}
	if ref.Database != "" && (p.Parent.Type != "database_id" || p.Parent.DatabaseID != ref.Database) {
		return nPage{}, errOtherDB
	}
	return p, nil
}
