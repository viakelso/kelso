package notion

import (
	"errors"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// File downloads (docs/design/25-files.md, Per connector).
//
// notion.file.download fetches a file Notion hosts for a page: a file, image, pdf, video or audio block within the
// page, or one file of a files property of the page. Its metadata step (sent in Describe and again before every file
// step) is two declared reads:
//
//   - the read op the file belongs to, run with the download's targets (kit.ReadOp): notion.block.get with the
//     block, page and database, which walks the block's parents up to the page (through blocks that are neither a
//     subpage nor a database) and checks the page's database; or notion.page.get with the page and database. Policy
//     decides it as that op on those targets, so page- and database-scoped rules cover downloads, and its error
//     stops the download unchanged (withheld_by_filter, not_found, limit_exceeded), except a block outside the page
//     or a page outside the database: file_not_in_target naming page or database;
//   - the same block or page once more as a bound read (kit.Read, GET /blocks/{block} or /pages/{page}, decided on
//     the id alone), because the projection carries no URL: its answer has the fresh signed URL.
//
// So a block download sends the block, one read per parent, the page (notion.block.get always reads it, for the
// database: the scope partition) and the bound read: within 09's eight declared reads per Describe and per Run up to
// five parents; a deeper block is refused by the limit. A file name with ";" or a literal "%XX" can't fill a path
// segment (kit.PlainSegment) and is refused as upstream_error before any file step. The file step sends the signed URL as its first hop to the storage host (files host notion-files, cred:
// none), its path as the route's parameters (bound into an approval) and its query as the signed query, unchanged in
// content. A file of type external is a link to anywhere and is refused as file_external, as is a hosted URL on any
// other host. Notion gives no size and no type; the version is the storage path without the name, which changes
// when the file is replaced.
//

// NotionFilesHost is the signed storage host of files uploaded to Notion (the manifest's files host notion-files),
// checked in 2026-12.
const NotionFilesHost = "prod-files-secure.s3.us-west-2.amazonaws.com"

// Op ids of the files ops; constants, so the projections and the metadata step can name them without an
// initialisation cycle.
const (
	opBlockGet     = "notion.block.get"
	opFileDownload = "notion.file.download"
	opPageGet      = "notion.page.get"
)

// maxFileIndex bounds a files property's index. It is kelso's own bound on one input value, not Notion's: Notion's
// 100 elements an array (https://developers.notion.com/reference/request-limits) cap what one request sets, not what
// a property holds, so a file past index 99 can't be downloaded by index.
const maxFileIndex = 100

// --- notion.block.get ---

// BlockGetIn reads one block.
type BlockGetIn struct {
	Block    string `json:"block" kelso:"summary,target" doc:"Block id (a UUID, lower case with hyphens, as notion.block.list returns it)." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Page     string `json:"page,omitempty" kelso:"summary,target" doc:"The page the block must lie within (below no other page or database); the call is not_found otherwise." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Database string `json:"database,omitempty" kelso:"summary,target" doc:"The database the page must be in (needs page); the call is not_found otherwise." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	kit.View
}

// BlockDetail is one block with its parent: the projection of a block, where it lives, and, when the input named
// them, its page and the page's database.
type BlockDetail struct {
	Block
	Parent   Parent `json:"parent"`
	PageID   string `json:"page_id,omitempty"`
	Database string `json:"database,omitempty"`
}

// BlockGet reads one block with the page it lies on and that page's database. Its parents are followed up to the
// page (through blocks that are neither a subpage nor a database) and the page is read, so the output always names
// the page and its database: the scope partition database-scoped data rules and modes apply to, whatever the
// input names. With page, the block must lie on that page, and with database, the page must be in it; anything
// else, and a block whose page can't be reached within maxDepth parents, is not_found.
var BlockGet = kit.Op[BlockGetIn, BlockDetail]{
	ID: opBlockGet, Version: 1, Title: "Get a block", Summary: "Read Notion block {block} (page {page})",
	Targets: targets("block"),
	Run: func(ctx kit.Ctx, in BlockGetIn) (BlockDetail, error) {
		if in.Database != "" && in.Page == "" {
			return BlockDetail{}, invalid("database: name the page too")
		}
		read := func(id string, b *nBlock) error {
			return do(ctx, request(ctx, "GET", "/blocks/{block}", kit.Path(id)), b)
		}
		// The first request is the block itself: a bound declared read of this op for {block} is exactly it.
		b, err := getBlock(ctx, read, in.Block)
		if err != nil {
			return BlockDetail{}, err
		}
		page, _, err := pageOf(b, maxDepth, read)
		switch {
		case errors.Is(err, errOutside) && in.Page != "":
			return BlockDetail{}, errNotInPage
		case errors.Is(err, errOutside):
			return BlockDetail{}, errNoBlockPage
		case err != nil:
			return BlockDetail{}, err // a parent's read failed (withheld, rate limited, …): unchanged
		case in.Page != "" && page != in.Page:
			return BlockDetail{}, errNotInPage
		}
		p, err := checkPage(ctx, PageRef{Page: page, Database: in.Database})
		if err != nil {
			return BlockDetail{}, err
		}
		out := BlockDetail{Block: projectBlock(b), Parent: projectParent(b.Parent), PageID: page, Database: pageDatabase(p)}
		out.Block = blockFile(out.Block, b, page, out.Database)
		return out, nil
	},
}

// getBlock reads a block with read and refuses an answer that isn't that block (not_found).
func getBlock(_ kit.Ctx, read func(string, *nBlock) error, id string) (nBlock, error) {
	var b nBlock
	if err := read(id, &b); err != nil {
		return nBlock{}, err
	}
	if b.Object != "block" || b.ID != id {
		return nBlock{}, errNotFoundBlock
	}
	return b, nil
}

var errNotFoundBlock = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "block not found"}

// errOutside: the chain from a block doesn't reach the page through plain blocks.
const errOutside = constError("notion: block outside the page")

// errNoBlockPage: a block whose parents don't reach a page within maxDepth (or end at anything but a page).
var errNoBlockPage = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "block not found on a page"}

// pageOf follows b's parents with read up to the page the block lies on and returns its id: through blocks only,
// none a subpage or a database, at most budget reads. It also returns the number of reads it made; errOutside when
// the chain ends at anything but a page or is longer than budget; a failed read is its error, unchanged.
func pageOf(b nBlock, budget int, read func(string, *nBlock) error) (string, int, error) {
	reads := 0
	parent := b.Parent
	for {
		switch parent.Type {
		case "page_id":
			if !isID(parent.PageID) {
				return "", reads, errOutside
			}
			return idOnly(parent.PageID), reads, nil
		case "block_id":
			if reads >= budget || !isID(parent.BlockID) {
				return "", reads, errOutside
			}
			var pb nBlock
			if err := read(parent.BlockID, &pb); err != nil {
				return "", reads, err
			}
			reads++
			if pb.Object != "block" || pb.ID != parent.BlockID || pb.Type == "child_page" || pb.Type == "child_database" {
				return "", reads, errOutside
			}
			parent = pb.Parent
		default:
			return "", reads, errOutside
		}
	}
}

// --- notion.file.download ---

// FileDownloadIn downloads a file of a page: name the block, or the files property and the file's index in it.
type FileDownloadIn struct {
	PageRef
	Block    string `json:"block,omitempty" kelso:"summary,target" doc:"A file, image, pdf, video or audio block of the page (a block's file reference names it). Name the block or the property, not both." jsonschema:"minLength=36,maxLength=36,pattern=^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"`
	Property string `json:"property,omitempty" kelso:"summary" doc:"A files property of the page, by its property id (the page's properties[].id; a property file's reference names it)." jsonschema:"minLength=1,maxLength=64,pattern=^[!-~]+$"`
	Index    int    `json:"index,omitempty" kelso:"summary" doc:"Which file of the property, from 0." jsonschema:"minimum=0,maximum=99"`
	kit.DeliverField
}

// Fixed refusals of the download.
var (
	errFileExternal = &kit.CallError{Code: problem.FileExternal, Reason: "the file is not hosted by Notion's file storage"}
	errNotFileBlock = invalid("block: not a file, image, pdf, video or audio block")
	errNotFiles     = invalid("property: not a files property of the page")
	errNoSuchFile   = invalid("index: the property has no file at this index")
)

// fileSource is what the metadata step found: the file object and who and what it belongs to.
type fileSource struct {
	file   nFile
	author string
	item   kit.FileItem
}

// FileDownload downloads a file Notion hosts for a page: metadata (its name) by default, its content inline or
// through a handle when asked.
var FileDownload = kit.Op[FileDownloadIn, kit.FileResult]{
	ID: opFileDownload, Version: 1, Title: "Download a file",
	Summary: "Download a file of Notion page {page} (database {database}, block {block}, property {property} #{index})",
	Targets: targets("block"),
	Run: func(ctx kit.Ctx, in FileDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, invalid("deliver: metadata, inline or handle")
		}
		switch {
		case (in.Block == "") == (in.Property == ""):
			return kit.FileResult{}, invalid("name the block or the property")
		case in.Block != "" && in.Index != 0:
			return kit.FileResult{}, invalid("index: for a property only")
		case in.Property != "" && !propIDRE.MatchString(in.Property):
			return kit.FileResult{}, invalid("property: a property id (printable ASCII, at most 64 bytes)")
		case in.Index < 0 || in.Index >= maxFileIndex:
			return kit.FileResult{}, invalid("index: 0 to 99")
		}
		src, err := fileMetadata(ctx, in)
		if err != nil {
			return kit.FileResult{}, err
		}
		space, file, name, query, err := signedFile(src.file)
		if err != nil {
			return kit.FileResult{}, err
		}
		meta := kit.FileMeta{Name: fileName(src.file), Size: -1, Author: src.author, Item: &src.item,
			Version: space + "/" + file}
		if meta.Name == "" {
			meta.Name = name
		}
		opts := []kit.RequestOption{kit.Path(space, file, name)}
		for _, k := range slices.Sorted(maps.Keys(query)) {
			for _, v := range query[k] {
				opts = append(opts, kit.Query(k, v))
			}
		}
		d, err := kit.Download(ctx, ctx.Request("GET", "/{space}/{file}/{name}", opts...), meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// readRaw sends a declared read of readOp's route GET path{id} and decodes the answer.
func readRaw(ctx kit.Ctx, readOp, path string, id string, out any) error {
	resp, err := kit.ReadRaw(ctx, readOp, request(ctx, "GET", path, kit.Path(id)))
	if err != nil {
		return err
	}
	if se := ErrorFor(resp, now(ctx)); se != nil {
		return se
	}
	return kit.Decode(ctx, resp, out)
}

// fileMetadata is the metadata step. It first runs the read op the file belongs to with the download's targets
// (kit.ReadOp: notion.block.get with the page and database, or notion.page.get), so policy decides the read on
// them and the read's data rules apply: an error stops the download unchanged (withheld_by_filter, not_found, …),
// except the read op's own "not in that page / database" refusals, which are file_not_in_target naming the field.
// The projection carries no signed URL, so one bound declared read of the same object (kit.Read, decided on the
// block or page alone) then fetches the file object with a fresh one, checked to be the same file.
//
// A page that is a database row must be named with its database (its file references do): the download's scope
// partition is its database target (the manifest's scope: {database: target.database}), so a call that left the
// database out would escape database-scoped data rules. It is refused as file_not_in_target naming database, like a
// page of another database.
func fileMetadata(ctx kit.Ctx, in FileDownloadIn) (fileSource, error) {
	if in.Block != "" {
		var d BlockDetail
		err := kit.ReadOp(ctx, opBlockGet, BlockGetIn{Block: in.Block, Page: in.Page, Database: in.Database}, &d)
		if err != nil {
			return fileSource{}, notInTarget(err)
		}
		if d.ID != in.Block || !fileBlockTypes[d.Type] {
			return fileSource{}, errNotFileBlock
		}
		if d.Database != in.Database {
			return fileSource{}, &kit.ErrNotInTarget{Field: "database"}
		}
		b, err := getBlock(ctx, func(id string, b *nBlock) error { return readRaw(ctx, opBlockGet, "/blocks/{block}", id, b) }, in.Block)
		if err != nil {
			return fileSource{}, err
		}
		if b.Type != d.Type {
			return fileSource{}, errNotFileBlock
		}
		return fileSource{file: b.content.nFile, author: idOnly(b.LastEditedBy.ID),
			item: kit.FileItem{Type: "notion.block", ID: b.ID}}, nil
	}
	var pg Page
	if err := kit.ReadOp(ctx, opPageGet, PageGetIn{PageRef: in.PageRef}, &pg); err != nil {
		return fileSource{}, notInTarget(err)
	}
	if pg.Database != in.Database {
		return fileSource{}, &kit.ErrNotInTarget{Field: "database"}
	}
	if !hasFiles(pg, in.Property) {
		return fileSource{}, errNotFiles
	}
	var p nPage
	if err := readRaw(ctx, opPageGet, "/pages/{page}", in.Page, &p); err != nil {
		return fileSource{}, err
	}
	if p.Object != "page" || p.ID != in.Page {
		return fileSource{}, errNotPage
	}
	v, ok := propertyByID(p, in.Property)
	if !ok || v.Type != "files" {
		return fileSource{}, errNotFiles
	}
	if in.Index >= len(v.Files) {
		return fileSource{}, errNoSuchFile
	}
	// No author: Notion doesn't say who uploaded a property's file, and the page's last editor may be anyone who
	// edited any property since. An unknown author is untrusted.
	return fileSource{file: v.Files[in.Index], item: kit.FileItem{Type: "notion.page", ID: p.ID}}, nil
}

// propIDRE is a Notion property id as the download names it: printable ASCII ("title", "ot%3Aat"), not free text.
var propIDRE = regexp.MustCompile(`^[!-~]{1,64}$`)

// propertyByID finds a page's property value by its id.
func propertyByID(p nPage, id string) (nPropValue, bool) {
	for _, v := range p.Properties {
		if v.ID == id {
			return v, true
		}
	}
	return nPropValue{}, false
}

// hasFiles reports whether a page's projection has a files property with id prop (an index beyond its files is
// errNoSuchFile after the raw read, which holds the same list).
func hasFiles(p Page, prop string) bool {
	for _, pr := range p.Properties {
		if pr.ID == prop {
			return pr.Type == "files"
		}
	}
	return false
}

// notInTarget turns the read op's refusals of a block outside the named page, or a page outside the named
// database, into file_not_in_target naming the field; any other error is returned unchanged.
func notInTarget(err error) error {
	switch {
	case errors.Is(err, errNotInPage):
		return &kit.ErrNotInTarget{Field: "page"}
	case errors.Is(err, errOtherDB):
		return &kit.ErrNotInTarget{Field: "database"}
	}
	return err
}

// signedFile checks a file object for the file step: hosted by Notion (type file; external is file_external), its
// URL https on NotionFilesHost with no user info, port or fragment and a path of exactly three plain segments (the
// route's space, file and name), and a signed query. It returns the path's segments, unescaped, and the query. A URL
// on another host is file_external; a malformed one is a broken answer.
func signedFile(f nFile) (space, file, name string, query url.Values, err error) {
	if f.Type != fileHosted {
		return "", "", "", nil, errFileExternal
	}
	if f.File == nil || f.File.URL == "" || len(f.File.URL) > 8192 {
		return "", "", "", nil, kit.ErrUpstreamBody
	}
	u, perr := url.Parse(f.File.URL)
	if perr != nil {
		return "", "", "", nil, kit.ErrUpstreamBody
	}
	if u.Scheme != "https" || u.Host != NotionFilesHost || u.User != nil || u.Opaque != "" {
		return "", "", "", nil, errFileExternal
	}
	if u.Fragment != "" || u.RawQuery == "" {
		return "", "", "", nil, kit.ErrUpstreamBody
	}
	segs := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	if len(segs) != 3 || !strings.HasPrefix(u.EscapedPath(), "/") {
		return "", "", "", nil, kit.ErrUpstreamBody
	}
	parts := make([]string, 3)
	for i, s := range segs {
		v, uerr := url.PathUnescape(s)
		if uerr != nil || !kit.PlainSegment(v) {
			return "", "", "", nil, kit.ErrUpstreamBody
		}
		parts[i] = v
	}
	q, qerr := url.ParseQuery(u.RawQuery)
	if qerr != nil || len(q) == 0 {
		return "", "", "", nil, kit.ErrUpstreamBody
	}
	return parts[0], parts[1], parts[2], q, nil
}
