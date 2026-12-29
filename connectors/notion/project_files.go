package notion

import (
	"net/url"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// File references in projections (docs/design/25-files.md, "Projections drop file URLs").
//
// Notion answers a file it hosts as a signed URL on its storage host, valid for an hour, that needs no credential: a
// bearer link, a file secret. No projection carries one. Instead a file block (file, image, pdf, video, audio) and
// each file of a files property carry a file reference: the notion.file.download call that fetches it, whose
// metadata step reads a fresh signed URL and proves the file belongs to the page. External files (links to anywhere)
// carry their name and external: true, and no reference; their URL is not projected either.

// FileRef is a file reference: calling Op with Args downloads the file (kit.FileRef).
type FileRef = kit.FileRef

// PropertyFile is one file of a files property: its name (free text), and a reference to download it when Notion
// hosts it.
type PropertyFile struct {
	Name     string   `json:"name"`
	External bool     `json:"external,omitempty"`
	File     *FileRef `json:"file,omitempty"`
}

// nFile is a Notion file object: a file block's content (with its caption beside it) or an entry of a files property.
// Type is "file" (hosted by Notion, a signed URL) or "external" (a link).
type nFile struct {
	Type     string    `json:"type"`
	Name     string    `json:"name"`
	File     *nFileURL `json:"file"`
	External *nFileURL `json:"external"`
}

type nFileURL struct {
	URL        string `json:"url"`
	ExpiryTime string `json:"expiry_time"`
}

// Notion file types.
const (
	fileHosted   = "file"
	fileExternal = "external"
)

// fileBlockTypes are the block types whose content is a file object.
var fileBlockTypes = map[string]bool{"file": true, "image": true, "pdf": true, "video": true, "audio": true}

// fileArgs is the input of a notion.file.download call for a page's file: the page, its database when it has one,
// and the block or the property and index.
func fileArgs(page, database string) map[string]any {
	args := map[string]any{"page": page}
	if database != "" {
		args["database"] = database
	}
	return args
}

// listedFile is blockFile for a child listed under parent (a page or a block): only when the child's own parent is
// parent. A synced copy lists the original's children, whose parent is the original block on another page; their
// references would name a page the download refuses, so they get none.
func listedFile(out Block, b nBlock, parent, page, database string) Block {
	under := b.Parent.Type == "page_id" && b.Parent.PageID == parent || b.Parent.Type == "block_id" && b.Parent.BlockID == parent
	if parent == "" || !under {
		return out
	}
	return blockFile(out, b, page, database)
}

// blockFile sets the file reference of a hosted file block of page (database is the page's, "" outside any).
func blockFile(out Block, b nBlock, page, database string) Block {
	if !fileBlockTypes[b.Type] || b.content.Type != fileHosted || !isID(page) || !isID(b.ID) {
		return out
	}
	args := fileArgs(page, database)
	args["block"] = b.ID
	out.File = &FileRef{Op: opFileDownload, Args: args}
	return out
}

// propertyFiles sets the files of out's files properties from the page's values, a reference for each hosted file.
func propertyFiles(out *Page, p nPage) {
	if !isID(p.ID) {
		return
	}
	for i := range out.Properties {
		prop := &out.Properties[i]
		v, ok := p.Properties[prop.Name]
		if !ok || v.Type != "files" {
			continue
		}
		for j, f := range v.Files {
			pf := PropertyFile{Name: fileName(f), External: f.Type == fileExternal}
			if f.Type == fileHosted && j < maxFileIndex && propIDRE.MatchString(prop.ID) {
				args := fileArgs(p.ID, out.Database)
				// The property's id, not its name: the name is free text the screen may withhold.
				args["property"], args["index"] = prop.ID, j
				pf.File = &FileRef{Op: opFileDownload, Args: args}
			}
			prop.Files = append(prop.Files, pf)
		}
	}
}

// fileName is a file's name: Notion's name, or else the last segment of a hosted file's path (never its query).
func fileName(f nFile) string {
	if f.Name != "" {
		return f.Name
	}
	if f.Type != fileHosted || f.File == nil {
		return ""
	}
	u, err := url.Parse(f.File.URL)
	if err != nil {
		return ""
	}
	seg := u.EscapedPath()
	if i := strings.LastIndexByte(seg, '/'); i >= 0 {
		seg = seg[i+1:]
	}
	name, err := url.PathUnescape(seg)
	if err != nil {
		return ""
	}
	return name
}
