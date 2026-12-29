package fakes

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// Notion files (docs/design/25-files.md, Per connector). Notion answers a file it hosts as a file
// object whose url is a signed URL on its storage host, valid for an hour, that needs no credential; every read of
// the block or page signs a fresh one. The fake does the same: file blocks (file, image, pdf, video, audio) carry
// {"type": "file", "file": {"url", "expiry_time"}, "name", "caption"}, external ones {"type": "external",
// "external": {"url"}}, and files properties a list of such objects. HostNotionFiles serves the bytes at
// /<space>/<file>/<name> for a signature that matches and hasn't expired on the fakes' clock (403 otherwise, as S3
// answers), and never looks at an Authorization header: a credential sent there is a leak the canary tests catch
// (Env.FileHeaders). Signatures carry SignedCanary, so FindSignedURL finds a signed URL wherever it leaks.

// HostNotionFiles is Notion's signed storage host (the manifest's files host notion-files).
const HostNotionFiles = "prod-files-secure.s3.us-west-2.amazonaws.com"

func init() { Hosts = append(Hosts, HostNotionFiles) }

// Notion file fixtures: a workspace page with files, its blocks, a subpage with a file, and the other team's
// database's files property.
const (
	NotionFilesPage    = "7a5c0000-0000-4000-8000-0000000000f1" // a shared workspace page with files
	NotionFilesSubpage = "7a5c0000-0000-4000-8000-0000000000f2" // a subpage of it, with a file of its own
	NotionFileBlockPDF = "b1000000-0000-4000-8000-0000000000f1" // a pdf block on NotionFilesPage
	NotionFileToggle   = "b1000000-0000-4000-8000-0000000000f2" // a toggle on NotionFilesPage holding NotionFileImage
	NotionFileImage    = "b1000000-0000-4000-8000-0000000000f3" // an image block nested in the toggle
	NotionFileExternal = "b1000000-0000-4000-8000-0000000000f4" // an external file block on NotionFilesPage
	NotionFileSubBlock = "b1000000-0000-4000-8000-0000000000f5" // a file block on the subpage
	NotionFilesProp    = "Attachments"                          // NotionDBOther's files property
	NotionFilesPropID  = "ot%3Aat"                              // its property id (what file references name)
	NotionFileRowBlock = "b1000000-0000-4000-8000-0000000000f6" // a file block on NotionOther1, a row of NotionDBOther
	NotionSpace        = "e0a1c3d4-0000-4000-8000-000000000001" // the storage path's workspace segment

	// NotionFilePDFData is the bytes of NotionFileBlockPDF.
	NotionFilePDFData = "%PDF-1.7\n% fake handbook scan\n"
)

// NotionFile is a file object of the fake: hosted (Data, under a file id) or external (ExternalURL).
type NotionFile struct {
	FileID      string // the storage path's file segment (a UUID)
	Name        string
	Data        []byte
	ExternalURL string
}

type notionFiles struct {
	mu     sync.Mutex
	key    []byte
	blocks map[string]*NotionFile              // block id → its file
	props  map[string]map[string][]*NotionFile // page id → files property name → files
	byFile map[string]*NotionFile              // file id → hosted file
}

// fileFixtures adds the file fixtures (newNotion calls it once, after fixtures).
func (n *Notion) fileFixtures() {
	n.files = &notionFiles{key: []byte(canary.New("notion-file-sign")), blocks: map[string]*NotionFile{},
		props: map[string]map[string][]*NotionFile{}, byFile: map[string]*NotionFile{}}
	t0 := ScriptEpoch.Add(-24 * time.Hour)
	n.pages[NotionFilesPage] = &NotionPage{ID: NotionFilesPage, Parent: NotionParent{"workspace", ""}, Title: "Shared files",
		Created: t0, Edited: t0, CreatedBy: NotionAlice, EditedBy: NotionAlice, Shared: true}
	n.pages[NotionFilesSubpage] = &NotionPage{ID: NotionFilesSubpage, Parent: NotionParent{"page_id", NotionFilesPage},
		Title: "Archive", Created: t0, Edited: t0, CreatedBy: NotionAlice, EditedBy: NotionAlice}
	block := func(id, typ string, parent NotionParent) {
		n.blocks[id] = &NotionBlock{ID: id, Type: typ, Parent: parent, Created: t0, Edited: t0, EditedBy: NotionBob}
		n.children[parent.ID] = append(n.children[parent.ID], id)
	}
	fp := NotionParent{"page_id", NotionFilesPage}
	block(NotionFileBlockPDF, "pdf", fp)
	block(NotionFileToggle, "toggle", fp)
	block(NotionFileImage, "image", NotionParent{"block_id", NotionFileToggle})
	block(NotionFileExternal, "file", fp)
	n.children[NotionFilesPage] = append(n.children[NotionFilesPage], NotionFilesSubpage)
	block(NotionFileSubBlock, "file", NotionParent{"page_id", NotionFilesSubpage})
	n.PutBlockFile(NotionFileBlockPDF, NotionFile{FileID: "f11e0000-0000-4000-8000-000000000001", Name: "handbook scan.pdf", Data: []byte(NotionFilePDFData)})
	n.PutBlockFile(NotionFileImage, NotionFile{FileID: "f11e0000-0000-4000-8000-000000000002", Data: []byte("\x89PNG\r\n\x1a\nfake")})
	n.PutBlockFile(NotionFileExternal, NotionFile{Name: "vendor terms.pdf", ExternalURL: "https://vendor.example/terms.pdf"})
	n.PutBlockFile(NotionFileSubBlock, NotionFile{FileID: "f11e0000-0000-4000-8000-000000000003", Name: "old.txt", Data: []byte("old")})
	block(NotionFileRowBlock, "file", NotionParent{"page_id", NotionOther1})
	n.PutBlockFile(NotionFileRowBlock, NotionFile{FileID: "f11e0000-0000-4000-8000-000000000005", Name: "row.txt", Data: []byte("row")})

	if db := n.databases[NotionDBOther]; db != nil {
		db.Props = append(db.Props, NotionSchemaProp{ID: NotionFilesPropID, Name: NotionFilesProp, Type: "files"})
	}
	n.PutPropertyFiles(NotionOther1, NotionFilesProp,
		NotionFile{FileID: "f11e0000-0000-4000-8000-000000000004", Name: "estimate.csv", Data: []byte("item,days\nlogin,3\n")},
		NotionFile{Name: "board", ExternalURL: "https://board.example/x"})
}

// PutBlockFile sets the file of a file block (the block must exist with a file type).
func (n *Notion) PutBlockFile(block string, f NotionFile) {
	n.files.mu.Lock()
	defer n.files.mu.Unlock()
	n.files.blocks[block] = &f
	if f.FileID != "" {
		n.files.byFile[f.FileID] = &f
	}
}

// PutPropertyFiles sets a page's files property value.
func (n *Notion) PutPropertyFiles(page, prop string, files ...NotionFile) {
	n.files.mu.Lock()
	defer n.files.mu.Unlock()
	if n.files.props[page] == nil {
		n.files.props[page] = map[string][]*NotionFile{}
	}
	var list []*NotionFile
	for _, f := range files {
		p := &f
		list = append(list, p)
		if f.FileID != "" {
			n.files.byFile[f.FileID] = p
		}
	}
	n.files.props[page][prop] = list
}

// PutBlock adds a block (for tests that build deep chains); the caller holds no lock.
func (n *Notion) PutBlock(b NotionBlock) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.blocks[b.ID] = &b
	n.children[b.Parent.ID] = append(n.children[b.Parent.ID], b.ID)
}

// notionFileTTL is how long a signed URL is valid, as Notion's.
const notionFileTTL = time.Hour

// fileJSON is a file object with a fresh signed URL (callers hold n.mu, not n.files.mu).
func (n *Notion) fileJSON(f *NotionFile) map[string]any {
	out := map[string]any{"name": f.Name}
	if f.ExternalURL != "" {
		out["type"], out["external"] = "external", map[string]any{"url": f.ExternalURL}
		return out
	}
	now := n.clock.Now().UTC()
	out["type"] = "file"
	out["file"] = map[string]any{"url": n.signedFileURL(f, now), "expiry_time": notionTime(now.Add(notionFileTTL))}
	return out
}

// signedFileURL signs a URL for f valid for notionFileTTL from now.
func (n *Notion) signedFileURL(f *NotionFile, now time.Time) string {
	name := f.Name
	if name == "" {
		name = "Untitled"
	}
	p := "/" + NotionSpace + "/" + f.FileID + "/" + uriComponent(name)
	date := now.Format("20060102T150405Z")
	q := url.Values{
		"X-Amz-Algorithm":     {"AWS4-HMAC-SHA256"},
		"X-Amz-Credential":    {"ASIAFAKEFAKEFAKE/" + now.Format("20060102") + "/us-west-2/s3/aws4_request"},
		"X-Amz-Date":          {date},
		"X-Amz-Expires":       {strconv.Itoa(int(notionFileTTL / time.Second))},
		"X-Amz-Signature":     {n.fileSignature(NotionSpace+"/"+f.FileID+"/"+name, date)},
		"X-Amz-SignedHeaders": {"host"},
		"x-id":                {"GetObject"},
	}
	return "https://" + HostNotionFiles + p + "?" + q.Encode()
}

// fileSignature signs an object key (space/file/name, decoded) and a date. S3 verifies a presigned URL against the
// key it decodes from the request path, not the path's bytes, so the fake does too: a path that encodes the name
// differently but decodes to the same key passes, and one that decodes to another name doesn't.
func (n *Notion) fileSignature(key, date string) string {
	m := hmac.New(sha256.New, n.files.key)
	m.Write([]byte(key + "\x00" + date))
	return SignedCanary + "-" + hex.EncodeToString(m.Sum(nil))
}

// uriComponent encodes s as JavaScript's encodeURIComponent does (everything but A-Z a-z 0-9 - _ . ! ~ * ' ( )),
// which is how Notion's URLs encode file names: unlike Go's url.PathEscape it escapes "+", "&", "=", "$", ",", ";",
// ":" and "@".
func uriComponent(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// blockFileJSON adds a file block's file object to its content (blockJSON calls it).
func (n *Notion) blockFileJSON(b *NotionBlock, content map[string]any) {
	n.files.mu.Lock()
	f := n.files.blocks[b.ID]
	n.files.mu.Unlock()
	if f == nil {
		return
	}
	content["caption"] = richTextJSON(b.Text) // an attached upload's caption; "" for the fixtures
	for k, v := range n.fileJSON(f) {
		content[k] = v
	}
}

// filesJSON is a page's files property value (valueJSON calls it).
func (n *Notion) filesJSON(page, prop string) []any {
	n.files.mu.Lock()
	list := n.files.props[page][prop]
	n.files.mu.Unlock()
	out := []any{}
	for _, f := range list {
		out = append(out, n.fileJSON(f))
	}
	return out
}

// filesHandler serves HostNotionFiles: GET or HEAD /<space>/<file>/<name> with a valid, unexpired signature.
func (n *Notion) filesHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		denied := func() {
			w.Header().Set("Content-Type", "application/xml")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte("<Error><Code>AccessDenied</Code><Message>Request has expired</Message></Error>"))
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		segs := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
		q := r.URL.Query()
		if len(segs) != 3 || segs[0] != NotionSpace {
			denied()
			return
		}
		name, err := url.PathUnescape(segs[2])
		if err != nil {
			denied()
			return
		}
		date, sig := q.Get("X-Amz-Date"), q.Get("X-Amz-Signature")
		at, err := time.Parse("20060102T150405Z", date)
		if err != nil || !hmac.Equal([]byte(sig), []byte(n.fileSignature(segs[0]+"/"+segs[1]+"/"+name, date))) ||
			n.clock.Now().After(at.Add(notionFileTTL)) {
			denied()
			return
		}
		n.files.mu.Lock()
		f := n.files.byFile[segs[1]]
		n.files.mu.Unlock()
		if f == nil {
			denied()
			return
		}
		w.Header().Set("Content-Type", "binary/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(f.Data)))
		w.Header().Set("ETag", `"`+f.FileID+`"`)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(f.Data)
		}
	})
}
