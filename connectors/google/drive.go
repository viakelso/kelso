package google

import (
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// Reading Google Drive: finding files, a file's details and the text of a document. The folder structure, sharing and
// everything that changes a file are left to raw requests.

// Drive routes, relative to DriveBase, a fence base of the connection's credential (manifest.Route.Base).
const (
	routeFiles      = "/files"
	routeFile       = "/files/{file}"
	routeFileExport = "/files/{file}/export"
)

const (
	defaultFilePage = 20
	maxFilePage     = 100

	driveFileFields = "id,name,mimeType,parents,owners(emailAddress),createdTime,modifiedTime,size,starred,trashed,webViewLink,shortcutDetails(targetId,targetMimeType)"

	mimeGoogle      = "application/vnd.google-apps."
	mimeFolder      = mimeGoogle + "folder"
	mimeShortcut    = mimeGoogle + "shortcut"
	mimeDocument    = mimeGoogle + "document"
	mimePresents    = mimeGoogle + "presentation"
	mimeSpreadsheet = mimeGoogle + "spreadsheet"
)

// --- wire shapes ---

type driveFile struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	MimeType string   `json:"mimeType"`
	Parents  []string `json:"parents"`
	Owners   []struct {
		Email string `json:"emailAddress"`
	} `json:"owners"`
	Created  string `json:"createdTime"`
	Modified string `json:"modifiedTime"`
	Size     string `json:"size"`
	Starred  bool   `json:"starred"`
	Trashed  bool   `json:"trashed"`
	URL      string `json:"webViewLink"`
	Shortcut *struct {
		ID       string `json:"targetId"`
		MimeType string `json:"targetMimeType"`
	} `json:"shortcutDetails"`
}

type driveFiles struct {
	Files            []driveFile `json:"files"`
	NextPageToken    string      `json:"nextPageToken"`
	IncompleteSearch bool        `json:"incompleteSearch"`
}

// --- projections ---

// File is a file or folder in Drive, without its content.
type File struct {
	ID       string        `json:"id" doc:"Drive file id."`
	Name     string        `json:"name" doc:"File name, as its owner or an editor wrote it."`
	MimeType string        `json:"mime_type,omitempty" doc:"The file's type. A folder is application/vnd.google-apps.folder; Google's own documents are application/vnd.google-apps.document, .spreadsheet and .presentation."`
	Folder   string        `json:"folder,omitempty" doc:"Id of the folder it is in. Absent where the account can't see it."`
	Owner    string        `json:"owner,omitempty" doc:"The owner's address. Absent for a file of a shared drive, which has none."`
	Created  string        `json:"created,omitempty" doc:"RFC 3339, UTC."`
	Modified string        `json:"modified,omitempty" doc:"When it was last changed by anyone (RFC 3339, UTC)."`
	Size     *int64        `json:"size,omitempty" doc:"Size in bytes, where Google says it."`
	Starred  bool          `json:"starred,omitempty"`
	Trashed  bool          `json:"trashed,omitempty" doc:"It is in the trash."`
	URL      string        `json:"url,omitempty" doc:"Where a person opens it."`
	Shortcut *FileShortcut `json:"shortcut,omitempty" doc:"The file is a shortcut to another one."`
	// Truncated: name past the connection's max_body_chars, with its length.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// FileShortcut is what a shortcut leads to.
type FileShortcut struct {
	File     string `json:"file" doc:"Id of the file it leads to."`
	MimeType string `json:"mime_type,omitempty" doc:"That file's type."`
}

func projectFile(f *driveFile, chars int) File {
	out := File{ID: f.ID, MimeType: mimeOf(f.MimeType), Created: driveTime(f.Created), Modified: driveTime(f.Modified),
		Starred: f.Starred, Trashed: f.Trashed}
	out.Name = cutText(oneLine(f.Name), chars, "name", &out.Truncated)
	if len(f.Parents) > 0 && validFileID(f.Parents[0]) {
		out.Folder = f.Parents[0]
	}
	if len(f.Owners) > 0 {
		out.Owner = strings.ToLower(oneLine(f.Owners[0].Email))
	}
	if n, err := strconv.ParseInt(f.Size, 10, 64); err == nil && n >= 0 {
		out.Size = &n
	}
	if strings.HasPrefix(f.URL, "https://docs.google.com/") || strings.HasPrefix(f.URL, "https://drive.google.com/") {
		out.URL = oneLine(f.URL)
	}
	if s := f.Shortcut; s != nil && validFileID(s.ID) {
		out.Shortcut = &FileShortcut{File: s.ID, MimeType: mimeOf(s.MimeType)}
	}
	return out
}

func filePage(raw driveFiles, chars int) kit.Page[File] {
	out := kit.Page[File]{Items: []File{}, Complete: true}
	// A page can be short or empty and still have a next one.
	out.Next = out.Rest(raw.NextPageToken != "", raw.NextPageToken)
	if raw.IncompleteSearch {
		out.Short(kit.IncompleteServiceCap)
	}
	seen := map[string]bool{}
	for i := range raw.Files {
		f := &raw.Files[i]
		if !validFileID(f.ID) || len(out.Items) == maxFilePage {
			out.Withhold()
			continue
		}
		if !seen[f.ID] {
			seen[f.ID] = true
			out.Items = append(out.Items, projectFile(f, chars))
		}
	}
	return out
}

// validFileID reports whether s can go into a path. Google documents no form.
func validFileID(s string) bool {
	return s != "" && len(s) <= 256 && !strings.ContainsFunc(s, func(r rune) bool { return !isIDRune(r) })
}

func isIDRune(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_'
}

// mimeOf is s if it has the form of a media type, else "": whoever uploads a file can name any.
func mimeOf(s string) string {
	kind, sub, ok := strings.Cut(s, "/")
	bad := func(p string) bool {
		return p == "" || strings.ContainsFunc(p, func(r rune) bool { return !isIDRune(r) && r != '.' && r != '+' })
	}
	if !ok || len(s) > 128 || bad(kind) || bad(sub) {
		return ""
	}
	return s
}

func driveTime(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// --- google.drive.file.search ---

// FileSearchIn is what the files must match, all of it.
type FileSearchIn struct {
	Text           string `json:"text,omitempty" kelso:"summary,free_text" doc:"Words in the file's name or content." jsonschema:"maxLength=500"`
	Name           string `json:"name,omitempty" kelso:"summary,free_text" doc:"Words the file's name has; Google matches the beginning of a word." jsonschema:"maxLength=500"`
	MimeType       string `json:"mime_type,omitempty" doc:"Only files of this type, such as application/pdf, application/vnd.google-apps.document or application/vnd.google-apps.folder." jsonschema:"maxLength=128,pattern=^[A-Za-z0-9._+-]+/[A-Za-z0-9._+-]+$"`
	Folder         string `json:"folder,omitempty" doc:"Only what is directly in this folder: its id, or root for My Drive." jsonschema:"maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	ModifiedAfter  string `json:"modified_after,omitempty" doc:"Changed after this time (RFC 3339)." jsonschema:"maxLength=64,format=date-time"`
	ModifiedBefore string `json:"modified_before,omitempty" doc:"Changed before this time (RFC 3339)." jsonschema:"maxLength=64,format=date-time"`
	Trashed        bool   `json:"trashed,omitempty" doc:"Search the trash instead."`
	kit.PageInput
}

// driveTerms are the words of a search query that Drive's API and its MCP server spell differently.
type driveTerms struct{ name, inFolder string }

// query is in as Google's query language says it.
func (in FileSearchIn) query(w driveTerms) (string, error) {
	q := []string{"trashed = " + strconv.FormatBool(in.Trashed)}
	for _, c := range []struct{ field, words, term string }{
		{"text", in.Text, "fullText contains "}, {"name", in.Name, w.name + " contains "}} {
		if c.words == "" {
			continue
		}
		s := oneLine(c.words)
		if s == "" {
			return "", invalidInput("input." + c.field + ": no words")
		}
		q = append(q, c.term+quoted(s))
	}
	if in.MimeType != "" {
		q = append(q, "mimeType = "+quoted(in.MimeType))
	}
	if in.Folder != "" {
		q = append(q, strings.ReplaceAll(w.inFolder, "?", quoted(in.Folder)))
	}
	for _, c := range []struct{ field, at, term string }{
		{"modified_after", in.ModifiedAfter, "modifiedTime > "}, {"modified_before", in.ModifiedBefore, "modifiedTime < "}} {
		if c.at == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, c.at)
		if err != nil {
			return "", invalidInput("input." + c.field + ": not an RFC 3339 time")
		}
		q = append(q, c.term+quoted(t.UTC().Format(time.RFC3339)))
	}
	return strings.Join(q, " and "), nil
}

// order is how a search is sorted: Google sorts one for words in the content by how well they fit, and in no other way.
func (in FileSearchIn) order() string {
	if in.Text != "" {
		return ""
	}
	return "modifiedTime desc"
}

func quoted(s string) string {
	return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
}

// FileSearch finds files in Drive.
var FileSearch = kit.Op[FileSearchIn, kit.Page[File]]{
	ID: "google.drive.file.search", Version: 1, Title: "Search files in Drive",
	Summary: "Search files in Google Drive in {connection}: {text} {name}",
	Run: func(ctx kit.Ctx, in FileSearchIn) (kit.Page[File], error) {
		chars, err := maxBodyChars(ctx)
		if err != nil {
			return kit.Page[File]{}, err
		}
		var raw driveFiles
		if kit.ByTool(ctx) {
			raw, err = filesByTool(ctx, in)
		} else {
			raw, err = filesByAPI(ctx, in)
		}
		if err != nil {
			return kit.Page[File]{}, err
		}
		return filePage(raw, chars), nil
	},
}

func filesByAPI(ctx kit.Ctx, in FileSearchIn) (raw driveFiles, err error) {
	q, err := in.query(driveTerms{name: "name", inFolder: "? in parents"})
	if err != nil {
		return raw, err
	}
	return raw, do(ctx, ctx.Request("GET", routeFiles, kit.Query("q", q), kit.QueryIf("orderBy", in.order()),
		kit.Query("pageSize", kit.Limit(in.Limit, defaultFilePage, maxFilePage)), kit.QueryIf("pageToken", in.Cursor),
		kit.Query("fields", "files("+driveFileFields+"),nextPageToken,incompleteSearch"),
		kit.Query("supportsAllDrives", true), kit.Query("includeItemsFromAllDrives", true)), &raw)
}

// --- google.drive.file.get ---

// FileGetIn names one file.
type FileGetIn struct {
	ID string `json:"id" kelso:"summary" doc:"Drive file id, from google.drive.file.search or the file's address." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
}

// FileGet reads a file's details.
var FileGet = kit.Op[FileGetIn, File]{
	ID: "google.drive.file.get", Version: 1, Title: "Read a file's details",
	Summary: "Read the details of Google Drive file {id} in {connection}",
	Run: func(ctx kit.Ctx, in FileGetIn) (File, error) {
		chars, err := maxBodyChars(ctx)
		if err != nil {
			return File{}, err
		}
		f, err := getFile(ctx, in.ID)
		if err != nil {
			return File{}, err
		}
		return projectFile(f, chars), nil
	},
}

func getFile(ctx kit.Ctx, id string) (*driveFile, error) {
	f, err := &driveFile{}, error(nil)
	if kit.ByTool(ctx) {
		f, err = fileByTool(ctx, id)
	} else {
		err = do(ctx, ctx.Request("GET", routeFile, kit.Path(id), kit.Query("fields", driveFileFields), kit.Query("supportsAllDrives", true)), f)
	}
	if err != nil {
		return nil, err
	}
	if !validFileID(f.ID) {
		return nil, kit.ErrUpstreamBody
	}
	return f, nil
}

// --- google.drive.file.text.get ---

// FileTextIn names the file whose text is read.
type FileTextIn struct {
	ID       string `json:"id" kelso:"summary" doc:"Drive file id, from google.drive.file.search or the file's address." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	MaxChars int    `json:"max_chars,omitempty" doc:"Longest text returned, in characters (default 20000, at most the connection's max_body_chars, 200000 unless the owner set it)." jsonschema:"minimum=0"`
}

// FileText is a file's text.
type FileText struct {
	ID       string `json:"id" doc:"Drive file id."`
	Name     string `json:"name" doc:"File name, as its owner or an editor wrote it."`
	Text     string `json:"text" doc:"The text; cut at max_chars characters (truncated.text)."`
	TextFrom string `json:"text_from" doc:"file: the file's own text. export: Google's plain text of a document or presentation, or the first sheet of a spreadsheet as CSV. converted: the text Google makes of the file for AI agents, which can differ from the file a little; of a spreadsheet it is a description. none: Google gives no text, as for an empty document or a picture without any."`
	// Truncated: text at max_chars, with its length, or null for the first sheet of a spreadsheet and for a text so long that
	// Google may have left some out.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Where a FileText's text is from.
const (
	textFile      = "file"
	textExport    = "export"
	textConverted = "converted"
	textNone      = "none"
)

// FileTextGet reads the text of a document.
var FileTextGet = kit.Op[FileTextIn, FileText]{
	ID: "google.drive.file.text.get", Version: 1, Title: "Read a file's text",
	Summary: "Read the text of Google Drive file {id} in {connection}",
	Run: func(ctx kit.Ctx, in FileTextIn) (FileText, error) {
		most, err := maxBodyChars(ctx)
		if err != nil {
			return FileText{}, err
		}
		limit, err := bodyLimit(ctx, in.MaxChars)
		if err != nil {
			return FileText{}, err
		}
		read := textByAPI
		if kit.ByTool(ctx) {
			read = textByTool
		}
		t, err := read(ctx, in.ID)
		if err != nil {
			return FileText{}, err
		}
		out := FileText{ID: in.ID, TextFrom: t.from}
		out.Name = cutText(oneLine(t.name), most, "name", &out.Truncated)
		out.Text = cutText(t.text, limit, "text", &out.Truncated)
		if t.part {
			out.Truncated.CutUnknown("text")
		}
		return out, nil
	},
}

// fileText is a text as it was read. part says that it isn't all of it, or may not be.
type fileText struct {
	name, text, from string
	part             bool
}

func noText(mimeType string) error {
	switch mimeType {
	case mimeShortcut:
		return invalidInput("input.id: a shortcut has no text; google.drive.file.get names the file it leads to")
	case mimeFolder:
		return invalidInput("input.id: a folder has no text; google.drive.file.search lists what is in it")
	}
	return invalidInput("input.id: Google's API gives no text of this type of file, only the file itself")
}

func textByAPI(ctx kit.Ctx, id string) (fileText, error) {
	f, err := getFile(ctx, id)
	if err != nil {
		return fileText{}, err
	}
	t := fileText{name: f.Name, from: textExport}
	var req *kit.Request
	switch {
	case f.MimeType == mimeDocument || f.MimeType == mimePresents:
		req = ctx.Request("GET", routeFileExport, kit.Path(id), kit.Query("mimeType", "text/plain"))
	case f.MimeType == mimeSpreadsheet:
		t.part = true // the export has the first sheet, and no word of others
		req = ctx.Request("GET", routeFileExport, kit.Path(id), kit.Query("mimeType", "text/csv"))
	case isText(f.MimeType):
		t.from = textFile
		req = ctx.Request("GET", routeFile, kit.Path(id), kit.Query("alt", "media"), kit.Query("supportsAllDrives", true))
	default:
		return fileText{}, noText(f.MimeType)
	}
	resp, err := ctx.DoRaw(req)
	if err != nil {
		return fileText{}, err
	}
	if resp.Status < 200 || resp.Status > 299 {
		return fileText{}, googleError(resp, now(ctx))
	}
	if !utf8.Valid(resp.Body) {
		return fileText{}, invalidInput("input.id: the file isn't text in UTF-8")
	}
	if t.text = plainText(string(resp.Body)); t.text == "" {
		t.from = textNone
	}
	return t, nil
}

// plainText is s without the byte order mark and the line ends that Google's exports have.
func plainText(s string) string {
	return strings.ReplaceAll(strings.TrimPrefix(s, "\ufeff"), "\r\n", "\n")
}

func isText(mimeType string) bool {
	return strings.HasPrefix(mimeType, "text/") || strings.HasSuffix(mimeType, "+json") || strings.HasSuffix(mimeType, "+xml") ||
		slices.Contains([]string{"application/json", "application/xml", "application/javascript", "application/yaml", "application/x-yaml"}, mimeType)
}
