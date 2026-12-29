package telegram

import (
	"bytes"
	"encoding/json"
	"path"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// File downloads (docs/design/25-files.md, Per connector).
//
// The Bot API serves a file in two steps: getFile answers its size, a stable unique id and a file_path, and the bytes
// are at /file/bot<token>/<file_path> on the API host. The token is in the path: the manifest's files.path makes the
// broker insert "/file/bot<token>" in front of the download route "/{file_path+}", after its route and fence checks,
// and refuse every redirect. The placeholder's segment rules (kit.Prepare here, the broker at step 8) keep a
// crafted file_path from reaching /bot<token>/<method>; the op checks the service's file_path against them first
// and treats one that fails as a broken answer.
//
// The Bot API can't tell which chat a file came from, so no chat can be bound: telegram.file.download has no target
// fields (binding connection). By the policy's rule a missing target counts as every value, so a rule scoped to
// chats denies it and only a rule for the whole connection allows it.

// MaxFileBytes is the Bot API's limit on a file a bot can download (20 MB).
const MaxFileBytes = 20 << 20

// fileIDRE: a Bot API file id is opaque, made of base64url characters.
var fileIDRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,256}$`)

// FileIn names a file the bot received.
type FileIn struct {
	FileID string `json:"file_id" kelso:"summary" doc:"The file's file_id, as a message's photo, document, audio, video or voice names it. Ids are per bot." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
}

// FileGetIn reads a file's facts. FileName, as on telegram.file.download, is the name the message's file reference
// carries: getFile has none, so it is echoed as the answer's file_name; without it the file would be named after
// its storage path (file_30.txt).
type FileGetIn struct {
	FileIn
	FileName string `json:"file_name,omitempty" doc:"The file's name, as the message's file reference names it (a document's file_name); echoed as file_name. getFile has no name: without it only the storage path (file_3.pdf) names the file." jsonschema:"maxLength=255"`
}

// File is getFile's answer: the file's size in bytes, its unique id (the same for every bot and over time) and the
// path the download fetches; and the name the caller gave (file_name), since Telegram gives none.
type File struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id"`
	FileSize     *int64 `json:"file_size,omitempty"`
	FilePath     string `json:"file_path,omitempty"`
	FileName     string `json:"file_name,omitempty"`
}

type tgFile struct {
	FileID       string `json:"file_id"`
	FileUniqueID string `json:"file_unique_id"`
	FileSize     *int64 `json:"file_size"`
	FilePath     string `json:"file_path"`
}

// errFileTooBig: the Bot API refuses getFile for a file over 20 MB.
var errFileTooBig = &kit.CallError{Code: problem.FileTooLarge, Reason: "the Bot API lets a bot download files of at most 20 MB"}

// errNoFilePath: getFile answered without a path, or with one the download route can't carry.
var errNoFilePath = &kit.CallError{Code: problem.UpstreamError, Reason: "Telegram answered no usable file path"}

// FileGet reads a file's size and download path (getFile). The path is valid for at least an hour.
var FileGet = kit.Op[FileGetIn, File]{
	ID: "telegram.file.get", Version: 1, Title: "Get a file", Summary: "Read Telegram file {file_id}",
	Run: func(ctx kit.Ctx, in FileGetIn) (File, error) {
		if !fileIDRE.MatchString(in.FileID) {
			return File{}, invalid("file_id is a Bot API file id")
		}
		if in.FileName != "" && !FileName(in.FileName) {
			return File{}, invalid("file_name is a file name: no path, no control characters, at most 255 bytes")
		}
		var f tgFile
		if err := getFile(ctx, in.FileID, &f); err != nil {
			return File{}, err
		}
		if f.FileID != in.FileID || !fileIDRE.MatchString(f.FileUniqueID) || (f.FileSize != nil && *f.FileSize < 0) {
			return File{}, kit.ErrUpstreamBody
		}
		return File{FileID: f.FileID, FileUniqueID: f.FileUniqueID, FileSize: f.FileSize, FilePath: f.FilePath,
			FileName: in.FileName}, nil
	},
}

// getFile sends getFile and decodes its result as call does. A "file is too big" refusal is file_too_large; any
// other error is ErrorFor's.
func getFile(ctx kit.Ctx, id string, out *tgFile) error {
	resp, err := ctx.DoRaw(get(ctx, "/getFile", kit.Query("file_id", id)))
	if err != nil {
		return err
	}
	if e := ErrorFor(resp, now(ctx)); e != nil {
		if e.Class == kit.ErrInvalidInput && tooBig(resp.Body) {
			return errFileTooBig
		}
		return e
	}
	var env envelope
	if err := kit.Decode(ctx, resp, &env); err != nil {
		return err
	}
	if !env.OK || len(env.Result) == 0 || json.Unmarshal(env.Result, out) != nil {
		return kit.ErrUpstreamBody
	}
	return nil
}

// tooBig reports whether an error answer's description is the Bot API's "file is too big".
func tooBig(body []byte) bool {
	var be botError
	if len(body) > 64<<10 || json.Unmarshal(bytes.TrimSpace(body), &be) != nil {
		return false
	}
	return strings.Contains(be.Description, "file is too big")
}

// FileDownloadIn downloads a file the bot received.
type FileDownloadIn struct {
	FileIn
	// FileName is the file's own name, as the message's file reference carries it (a document's file_name): the
	// Bot API's getFile has no name, only its storage path ("documents/file_3.pdf").
	FileName string `json:"file_name,omitempty" doc:"The file's name, as the message's file reference names it (a document's file_name). Without it the download is named after Telegram's storage path (file_3.pdf)." jsonschema:"maxLength=255"`
	kit.DeliverField
}

// FileName reports whether s can name a downloaded file: 1 to 255 bytes of UTF-8 without control characters, "/"
// or "\", and not "." or "..". A sender's file name is free text; the gateway screens it as the result's file.name.
func FileName(s string) bool {
	return s != "" && len(s) <= 255 && s != "." && s != ".." && utf8.ValidString(s) &&
		!strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '/' || r == '\\' })
}

// FileStep checks getFile's file_path for the download route "/{file_path+}" and returns it: one or more plain path
// segments (kit.PlainSegment) joined by "/" ("documents/file_3.pdf"), at most 1024 bytes. Anything else, ".." and
// encoded slashes, dots and backslashes included, reports false.
func FileStep(p string) (string, bool) {
	if p == "" || len(p) > 1024 || strings.HasPrefix(p, "/") {
		return "", false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if !kit.PlainSegment(seg) {
			return "", false
		}
	}
	return p, true
}

// opFileDownload is FileDownload's id (the message projection names it without an init cycle).
const opFileDownload = "telegram.file.download"

// FileDownload downloads a file the bot received, by its file_id: metadata (size) by default, its content inline or
// through a handle when asked. Its target is the whole connection.
var FileDownload = kit.Op[FileDownloadIn, kit.FileResult]{
	ID: opFileDownload, Version: 1, Title: "Download a file", Summary: "Download Telegram file {file_id}",
	Run: func(ctx kit.Ctx, in FileDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, invalid("deliver: metadata, inline or handle")
		}
		if in.FileName != "" && !FileName(in.FileName) {
			return kit.FileResult{}, invalid("file_name is a file name: no path, no control characters, at most 255 bytes")
		}
		var f File
		if err := kit.ReadOp(ctx, FileGet.ID, FileGetIn{FileIn: in.FileIn}, &f); err != nil {
			return kit.FileResult{}, err
		}
		fp, ok := FileStep(f.FilePath)
		if f.FileID != in.FileID || !ok {
			return kit.FileResult{}, errNoFilePath
		}
		size := int64(-1)
		if f.FileSize != nil {
			if *f.FileSize > MaxFileBytes {
				return kit.FileResult{}, errFileTooBig
			}
			size = *f.FileSize
		}
		// The Bot API gives no name and no type: the name is the message's (file_name), else the path's last segment;
		// the type is the sniff's.
		name := in.FileName
		if name == "" {
			name = path.Base(fp)
		}
		meta := kit.FileMeta{Name: name, Size: size, Version: f.FileUniqueID}
		d, err := kit.Download(ctx, ctx.Request("GET", "/{file_path+}", kit.PathParam("file_path", fp)), meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}
