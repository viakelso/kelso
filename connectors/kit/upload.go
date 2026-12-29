package kit

import (
	"crypto/rand"
	"encoding/hex"
	"mime"
	"strings"

	"viakelso.com/kelso/api/problem"
)

// File uploads (docs/design/25-files.md, Uploads). An upload op is a typed write op whose manifest entry says
// `transfer: upload`; its input names a staged file in the common field `file` (FileField), which the gateway
// resolves before the decision: the decision, the approval card and the grant see the stage's own facts (name,
// size, detected type, SHA-256), never the caller's claims. Op code reads those facts with StageOf, and sends the
// bytes with Upload on the op's one `upload: true` route; it never sees the bytes:
//
//	st, err := kit.StageOf(ctx)
//	if err != nil { … }
//	prefix, suffix, ctype := kit.Multipart("file", st.Name, st.Type, nil)
//	resp, err := kit.Upload(ctx, ctx.Request("POST", "/rest/api/3/issue/{key}/attachments", kit.Path(in.Key),
//		kit.Header("X-Atlassian-Token", "no-check")), kit.UploadBody{Prefix: prefix, Suffix: suffix, ContentType: ctype})
//
// The upload step's body is prefix ‖ file ‖ suffix. The prefix and suffix are small bytes op code builds (multipart
// headers, a closing boundary); their digests and sizes are signed into the grant with the file's, and the broker
// checks all three as it forwards the body, holding back the end until they match.

// MaxUploadEnvelope bounds UploadBody.Prefix and UploadBody.Suffix each.
const MaxUploadEnvelope = 64 << 10

// StageRef names a staged file: the stage id, and optionally its SHA-256 (the gateway fills it from the stage before
// the descriptor hash; a caller that sends it must send the stage's).
type StageRef struct {
	Stage  string `json:"stage" doc:"A staged file: the stage id that kelso file stage or POST /v1/stages answered (stg_…)." jsonschema:"pattern=^stg_[a-z2-7]{26}$"`
	SHA256 string `json:"sha256,omitempty" doc:"The staged file's SHA-256 (lower-case hex). Optional: kelso fills it from the stage, and refuses a different one." jsonschema:"pattern=^[0-9a-f]{64}$"`
}

// FilesField is the input field of an upload op that sends several staged files: in one upload step (a mail with
// its attachments, a media group) or in one step each (UploadBody.Files names them). Embed it in place of
// FileField. Every file is resolved, decided and shown on the approval card like FileField's; there is no count
// limit beyond the service's own.
type FilesField struct {
	Files []StageRef `json:"files" doc:"The files to upload, each staged first: [{\"stage\": \"stg_…\"}, …]. The CLI stages files@=path once per file itself." kelso:"stage" jsonschema:"minItems=1"`
}

// FileField is the common input field of every upload op. Embed it in the op's input struct.
type FileField struct {
	File StageRef `json:"file" doc:"The file to upload, staged first: {\"stage\": \"stg_…\"}. The CLI stages file@=path (or file@=- for stdin) itself." kelso:"stage"`
}

// StageInfo is what op code learns of the call's staged file: kelso's own facts.
type StageInfo struct {
	ID     string
	Name   string // the name the client gave (screened on the approval card)
	Size   int64
	Type   string // the safe media type kelso decided from the declared and the sniffed type
	SHA256 string // lower-case hex
}

// UploadBody is the envelope around the staged file in the upload step's body.
type UploadBody struct {
	Prefix, Suffix []byte
	// ContentType is the request's Content-Type: the multipart type with its boundary, or the file's own type for
	// a raw body. Empty uses StageInfo.Type.
	ContentType string
	// Encoding is how the file part is sent: "" (its bytes), EncBase64 (base64 without line breaks, for a JSON
	// string) or EncBase64MIME (MIME base64 lines, for a mail part). The broker encodes it as it forwards the body;
	// the grant still pins the staged bytes.
	Encoding string
	// Files, when set, are the staged files this step sends, in body order: Prefix, the first file, then each
	// further file after its Gap, then Suffix. Each file has its own Encoding (Encoding above is then unused). Empty
	// sends the call's only file (FileField). An op of several files may send them in one step or over several,
	// each file once per call.
	Files []UploadFile
}

// UploadFile is one staged file of an upload step that sends several (UploadBody.Files).
type UploadFile struct {
	Stage    string // StageInfo.ID
	Gap      []byte // the envelope bytes before the file (a part's headers); unused for the first, which follows Prefix
	Encoding string // as UploadBody.Encoding
}

// File part encodings (UploadBody.Encoding; grant.EncBase64 and grant.EncBase64MIME).
const (
	EncBase64     = "base64"
	EncBase64MIME = "base64_mime"
)

// Uploader is implemented by a Ctx that can run upload steps. Connector code calls the package functions.
type Uploader interface {
	// Stages returns the call's staged files in input order (FileField: one; FilesField: each).
	Stages() ([]StageInfo, error)
	Upload(req *Request, body UploadBody) (*Response, error)
}

// ErrNoUploader: an upload step on a Ctx that can't run one (a test Ctx, a runtime without uploads, a preview). The
// call fails closed.
var ErrNoUploader = &CallError{Code: problem.Internal, Reason: "this runtime runs no file uploads"}

// StageOf returns the call's staged file (FileField). A call of several files is refused: StagesOf reads them.
func StageOf(ctx Ctx) (StageInfo, error) {
	st, err := StagesOf(ctx)
	if err != nil {
		return StageInfo{}, err
	}
	if len(st) != 1 {
		return StageInfo{}, &CallError{Code: problem.Internal, Reason: "kit.StageOf on a call of several files"}
	}
	return st[0], nil
}

// StagesOf returns the call's staged files in input order (FilesField), or its one file (FileField).
func StagesOf(ctx Ctx) ([]StageInfo, error) {
	u, ok := ctx.(Uploader)
	if !ok {
		return nil, ErrNoUploader
	}
	st, err := u.Stages()
	if err == nil && len(st) == 0 {
		return nil, ErrNoUploader
	}
	return st, err
}

// Upload sends the upload step: req must be the op's `upload: true` route, and its body is set by the runtime
// (prefix ‖ staged file ‖ suffix); a body on req itself is refused.
func Upload(ctx Ctx, req *Request, body UploadBody) (*Response, error) {
	if len(body.Prefix) > MaxUploadEnvelope || len(body.Suffix) > MaxUploadEnvelope {
		return nil, &CallError{Code: problem.Internal, Reason: "upload envelope too large"}
	}
	for i, f := range body.Files {
		if len(f.Gap) > MaxUploadEnvelope || i == 0 && len(f.Gap) > 0 || f.Stage == "" {
			return nil, &CallError{Code: problem.Internal, Reason: "upload file parts"}
		}
	}
	if req == nil || len(req.Body) > 0 {
		return nil, &CallError{Code: problem.Internal, Reason: "kit.Upload takes the body from the stage"}
	}
	u, ok := ctx.(Uploader)
	if !ok {
		return nil, ErrNoUploader
	}
	return u.Upload(req, body)
}

// Multipart builds a multipart/form-data envelope with the file as the part named field and the other fields as
// text parts before it (in order). It returns the prefix, the suffix and the Content-Type with its boundary. The
// boundary is random: the file's bytes are never scanned for it, and 128 random bits make a collision negligible.
func Multipart(field, fileName, fileType string, fields [][2]string) ([]byte, []byte, string) {
	var rb [16]byte
	_, _ = rand.Read(rb[:]) // crypto/rand.Read never fails (Go 1.24+)
	boundary := "kelso-" + hex.EncodeToString(rb[:])
	if fileType == "" {
		fileType = "application/octet-stream"
	}
	var b strings.Builder
	for _, f := range fields {
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=" + quoteParam(f[0]) + "\r\n\r\n")
		b.WriteString(f[1] + "\r\n")
	}
	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Disposition: " + mime.FormatMediaType("form-data",
		map[string]string{"name": field, "filename": fileName}) + "\r\n")
	b.WriteString("Content-Type: " + headerSafe(fileType) + "\r\n\r\n")
	return []byte(b.String()), []byte("\r\n--" + boundary + "--\r\n"), "multipart/form-data; boundary=" + boundary
}

// MultipartFiles builds a multipart/form-data upload body of several staged files: the fields as text parts first
// (in order), then each file as the part named name(i), with its own name and type. The boundary is random, as for
// Multipart.
func MultipartFiles(files []StageInfo, name func(i int) string, fields [][2]string) UploadBody {
	var rb [16]byte
	_, _ = rand.Read(rb[:]) // crypto/rand.Read never fails (Go 1.24+)
	boundary := "kelso-" + hex.EncodeToString(rb[:])
	head := func(i int) string {
		t := files[i].Type
		if t == "" {
			t = "application/octet-stream"
		}
		return "--" + boundary + "\r\nContent-Disposition: " + mime.FormatMediaType("form-data",
			map[string]string{"name": name(i), "filename": files[i].Name}) + "\r\nContent-Type: " + headerSafe(t) + "\r\n\r\n"
	}
	var b strings.Builder
	for _, f := range fields {
		b.WriteString("--" + boundary + "\r\n")
		b.WriteString("Content-Disposition: form-data; name=" + quoteParam(f[0]) + "\r\n\r\n")
		b.WriteString(f[1] + "\r\n")
	}
	b.WriteString(head(0))
	body := UploadBody{Prefix: []byte(b.String()), Suffix: []byte("\r\n--" + boundary + "--\r\n"),
		ContentType: "multipart/form-data; boundary=" + boundary}
	for i, f := range files {
		up := UploadFile{Stage: f.ID}
		if i > 0 {
			up.Gap = []byte("\r\n" + head(i))
		}
		body.Files = append(body.Files, up)
	}
	return body
}

func quoteParam(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\r", "", "\n", "").Replace(s) + `"`
}

// headerSafe drops anything a header value can't carry.
func headerSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}
