package kit

import (
	"errors"
	"net/url"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
)

// File downloads (docs/design/25-files.md). A download op is a typed read op whose manifest entry says
// `transfer: download`. Its Run has two steps:
//
//  1. The metadata step: declared reads (kit.Read or kit.ReadOp) of a read op the download op lists in `reads`. They
//     give the file's name, size, declared type and the service's version of it, and prove the file belongs to the
//     op's target (binding). Op code checks the binding itself, against the target fields of its input, and returns
//     ErrNotInTarget on a mismatch.
//  2. The file step: kit.Download with the request of the op's one `file: true` route and the metadata the first step
//     read. The runtime sends it through the broker as an xfer grant and delivers the bytes as the caller's input
//     field `deliver` asks (DeliverField); op code never sees the bytes.
//
//	var att jiraAttachment
//	if err := kit.Read(ctx, "atlassian.jira.issue.get", ctx.Request("GET", "/rest/api/3/issue/{key}", kit.Path(in.Key)), &issue); err != nil { … }
//	att, ok := issue.attachment(in.ID)
//	if !ok { return kit.FileResult{}, &kit.ErrNotInTarget{Field: "key"} }
//	d, err := kit.Download(ctx, ctx.Request("GET", "/rest/api/3/attachment/content/{id}", kit.Path(in.ID)), att.meta())
//	if err != nil { … }
//	return d.Result, nil
//
// Describe runs the metadata step too (purpose lookup) so that the decision and the approval card see the file.

// Deliver modes of the common input field deliver.
const (
	DeliverMetadata = "metadata" // the metadata step only; the default
	DeliverInline   = "inline"   // small declared text, screened and returned as content.text; anything else falls back to handle
	DeliverHandle   = "handle"   // a short-lived handle on the gateway; no bytes are fetched until it is used
)

// Content classes.
const (
	ClassText   = "text"
	ClassBinary = "binary"
)

// Inline fallbacks: why an inline request was answered with a handle.
const (
	FallbackBinary  = "binary"
	FallbackSize    = "size"
	FallbackUnknown = "unknown"
)

// MaxFileNameBytes bounds FileMeta.Name. A service file name is untrusted free text; the gateway screens it.
const MaxFileNameBytes = 1024

// MaxFileFieldBytes bounds FileMeta.Author and the FileItem fields. They are service ids or display names; an
// author can be a display name, so the gateway screens it like Name.
const MaxFileFieldBytes = 256

// MaxFingerprintVersionBytes bounds Fingerprint.Version (a blob sha, an etag, a revision).
const MaxFingerprintVersionBytes = 256

// DeliverField is the common input field of every download op. Embed it in the op's input struct:
//
//	type In struct {
//		Key string `json:"key" doc:"…" kelso:"target"`
//		ID  string `json:"id" doc:"…"`
//		kit.DeliverField
//	}
//
// `path` is not a gateway value: the CLI and kelso mcp turn it into handle and write the bytes themselves.
type DeliverField struct {
	Deliver string `json:"deliver,omitempty" doc:"How to return the file: metadata (default) answers name, size and type only; inline returns small text files screened; handle returns a short-lived URL to fetch the bytes." jsonschema:"enum=metadata|inline|handle"`
}

// Mode is the deliver mode, metadata when unset.
func (d DeliverField) Mode() string {
	if d.Deliver == "" {
		return DeliverMetadata
	}
	return d.Deliver
}

// ValidDeliver reports whether mode is a deliver mode a caller may ask for ("" is metadata).
func ValidDeliver(mode string) bool {
	switch mode {
	case "", DeliverMetadata, DeliverInline, DeliverHandle:
		return true
	}
	return false
}

// Fingerprint is what the metadata step saw of the file: its size, declared type and the service's version of it.
// The gateway stores it with a handle and compares it at every fetch (file_changed), and checks the size against
// the bytes the file step returns.
type Fingerprint struct {
	Size    int64  `json:"size"`              // -1 when the service gives none
	Type    string `json:"type,omitempty"`    // the declared media type, lower-cased, without parameters
	Version string `json:"version,omitempty"` // blob sha, etag or revision; "" when the service has none
}

// Equal reports whether two fingerprints describe the same file. An empty Version matches only an empty Version:
// a service that starts or stops reporting a version is a change.
func (f Fingerprint) Equal(o Fingerprint) bool {
	return f.Size == o.Size && f.Type == o.Type && f.Version == o.Version
}

// Valid reports whether f is well formed.
func (f Fingerprint) Valid() bool {
	return f.Size >= -1 && len(f.Version) <= MaxFingerprintVersionBytes && utf8.ValidString(f.Version) &&
		validMediaType(f.Type)
}

// FileItem names the item a file belongs to (an issue, a message, a release).
type FileItem struct {
	Type string `json:"type"`
	ID   string `json:"id"`
	Key  string `json:"key,omitempty"`
}

// FileMeta is the metadata step's answer, which op code hands to Download.
type FileMeta struct {
	Name string // the file name as the service gives it; untrusted free text
	Size int64  // exact decoded size, -1 when the service gives none
	// SizeAtMost bounds the decoded size when Size is -1 and the service gives an upper bound instead (a mail
	// part's encoded size bounds its decoded one, 32 Attachments); 0 when there is none. An inline download takes
	// a file whose bound fits as a small file (25 Output: inline) and fetches it under that bound; it is not part
	// of the fingerprint.
	SizeAtMost int64     `json:",omitempty"` // left out of a recorded FileMeta when 0, so files without a bound record as before
	Type       string    // declared media type; "" when the service gives none
	Author     string    // the uploader's service id, when known
	Item       *FileItem // the item the file belongs to, when there is one
	// Version is the service's version of the file (blob sha, etag, revision), for the fingerprint.
	Version string
}

// Fingerprint returns the fingerprint of m, with the declared type normalised.
func (m FileMeta) Fingerprint() Fingerprint {
	return Fingerprint{Size: m.Size, Type: NormalizeMediaType(m.Type), Version: m.Version}
}

// ErrFileMeta: op code handed Download metadata that is not well formed. It is a connector bug; nothing is sent.
var ErrFileMeta = &CallError{Code: problem.Internal, Reason: "download metadata is not well formed"}

// Validate checks m: a non-empty UTF-8 name without NUL within MaxFileNameBytes, a size of -1 or more, a
// well-formed fingerprint, and an author and item whose fields are UTF-8 without control characters within
// MaxFileFieldBytes (item type and id non-empty). It returns ErrFileMeta.
func (m FileMeta) Validate() error {
	if m.Name == "" || len(m.Name) > MaxFileNameBytes || !utf8.ValidString(m.Name) ||
		strings.ContainsRune(m.Name, 0) || !m.Fingerprint().Valid() || m.SizeAtMost < 0 {
		return ErrFileMeta
	}
	if !fileField(m.Author) {
		return ErrFileMeta
	}
	if it := m.Item; it != nil && (it.Type == "" || it.ID == "" || !fileField(it.Type) || !fileField(it.ID) ||
		!fileField(it.Key)) {
		return ErrFileMeta
	}
	return nil
}

// fileField reports whether s is a well-formed author or item field: UTF-8 within MaxFileFieldBytes, with no
// control characters ("" passes; the caller checks required fields).
func fileField(s string) bool {
	if len(s) > MaxFileFieldBytes || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsFunc(s, unicode.IsControl)
}

// Info is the file part of the op's output for m.
func (m FileMeta) Info() FileInfo {
	out := FileInfo{Name: m.Name, Type: NormalizeMediaType(m.Type), Author: m.Author, Item: m.Item}
	if m.Size >= 0 {
		s := m.Size
		out.Size = &s
	}
	return out
}

// NormalizeMediaType lower-cases a declared media type and drops its parameters and spaces ("Text/Plain;
// charset=utf-8" is "text/plain"). It returns "" for anything that is not type/subtype.
func NormalizeMediaType(t string) string {
	if i := strings.IndexByte(t, ';'); i >= 0 {
		t = t[:i]
	}
	t = strings.ToLower(strings.TrimSpace(t))
	if !validMediaType(t) {
		return ""
	}
	return t
}

// validMediaType: "" or a type/subtype of RFC 6838 restricted-name characters, at most 255 bytes.
func validMediaType(t string) bool {
	if t == "" {
		return true
	}
	if len(t) > 255 {
		return false
	}
	typ, sub, ok := strings.Cut(t, "/")
	return ok && mediaToken(typ) && mediaToken(sub)
}

func mediaToken(s string) bool {
	if s == "" || len(s) > 127 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte("!#$&-^_.+", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// FileInfo is the output's file object. Name is screened and wrapped by the gateway like any free text.
type FileInfo struct {
	Name   string    `json:"name" kelso:"free_text"`
	Size   *int64    `json:"size,omitempty"`
	Type   string    `json:"type,omitempty"`
	Item   *FileItem `json:"item,omitempty"`
	Author string    `json:"author,omitempty" kelso:"free_text"` // can be a display name
}

// FileContent is the output's content object; which fields are set depends on Deliver.
type FileContent struct {
	Deliver   string `json:"deliver"`
	Handle    string `json:"handle,omitempty"`
	URL       string `json:"url,omitempty"`
	ExpiresAt string `json:"expires_at,omitempty"` // RFC 3339
	Class     string `json:"class,omitempty"`
	Screened  bool   `json:"screened,omitempty"`
	Text      string `json:"text,omitempty" kelso:"free_text"`
	Fallback  string `json:"fallback,omitempty"`
	Path      string `json:"path,omitempty"` // CLI and kelso mcp only
	SHA256    string `json:"sha256,omitempty"`
}

// FileResult is the output of every download op.
type FileResult struct {
	File    FileInfo    `json:"file"`
	Content FileContent `json:"content"`
	// Target is the call's canonical targets (channel, team, project…), filled by the gateway
	// from the descriptor, so a download op's content map can scope data rules by them (scope: {channel:
	// target.channel}). Op code leaves it empty.
	Target map[string][]string `json:"target,omitempty"`
}

// FileRef replaces a file URL in the projection of an item read: calling Op with Args downloads the file.
type FileRef struct {
	Op   string         `json:"op"`
	Args map[string]any `json:"args"`
}

// Delivery is what the runtime answers for a file step: the op's output, delivered as the caller asked. (The
// contract names it Download; that name is the package function.)
type Delivery struct {
	Result FileResult
}

// Downloader is implemented by a Ctx that can run file steps. Download checks that req is the calling op's
// `file: true` route and that meta is well formed, then delivers the file as the call's deliver field asks: for
// metadata it sends nothing; for inline and handle it sends req as an xfer grant through the broker, now or when the
// handle is fetched. Connector code calls the package function Download, not this method.
type Downloader interface {
	Download(req *Request, meta FileMeta) (*Delivery, error)
}

// ErrNoDownloader: a file step on a Ctx that can't run them (a test Ctx, a runtime before file support, or a call from
// a preview or a canonicaliser). The call fails closed.
var ErrNoDownloader = &CallError{Code: problem.Internal, Reason: "this runtime runs no file downloads"}

// Download runs the file step of a download op (see Downloader). It checks meta first (ErrFileMeta) and fails with
// ErrNoDownloader when ctx is not a Downloader.
func Download(ctx Ctx, req *Request, meta FileMeta) (*Delivery, error) {
	if err := meta.Validate(); err != nil {
		return nil, err
	}
	d, ok := ctx.(Downloader)
	if !ok {
		return nil, ErrNoDownloader
	}
	return d.Download(req, meta)
}

// ErrNotInTarget is the binding refusal: the metadata step shows the file doesn't belong to the target the
// decision used. Field names the op's target input field, never the file. It is file_not_in_target (403).
type ErrNotInTarget struct {
	Field string
}

func (e *ErrNotInTarget) Error() string {
	return string(problem.FileNotInTarget) + ": the file does not belong to the target " + e.Field
}

// Code is the problem code, file_not_in_target.
func (e *ErrNotInTarget) Code() problem.Code { return problem.FileNotInTarget }

// As lets errors.As read an ErrNotInTarget as a *CallError with code file_not_in_target.
func (e *ErrNotInTarget) As(target any) bool {
	if p, ok := target.(**CallError); ok {
		*p = &CallError{Code: problem.FileNotInTarget, Reason: "the file does not belong to the target " + e.Field}
		return true
	}
	return false
}

// IsNotInTarget reports whether err is a binding refusal and names the target field.
func IsNotInTarget(err error) (field string, ok bool) {
	var e *ErrNotInTarget
	if errors.As(err, &e) {
		return e.Field, true
	}
	return "", false
}

// fillMulti fills a "{name+}" placeholder segment of a file route from params: the value is one or more
// "/"-separated parts, each a plain path segment (PlainSegment: non-empty, not "." or "..", no "/" or "\"), each
// escaped with url.PathEscape. It reports ok false for any other segment. A value that doesn't qualify comes from
// the input and is invalid_input, refused before any request is built.
func fillMulti(seg string, params map[string]string, used map[string]bool) (string, bool, error) {
	name, ok := multiPlaceholder(seg)
	if !ok {
		return "", false, nil
	}
	if used[name] {
		return "", false, &CallError{Code: problem.Internal, Reason: "route path repeats the placeholder {" + name + "+}"}
	}
	v, ok := params[name]
	if !ok {
		return "", false, &CallError{Code: problem.Internal, Reason: "no value for {" + name + "+}"}
	}
	parts := strings.Split(v, "/")
	for i, p := range parts {
		if !PlainSegment(p) {
			return "", false, invalidInput("{" + name + "+}: must be one or more plain path segments")
		}
		parts[i] = url.PathEscape(p)
	}
	used[name] = true
	return strings.Join(parts, "/"), true, nil
}

// multiPlaceholder returns the name of a "{name+}" segment.
func multiPlaceholder(seg string) (string, bool) {
	inner, ok := strings.CutPrefix(seg, "{")
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(inner, "+}")
	if !ok || !validName(name) {
		return "", false
	}
	return name, true
}
