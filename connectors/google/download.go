package google

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Mail attachments (docs/design/25-files.md, Per connector).
//
// google.message.get lists a message's attachments (Attachment): the MIME part id, the file name (free text by the
// sender), the declared type, the decoded size and a reference to google.mail.attachment.download. The part id
// names the attachment; Gmail's attachmentId is long and not a stable name (Gmail may hand out a different one on
// every read of the message), so it appears only in the full view, for this op's own use.
//
// google.mail.attachment.download is the download op. Its metadata step is google.message.get with fields full and
// the body a read may return (screenIn), a declared read (kit.ReadOp) whose error the op returns unchanged. The
// gateway screens that declared read's output with google.message.get's field and item maps, so an
// auth_mail message (10 Item classes) is refused with withheld_by_filter before the file step, and no byte of its
// attachments is fetched; the classifier needs the connection's sender list, which only the gateway has. The part with the requested part id gives the name,
// the declared type, the exact decoded size (Gmail's body.size counts decoded bytes) and the attachmentId of this
// read. Binding is route: the file step, users.messages.attachments.get under users/me and the message id, is
// answered by Gmail for an attachment of that message only, in the connection's own mailbox. Its answer is JSON
// with the bytes base64url-encoded at /data (transfer json_base64); the cap is always the decoded size.
//
// Approvals bind the message and the part id (manifest bind: [message, part_id]), not the attachmentId: Gmail may
// hand out a new one on each read, so the manifest lists attachment_id under resolve, and the op resolves it from
// the bound part id afresh on every run (Describe and Run each read the message). An approval for one part
// therefore still holds after the id rotates, and never covers another part.

// partIDPattern is a Gmail MIME part id: dot-separated decimal numbers ("1", "0.2", "1.1.3").
var partIDPattern = regexp.MustCompile(`^[0-9]{1,4}(\.[0-9]{1,4}){0,31}$`)

// validAttachmentID reports whether s looks like a Gmail attachmentId (base64url, at most 4096 characters); anything
// else from the service is not put into a path.
func validAttachmentID(s string) bool {
	return len(s) <= 4096 && attachmentIDPattern.MatchString(s)
}

var attachmentIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// Attachment is one attachment of a message.
type Attachment struct {
	PartID       string       `json:"part_id" doc:"MIME part id; pass it to google.mail.attachment.download."`
	Name         string       `json:"name" doc:"File name as the sender wrote it (screened free text)."`
	Type         string       `json:"type,omitempty" doc:"Declared media type, lower case, without parameters."`
	Size         *int64       `json:"size,omitempty" doc:"Decoded size in bytes; absent when Google doesn't say."`
	AttachmentID string       `json:"attachment_id,omitempty" kelso:"view=full" doc:"Gmail's attachment id of this read; it may differ on the next read."`
	Download     *kit.FileRef `json:"download,omitempty" doc:"The download op and arguments for this attachment."`
}

// attachmentsOf lists the attachment parts of a message, depth-first in part order, down to maxPartDepth. Parts
// without a valid part id are left out; a part without an attachmentId (small data inline in the message) is
// listed without a download reference, since the download op fetches attachment ids only.
func attachmentsOf(msgID string, p *gmailPart) ([]Attachment, int) {
	var out []Attachment
	total := 0
	var walk func(p *gmailPart, depth int)
	walk = func(p *gmailPart, depth int) {
		if p == nil || depth > maxPartDepth {
			return
		}
		if p.isAttachment() && partIDPattern.MatchString(p.PartID) {
			total++
		}
		if p.isAttachment() && partIDPattern.MatchString(p.PartID) && len(out) < maxAttachments {
			size := int64(max(p.Body.Size, 0))
			a := Attachment{PartID: p.PartID, Name: oneLine(decodeWords(p.Filename)), Type: kit.NormalizeMediaType(p.MimeType),
				Size: &size}
			if validAttachmentID(p.Body.AttachmentID) {
				a.AttachmentID = p.Body.AttachmentID
				a.Download = &kit.FileRef{Op: "google.mail.attachment.download", Args: map[string]any{"id": msgID, "part_id": p.PartID}}
			}
			out = append(out, a)
		}
		for i := range p.Parts {
			walk(&p.Parts[i], depth+1)
		}
	}
	walk(p, 0)
	return out, total
}

// maxAttachments bounds the attachments listed for one message; past it, truncated.attachments counts them all.
const maxAttachments = 100

// AttachmentDownloadIn names an attachment of a message.
type AttachmentDownloadIn struct {
	ID     string `json:"id" kelso:"summary" doc:"Gmail message id, from google.message.list or google.message.search." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	PartID string `json:"part_id" kelso:"summary,target" doc:"The attachment's MIME part id, from google.message.get (attachments[].part_id)." jsonschema:"minLength=1,maxLength=160,pattern=^[0-9]+([.][0-9]+)*$"`
	kit.DeliverField
}

// AttachmentDownload downloads one attachment of a message.
var AttachmentDownload = kit.Op[AttachmentDownloadIn, kit.FileResult]{
	ID: "google.mail.attachment.download", Version: 1, Title: "Download a mail attachment",
	Summary: "Download attachment {part_id} of mail message {id} in {connection}",
	Run: func(ctx kit.Ctx, in AttachmentDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, invalidInput("input.deliver: metadata, inline or handle")
		}
		if !validID(in.ID) || !partIDPattern.MatchString(in.PartID) {
			return kit.FileResult{}, invalidInput("input.id or input.part_id is malformed")
		}
		var m Message
		if err := kit.ReadOp(ctx, MessageGet.ID, screenIn(ctx, in.ID), &m); err != nil {
			return kit.FileResult{}, err
		}
		if m.ID != in.ID {
			return kit.FileResult{}, kit.ErrUpstreamBody
		}
		var att *Attachment
		for i := range m.Attachments {
			if m.Attachments[i].PartID == in.PartID {
				att = &m.Attachments[i]
				break
			}
		}
		switch {
		case att == nil:
			return kit.FileResult{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "no attachment with this part id"}
		case att.AttachmentID == "":
			return kit.FileResult{}, &kit.CallError{Code: problem.NotFound,
				Reason: "this attachment is stored inside the message, not as a separate attachment; read it with google.message.get"}
		}
		size := int64(-1)
		if att.Size != nil {
			size = *att.Size
		}
		meta := kit.FileMeta{Name: fitName(att.Name, "attachment"), Size: size, Type: att.Type, Author: fitField(m.From.Address),
			Item: &kit.FileItem{Type: "google.mail.message", ID: m.ID}}
		req := ctx.Request("GET", routeAttachment, kit.PathParam("message", in.ID), kit.PathParam("attachment_id", att.AttachmentID))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// routeAttachment is users.messages.attachments.get, the download op's file route. Neither parameter is an input
// field: message is the input's message id, bound as the metadata step confirmed it; attachment_id is resolved
// (manifest resolve) from the bound part id by this run's metadata read.
const routeAttachment = "/users/me/messages/{message}/attachments/{attachment_id}"

// fitName fits a service's file name into kit.FileMeta's bounds: invalid UTF-8 and NUL are
// replaced, and a name over kit.MaxFileNameBytes is cut on a rune boundary, keeping a short extension. An empty
// name becomes fallback. A sender or editor chooses the name, so an over-long one must not make the file
// undownloadable (kit.ErrFileMeta is an internal error).
func fitName(s, fallback string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "�")
	if s == "" {
		return fallback
	}
	if len(s) <= kit.MaxFileNameBytes {
		return s
	}
	ext := ""
	if i := strings.LastIndexByte(s, '.'); i > 0 && len(s)-i <= 16 {
		ext = s[i:]
	}
	stem := s[:kit.MaxFileNameBytes-len(ext)]
	for !utf8.ValidString(stem) {
		stem = stem[:len(stem)-1]
	}
	return stem + ext
}

// fitField is s when it is a valid kit.FileMeta author (UTF-8, no control characters, within
// kit.MaxFileFieldBytes), else "": an author the service can't state within the bounds is left out.
func fitField(s string) string {
	if len(s) > kit.MaxFileFieldBytes || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}
