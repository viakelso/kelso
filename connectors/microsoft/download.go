package microsoft

import (
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Attachment is one attachment of a message.
type Attachment struct {
	ID   string `json:"id" doc:"Attachment id; pass it to microsoft.mail.attachment.download."`
	Name string `json:"name" doc:"File name as the sender wrote it (screened free text)."`
	Kind string `json:"kind" enum:"file,item,link" doc:"file: an attached file; item: an attached message, event or contact; link: a link to a file in the cloud. Only a file can be downloaded."`
	Type string `json:"type,omitempty" doc:"Declared media type, lower case, without parameters."`
	// Microsoft's size counts more than the file's bytes, so nothing may take it as the length of the download.
	Size     *int64       `json:"size,omitempty" doc:"About how many bytes, as Microsoft counts them; the file itself is a little smaller."`
	Inline   bool         `json:"inline,omitempty" doc:"Shown inside the text, as an image is."`
	Download *kit.FileRef `json:"download,omitempty" doc:"The download op and arguments for this attachment."`
}

// maxAttachments bounds the attachments listed for one message.
const maxAttachments = 100

// attachmentsOf lists a message's attachments without their bytes.
func attachmentsOf(ctx kit.Ctx, message string, t *kit.Truncated) ([]Attachment, error) {
	var list struct {
		Value []struct {
			Kind   string `json:"@odata.type"`
			ID     string `json:"id"`
			Name   string `json:"name"`
			Type   string `json:"contentType"`
			Size   *int64 `json:"size"`
			Inline bool   `json:"isInline"`
		} `json:"value"`
		Next string `json:"@odata.nextLink"`
	}
	req := ctx.Request("GET", routeAttachments, kit.Path(message), kit.Query("$select", "id,name,contentType,size,isInline"))
	if err := do(ctx, req, &list); err != nil {
		return nil, err
	}
	var out []Attachment
	for _, a := range list.Value {
		if !validID(a.ID) {
			continue
		}
		if len(out) == maxAttachments {
			break
		}
		v := Attachment{ID: a.ID, Name: oneLine(a.Name), Type: kit.NormalizeMediaType(a.Type), Inline: a.Inline}
		if a.Size != nil && *a.Size >= 0 {
			v.Size = a.Size
		}
		switch a.Kind {
		case "#microsoft.graph.itemAttachment":
			v.Kind = "item"
		case "#microsoft.graph.referenceAttachment":
			v.Kind = "link"
		default:
			v.Kind = "file"
			v.Download = &kit.FileRef{Op: "microsoft.mail.attachment.download", Args: map[string]any{"id": message, "attachment_id": a.ID}}
		}
		out = append(out, v)
	}
	switch {
	case list.Next != "":
		t.CutUnknown("attachments")
	case len(list.Value) > len(out):
		t.Cut("attachments", len(list.Value))
	}
	return out, nil
}

// AttachmentDownloadIn names an attachment of a message.
type AttachmentDownloadIn struct {
	ID           string `json:"id" kelso:"summary" doc:"Message id, from microsoft.message.list or microsoft.message.search." jsonschema:"minLength=1,maxLength=512,pattern=^[A-Za-z0-9_=-]+$"`
	AttachmentID string `json:"attachment_id" kelso:"summary,target" doc:"The attachment's id, from microsoft.message.get (attachments[].id)." jsonschema:"minLength=1,maxLength=512,pattern=^[A-Za-z0-9_=-]+$"`
	kit.DeliverField
}

// AttachmentDownload downloads one attached file. Its metadata step is microsoft.message.get, a declared read that the
// gateway screens as that op's output: an attachment of a sign-in mail is refused before any byte is fetched.
var AttachmentDownload = kit.Op[AttachmentDownloadIn, kit.FileResult]{
	ID: "microsoft.mail.attachment.download", Version: 1, Title: "Download a mail attachment",
	Summary: "Download attachment {attachment_id} of mail message {id} in {connection}",
	Run: func(ctx kit.Ctx, in AttachmentDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, invalidInput("input.deliver: metadata, inline or handle")
		}
		if !validID(in.ID) || !validID(in.AttachmentID) {
			return kit.FileResult{}, invalidInput("input.id or input.attachment_id is malformed")
		}
		var m Message
		if err := kit.ReadOp(ctx, MessageGet.ID, MessageGetIn{ID: in.ID, View: kit.View{Fields: kit.FieldsFull}}, &m); err != nil {
			return kit.FileResult{}, err
		}
		if m.ID != in.ID {
			return kit.FileResult{}, kit.ErrUpstreamBody
		}
		for _, a := range m.Attachments {
			if a.ID != in.AttachmentID {
				continue
			}
			if a.Kind != "file" {
				return kit.FileResult{}, &kit.CallError{Code: problem.NotFound,
					Reason: "this attachment is a message, an event or a link, not a file; only files can be downloaded"}
			}
			meta := kit.FileMeta{Name: fitName(a.Name, "attachment"), Size: -1, Type: a.Type, Author: fitField(m.From.Address),
				Item: &kit.FileItem{Type: "microsoft.mail.message", ID: m.ID}}
			req := ctx.Request("GET", routeAttachment, kit.PathParam("message", in.ID), kit.PathParam("attachment_id", in.AttachmentID))
			d, err := kit.Download(ctx, req, meta)
			if err != nil {
				return kit.FileResult{}, err
			}
			return d.Result, nil
		}
		return kit.FileResult{}, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "no attachment with this id"}
	},
}

// fitName fits a file name into kit.FileMeta's bounds, keeping a short extension: the sender chooses the name, so a
// long one must not make the file undownloadable.
func fitName(s, fallback string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\x00", "\uFFFD")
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

// fitField is s when it fits kit.FileMeta's author, else "".
func fitField(s string) string {
	if len(s) > kit.MaxFileFieldBytes || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}
