package google

// Mail with staged attachments (docs/design/25-files.md, Uploads).
//
//	google.message.attach.send   send mail with staged files attached
//	google.draft.attach.create   save a draft with staged files attached
//
// Both go to Gmail's media upload path (the route base https://gmail.googleapis.com/upload/gmail/v1/, a fence entry
// of the same service and token as the API) as a multipart upload (uploadType=multipart): a JSON part with the thread
// (messages.send) or the draft's message (drafts.create), then the RFC 5322 message as message/rfc822. The message is
// multipart/mixed: the text, then each file as a base64 attachment, which the broker encodes as it forwards the
// staged bytes (kit.EncBase64MIME). All the files go in the one upload step (kit.FilesField); there is no count
// limit. Gmail fills From, Date and Message-ID.
//
// kelso caps neither the count nor the size of the attachments beyond the staging limits: Gmail's own limit on the
// request (35 MB on this path, the attachments base64-encoded) is Gmail's to apply, and its refusal (413) ends the
// call as file_too_large.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"mime"
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Routes on the media upload path (relative to /upload/gmail/v1).
const (
	routeUploadSend   = "/users/me/messages/send"
	routeUploadDrafts = "/users/me/drafts"
)

// MessageAttachSendIn is mail with staged attachments.
type MessageAttachSendIn struct {
	MessageSendIn
	kit.FilesField
}

// DraftAttachCreateIn is a draft with staged attachments.
type DraftAttachCreateIn struct {
	DraftCreateIn
	kit.FilesField
}

func boundary() string {
	var rb [16]byte
	_, _ = rand.Read(rb[:]) // crypto/rand.Read never fails (Go 1.24+)
	return "kelso-" + hex.EncodeToString(rb[:])
}

// mailEnvelope is an attachment upload's body around the files: the prefix, each further file's gap, the suffix
// and the request's Content-Type.
type mailEnvelope struct {
	prefix, suffix []byte
	files          []kit.UploadFile
	ctype          string
}

// attachmentHeaders is the MIME part header of one attachment, after the boundary line.
func attachmentHeaders(st kit.StageInfo) string {
	typ := st.Type
	if typ == "" {
		typ = "application/octet-stream"
	}
	name := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, st.Name)
	if name == "" {
		name = "attachment"
	}
	ct := mime.FormatMediaType(typ, map[string]string{"name": name})
	if ct == "" { // a type that isn't one token/token: the part is sent as bytes
		ct = mime.FormatMediaType("application/octet-stream", map[string]string{"name": name})
	}
	return "Content-Type: " + ct + "\r\n" +
		"Content-Disposition: " + mime.FormatMediaType("attachment", map[string]string{"filename": name}) + "\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n"
}

// attachmentEnvelope renders the upload request around staged files: metadata is the JSON part (nil: {}), d the
// message, files the attachments in order.
func attachmentEnvelope(d draft, metadata map[string]any, files []kit.StageInfo) (mailEnvelope, error) {
	head, err := d.headers()
	if err != nil {
		return mailEnvelope{}, invalidInput("input: the message can't be composed")
	}
	if metadata == nil {
		metadata = map[string]any{}
	}
	meta, err := json.Marshal(metadata)
	if err != nil {
		return mailEnvelope{}, err
	}
	related, mixed := boundary(), boundary()
	var b strings.Builder
	b.WriteString("--" + related + "\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n")
	b.Write(meta)
	b.WriteString("\r\n--" + related + "\r\nContent-Type: message/rfc822\r\n\r\n")
	b.WriteString(head)
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"" + mixed + "\"\r\n\r\n")
	b.WriteString("--" + mixed + "\r\n" + d.textPart())
	b.WriteString("--" + mixed + "\r\n" + attachmentHeaders(files[0]))
	e := mailEnvelope{prefix: []byte(b.String()), ctype: "multipart/related; boundary=" + related}
	for i, f := range files {
		up := kit.UploadFile{Stage: f.ID, Encoding: kit.EncBase64MIME}
		if i > 0 {
			up.Gap = []byte("\r\n--" + mixed + "\r\n" + attachmentHeaders(f))
		}
		e.files = append(e.files, up)
	}
	e.suffix = []byte("\r\n--" + mixed + "--\r\n\r\n--" + related + "--\r\n")
	return e, nil
}

// attachNote names the attachments on the preview.
func attachNote(ctx kit.Ctx) string {
	files, err := kit.StagesOf(ctx)
	if err != nil {
		return "" // a preview without the stages' facts shows no attachment lines
	}
	var b strings.Builder
	for _, st := range files {
		b.WriteString("\nAttachment: " + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")")
	}
	return b.String()
}

// sendAttached builds the upload request for d and files and sends it.
func sendAttached(ctx kit.Ctx, d draft, metadata map[string]any, route string) (*kit.Response, error) {
	files, err := kit.StagesOf(ctx)
	if err != nil {
		return nil, err
	}
	e, err := attachmentEnvelope(d, metadata, files)
	if err != nil {
		return nil, err
	}
	return kit.Upload(ctx, ctx.Request("POST", route, kit.Query("uploadType", "multipart")),
		kit.UploadBody{Prefix: e.prefix, Suffix: e.suffix, ContentType: e.ctype, Files: e.files})
}

// MessageAttachSend sends mail with staged files attached.
var MessageAttachSend = kit.Op[MessageAttachSendIn, Sent]{
	ID: "google.message.attach.send", Version: 1, Title: "Send mail with attachments",
	Summary: `Send mail with attachments from {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets: sendTargets,
	RuleFields: func(in MessageAttachSendIn) map[string][]string {
		return MessageSend.RuleFields(in.MessageSendIn)
	},
	Preview: func(ctx kit.Ctx, in MessageAttachSendIn) (kit.Preview, error) {
		d, err := toDraft(ctx, in.MessageSendIn)
		if err != nil {
			return kit.Preview{}, err
		}
		p := previewOf(ctx, d, in.ThreadID)
		p.Text += attachNote(ctx)
		p.RiskNotes = append(p.RiskNotes, "The recipients get the attached files as they were staged.")
		return p, nil
	},
	Run: func(ctx kit.Ctx, in MessageAttachSendIn) (Sent, error) {
		d, err := toDraft(ctx, in.MessageSendIn)
		if err != nil {
			return Sent{}, err
		}
		var meta map[string]any
		if in.ThreadID != "" {
			meta = map[string]any{"threadId": in.ThreadID}
		}
		resp, err := sendAttached(ctx, d, meta, routeUploadSend)
		if err != nil {
			return Sent{}, err
		}
		var m gmailMessage
		if err := decodeUpload(ctx, resp, &m); err != nil {
			return Sent{}, err
		}
		return Sent{ID: m.ID, ThreadID: m.ThreadID, Labels: append([]string{}, m.LabelIDs...)}, nil
	},
}

// DraftAttachCreate saves a draft with staged files attached. Like google.draft.create it is not outward: the file
// stays in the mailbox until google.draft.send sends the draft, decided on its own.
var DraftAttachCreate = kit.Op[DraftAttachCreateIn, DraftSaved]{
	ID: "google.draft.attach.create", Version: 1, Title: "Save a mail draft with attachments",
	Summary:    `Save a mail draft with attachments in {connection} to {to} cc {cc} bcc {bcc}: "{subject|trim:60}"`,
	Targets:    draftTargets,
	RuleFields: func(in DraftAttachCreateIn) map[string][]string { return in.recipients() },
	Preview: func(ctx kit.Ctx, in DraftAttachCreateIn) (kit.Preview, error) {
		d, err := toDraft(ctx, in.sendIn())
		if err != nil {
			return kit.Preview{}, err
		}
		text, lookalikes := renderMail(ctx, d, in.ThreadID)
		return kit.Preview{After: text, Text: text + attachNote(ctx), RiskNotes: append([]string{draftNote}, lookalikes...)}, nil
	},
	Run: func(ctx kit.Ctx, in DraftAttachCreateIn) (DraftSaved, error) {
		d, err := toDraft(ctx, in.sendIn())
		if err != nil {
			return DraftSaved{}, err
		}
		msg := map[string]any{}
		if in.ThreadID != "" {
			msg["threadId"] = in.ThreadID
		}
		resp, err := sendAttached(ctx, d, map[string]any{"message": msg}, routeUploadDrafts)
		if err != nil {
			return DraftSaved{}, err
		}
		var dr gmailDraft
		if err := decodeUpload(ctx, resp, &dr); err != nil {
			return DraftSaved{}, err
		}
		return saved(&dr)
	},
}
