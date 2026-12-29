package fakes

import (
	"encoding/base64"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

// Gmail attachments (docs/design/25-files.md, Per connector). A message with Attachments is served
// as Gmail serves one, in format full: a multipart/mixed payload whose first part (partId "0") is the text body and
// whose attachment parts carry a filename, a mimeType, a Content-Disposition header and a body with the decoded
// size and an attachmentId instead of data. Like Gmail, the fake hands out a fresh attachmentId on every read of the
// message; each one stays valid, and only for its own message. users.messages.attachments.get answers
// {"attachmentId", "size", "data"} with the bytes base64url-encoded at /data (the json_base64 transfer).

// GmailAttachment is an attachment part of a fake message.
type GmailAttachment struct {
	PartID   string // "1", "2", … (the text body is "0")
	Filename string
	MimeType string
	Data     []byte
}

// gmailAttachmentSeq makes every handed-out attachment id distinct.
var gmailAttachmentSeq atomic.Uint64

// gmailAttachmentID encodes a fresh attachment id for a part of a message.
func gmailAttachmentID(msg, part string) string {
	n := gmailAttachmentSeq.Add(1)
	return "ANGjdJ" + base64.RawURLEncoding.EncodeToString([]byte(msg+"\x00"+part+"\x00"+strconv.FormatUint(n, 10)))
}

// parseGmailAttachmentID returns the message and part of an id gmailAttachmentID made.
func parseGmailAttachmentID(id string) (msg, part string, ok bool) {
	raw, ok := strings.CutPrefix(id, "ANGjdJ")
	if !ok {
		return "", "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", "", false
	}
	f := strings.Split(string(b), "\x00")
	if len(f) != 3 {
		return "", "", false
	}
	return f[0], f[1], true
}

// multipartPayload is the full-format payload of a message with attachments.
func (m GmailMessage) multipartPayload() map[string]any {
	parts := []map[string]any{{"partId": "0", "mimeType": "text/plain", "filename": "",
		"headers": []map[string]string{{"name": "Content-Type", "value": "text/plain; charset=UTF-8"}},
		"body":    map[string]any{"size": len(m.Body), "data": base64.URLEncoding.EncodeToString([]byte(m.Body))}}}
	for _, a := range m.Attachments {
		parts = append(parts, map[string]any{"partId": a.PartID, "mimeType": a.MimeType, "filename": a.Filename,
			"headers": []map[string]string{{"name": "Content-Type", "value": a.MimeType + `; name="` + a.Filename + `"`},
				{"name": "Content-Disposition", "value": `attachment; filename="` + a.Filename + `"`}},
			"body": map[string]any{"size": len(a.Data), "attachmentId": gmailAttachmentID(m.ID, a.PartID)}})
	}
	return map[string]any{"partId": "", "mimeType": "multipart/mixed", "filename": "", "headers": m.headers(),
		"body": map[string]any{"size": 0}, "parts": parts}
}

// PutMessage adds a message to the mailbox (no history record: for reads, not for watches).
func (g *Gmail) PutMessage(m GmailMessage) {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.added = append(s.added, m)
}

// registerFiles adds users.messages.attachments.get.
func (g *Gmail) registerFiles(mux *http.ServeMux) {
	mux.HandleFunc("GET /gmail/v1/users/{user}/messages/{id}/attachments/{aid}", g.auth(gmailReadScopes, g.attachment))
}

func (g *Gmail) attachment(w http.ResponseWriter, r *http.Request, _ Grant) {
	notFound := func() { googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.") }
	m, ok := g.message(r.PathValue("id"))
	msg, part, ok2 := parseGmailAttachmentID(r.PathValue("aid"))
	if !ok && ok2 && msg == r.PathValue("id") {
		// A draft's message: its attachments are served like any message's.
		if b, found := g.draftAttachment(msg, part); found {
			writeJSON(w, http.StatusOK, map[string]any{"attachmentId": r.PathValue("aid"), "size": len(b),
				"data": base64.URLEncoding.EncodeToString(b)})
			return
		}
	}
	if !ok || !ok2 || msg != m.ID {
		notFound()
		return
	}
	if m.Raw != "" {
		if b, found := gmailRawAttachment(m.Raw, m.ID, part); found {
			writeJSON(w, http.StatusOK, map[string]any{"attachmentId": r.PathValue("aid"), "size": len(b),
				"data": base64.URLEncoding.EncodeToString(b)})
			return
		}
	}
	for _, a := range m.Attachments {
		if a.PartID == part {
			writeJSON(w, http.StatusOK, map[string]any{"attachmentId": r.PathValue("aid"), "size": len(a.Data),
				"data": base64.URLEncoding.EncodeToString(a.Data)})
			return
		}
	}
	notFound()
}
