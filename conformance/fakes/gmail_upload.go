package fakes

// Gmail's media upload path (google 1.8.0): messages.send and drafts.create with uploadType=multipart, a
// multipart/related body of the JSON metadata and the RFC 5322 message (message/rfc822). The fake refuses a request
// over Gmail's 35 MB limit (413) and any other upload type, and keeps the raw message as the JSON routes do.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/mail"
	"strings"
)

// GmailMaxUpload is the largest request the media upload path takes (35 MB).
const GmailMaxUpload = 36700160

func (g *Gmail) registerUploads(mux *http.ServeMux) {
	mux.HandleFunc("POST /upload/gmail/v1/users/{user}/messages/send", g.auth([]string{ScopeGmailSend, "https://mail.google.com/"}, g.uploadSend))
	mux.HandleFunc("POST /upload/gmail/v1/users/{user}/drafts", g.auth(gmailDraftWriteScopes, g.uploadDraft))
}

// uploadBody reads a multipart upload: the metadata part decoded into meta, and the message.
func uploadBody(w http.ResponseWriter, r *http.Request, meta any) (string, bool) {
	if r.URL.Query().Get("uploadType") != "multipart" {
		googleErr(w, http.StatusBadRequest, "badRequest", "Invalid upload type")
		return "", false
	}
	if r.ContentLength > GmailMaxUpload {
		googleErr(w, http.StatusRequestEntityTooLarge, "uploadTooLarge", "Request is too large.")
		return "", false
	}
	body, ok := readUploadBody(r)
	if !ok {
		googleErr(w, http.StatusBadRequest, "badRequest", "Invalid request body")
		return "", false
	}
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/related" || params["boundary"] == "" {
		googleErr(w, http.StatusBadRequest, "badRequest", "Invalid multipart request")
		return "", false
	}
	mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
	var parts [][]byte
	var types []string
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			googleErr(w, http.StatusBadRequest, "badRequest", "Invalid multipart request")
			return "", false
		}
		b, err := io.ReadAll(p)
		if err != nil {
			googleErr(w, http.StatusBadRequest, "badRequest", "Invalid multipart request")
			return "", false
		}
		parts = append(parts, b)
		types = append(types, p.Header.Get("Content-Type"))
	}
	if len(parts) != 2 || !strings.HasPrefix(types[0], "application/json") || types[1] != "message/rfc822" {
		googleErr(w, http.StatusBadRequest, "badRequest", "Invalid multipart request")
		return "", false
	}
	if err := json.Unmarshal(parts[0], meta); err != nil {
		googleErr(w, http.StatusBadRequest, "badRequest", "Invalid metadata")
		return "", false
	}
	if _, err := mail.ReadMessage(bytes.NewReader(parts[1])); err != nil {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "Invalid RFC 822 message")
		return "", false
	}
	return string(parts[1]), true
}

func (g *Gmail) uploadSend(w http.ResponseWriter, r *http.Request, _ Grant) {
	var meta struct {
		ThreadID string `json:"threadId"`
	}
	raw, ok := uploadBody(w, r, &meta)
	if !ok {
		return
	}
	id, thread := g.deliver(raw, meta.ThreadID)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "threadId": thread, "labelIds": []string{"SENT"}})
}

func (g *Gmail) uploadDraft(w http.ResponseWriter, r *http.Request, _ Grant) {
	var meta struct {
		Message struct {
			ThreadID string `json:"threadId"`
		} `json:"message"`
	}
	raw, ok := uploadBody(w, r, &meta)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, g.newDraft(raw, meta.Message.ThreadID))
}

// GmailMailPart is an attachment of a message the fake received, decoded.
type GmailMailPart struct {
	Type, Name string
	Content    []byte
}

// GmailMailParts returns the attachments of an RFC 5322 message (multipart/mixed, base64 parts with a
// Content-Disposition attachment), checking that every base64 line is at most 76 characters.
func GmailMailParts(raw string) ([]GmailMailPart, error) {
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return nil, err
	}
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil {
		return nil, err
	}
	if mt != "multipart/mixed" {
		return nil, nil
	}
	mr := multipart.NewReader(m.Body, params["boundary"])
	var out []GmailMailPart
	for {
		p, err := mr.NextRawPart()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		disp, dp, _ := mime.ParseMediaType(p.Header.Get("Content-Disposition"))
		if disp != "attachment" {
			continue
		}
		if !strings.EqualFold(p.Header.Get("Content-Transfer-Encoding"), "base64") {
			return nil, errors.New("attachment not base64")
		}
		b, err := io.ReadAll(p)
		if err != nil {
			return nil, err
		}
		for _, l := range strings.Split(strings.TrimRight(string(b), "\r\n"), "\r\n") {
			if len(l) > 76 {
				return nil, errors.New("base64 line over 76 characters")
			}
		}
		dec, err := base64.StdEncoding.DecodeString(strings.NewReplacer("\r", "", "\n", "").Replace(string(b)))
		if err != nil {
			return nil, err
		}
		ct, _, _ := mime.ParseMediaType(p.Header.Get("Content-Type"))
		out = append(out, GmailMailPart{Type: ct, Name: dp["filename"], Content: dec})
	}
}
