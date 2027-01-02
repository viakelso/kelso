package fakes

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/http"
	"net/mail"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
)

// The Gmail fake's drafts and trash (google 1.6.0): users.drafts (list, get, create, update, delete, send) and
// users.messages trash and untrash. A draft keeps the raw RFC 5322 message it was saved with and is served from it;
// every save gives the draft a new message id, as Gmail stores a changed draft as a new message. Sending a draft
// (with the message the request carries, if any, saved to it first) removes it and sends its raw message as
// messages.send does (gmail_sent.go).

// Fixture drafts.
const (
	GmailDraftNotes = "r5001notes" // to Ann, cc Bob, bcc Zoe: "Notes from today"
	GmailDraftReply = "r5002reply" // a reply to Bob in the thread of GmailPlain
)

// ScopeGmailCompose is the Gmail scope for drafts and sending (the connector doesn't ask for it; gmail.modify covers
// drafts too).
const ScopeGmailCompose = "https://www.googleapis.com/auth/gmail.compose"

var (
	gmailDraftReadScopes  = append(slices.Clone(gmailReadScopes), ScopeGmailCompose)
	gmailDraftWriteScopes = []string{ScopeGmailModify, ScopeGmailCompose, "https://mail.google.com/"}
)

// gmailDraftRec is one draft of the fake mailbox.
type gmailDraftRec struct {
	ID, MsgID, ThreadID string
	Raw                 string // RFC 5322, CRLF or LF line ends
}

// fixtureDrafts are the drafts the mailbox starts with.
func fixtureDrafts() []*gmailDraftRec {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return []*gmailDraftRec{
		{ID: GmailDraftNotes, MsgID: "md5001", ThreadID: "td5001", Raw: "To: \"Ann\" <ann@example.com>\r\nCc: bob@example.com\r\n" +
			"Bcc: zoe@example.com\r\nSubject: Notes from today\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=\"UTF-8\"\r\n" +
			"Content-Transfer-Encoding: base64\r\n\r\n" + b64("Hi Ann,\r\n\r\nhere they are.\r\n") + "\r\n"},
		{ID: GmailDraftReply, MsgID: "md5002", ThreadID: "t" + GmailPlain, Raw: "To: bob@example.com\r\nSubject: Re: Lunch on Friday?\r\n" +
			"In-Reply-To: <lunch-1@example.com>\r\nReferences: <lunch-1@example.com>\r\nMIME-Version: 1.0\r\n" +
			"Content-Type: text/plain; charset=\"UTF-8\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64("Yes, 12:30 works.") + "\r\n"},
	}
}

// registerDrafts adds the draft and trash routes.
func (g *Gmail) registerDrafts(mux *http.ServeMux) {
	mux.HandleFunc("GET /gmail/v1/users/{user}/drafts", g.auth(gmailDraftReadScopes, g.draftList))
	mux.HandleFunc("GET /gmail/v1/users/{user}/drafts/{id}", g.auth(gmailDraftReadScopes, g.draftGet))
	mux.HandleFunc("POST /gmail/v1/users/{user}/drafts", g.auth(gmailDraftWriteScopes, g.draftCreate))
	mux.HandleFunc("PUT /gmail/v1/users/{user}/drafts/{id}", g.auth(gmailDraftWriteScopes, g.draftUpdate))
	mux.HandleFunc("DELETE /gmail/v1/users/{user}/drafts/{id}", g.auth(gmailDraftWriteScopes, g.draftDelete))
	mux.HandleFunc("POST /gmail/v1/users/{user}/drafts/send", g.auth(gmailDraftWriteScopes, g.draftSend))
	trash := []string{ScopeGmailModify, "https://mail.google.com/"}
	mux.HandleFunc("POST /gmail/v1/users/{user}/messages/{id}/trash", g.auth(trash, g.trash(true)))
	mux.HandleFunc("POST /gmail/v1/users/{user}/messages/{id}/untrash", g.auth(trash, g.trash(false)))
}

// Drafts returns the ids of the mailbox's drafts, oldest first.
func (g *Gmail) Drafts() []string {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, d := range s.drafts {
		out = append(out, d.ID)
	}
	return out
}

// PutDraft saves a draft of a raw RFC 5322 message straight into the mailbox, of any size (users.drafts.create
// takes uploads Gmail's JSON body doesn't), and returns its id and version.
func (g *Gmail) PutDraft(raw string) (id, version string) {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.draftSeq++
	n := strconv.Itoa(5100 + s.draftSeq)
	d := &gmailDraftRec{ID: "r" + n + "put", MsgID: "md" + n, ThreadID: "td" + n, Raw: raw}
	s.drafts = append(s.drafts, d)
	return d.ID, d.MsgID
}

// findDraft returns a draft by id (caller holds s.mu).
func (s *gmailState) findDraft(id string) (int, *gmailDraftRec) {
	for i, d := range s.drafts {
		if d.ID == id {
			return i, d
		}
	}
	return -1, nil
}

// wire renders a draft as users.drafts.get does in a format.
func (d *gmailDraftRec) wire(format string) map[string]any {
	msg := map[string]any{"id": d.MsgID, "threadId": d.ThreadID, "labelIds": []string{"DRAFT"}}
	m, err := mail.ReadMessage(strings.NewReader(d.Raw))
	var body []byte
	var headers []map[string]string
	if err == nil {
		body, _ = io.ReadAll(m.Body)
		if strings.EqualFold(m.Header.Get("Content-Transfer-Encoding"), "base64") {
			body, _ = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), ""))
		}
		names := make([]string, 0, len(m.Header))
		for k := range m.Header {
			names = append(names, k)
		}
		order := []string{"To", "Cc", "Bcc", "Subject", "In-Reply-To", "References"}
		slices.SortFunc(names, func(a, b string) int {
			ia, ib := slices.Index(order, a), slices.Index(order, b)
			if ia < 0 {
				ia = len(order)
			}
			if ib < 0 {
				ib = len(order)
			}
			if ia != ib {
				return ia - ib
			}
			return strings.Compare(a, b)
		})
		for _, k := range names {
			for _, v := range m.Header[k] {
				headers = append(headers, map[string]string{"name": k, "value": v})
			}
		}
	}
	text := string(body)
	if p, ok := gmailFullPayload(d.Raw, d.MsgID); ok {
		text = gmailText(p, "text/plain")
	}
	snippet := []rune(strings.Join(strings.Fields(text), " "))
	msg["snippet"] = string(snippet[:min(len(snippet), 200)])
	switch format {
	case "minimal":
	case "metadata":
		msg["payload"] = map[string]any{"mimeType": "text/plain", "headers": headers}
	case "raw":
		msg["raw"] = base64.URLEncoding.EncodeToString([]byte(d.Raw))
	default:
		if p, ok := gmailFullPayload(d.Raw, d.MsgID); ok {
			// Gmail's full format, as it shows any message: the part tree, the text inline and every part with a
			// file name (an attachment, an inline image) by its attachmentId (users.messages.attachments.get on the
			// draft's message serves the bytes).
			p["headers"] = headers
			msg["payload"] = p
			break
		}
		msg["payload"] = map[string]any{"mimeType": "text/plain", "headers": headers, "filename": "",
			"body": map[string]any{"size": len(body), "data": base64.URLEncoding.EncodeToString(body)}}
	}
	return map[string]any{"id": d.ID, "message": msg}
}

func (g *Gmail) draftList(w http.ResponseWriter, r *http.Request, _ Grant) {
	q := r.URL.Query()
	s := g.st()
	s.mu.Lock()
	var refs []map[string]any
	for i := len(s.drafts) - 1; i >= 0; i-- {
		d := s.drafts[i]
		refs = append(refs, map[string]any{"id": d.ID, "message": map[string]string{"id": d.MsgID, "threadId": d.ThreadID}})
	}
	s.mu.Unlock()
	limit, _ := strconv.Atoi(q.Get("maxResults"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	off, _ := strconv.Atoi(q.Get("pageToken"))
	off = min(max(off, 0), len(refs))
	end := min(off+limit, len(refs))
	out := map[string]any{"resultSizeEstimate": len(refs)}
	if end > off {
		out["drafts"] = refs[off:end]
	}
	if end < len(refs) {
		out["nextPageToken"] = strconv.Itoa(end)
	}
	writeJSON(w, http.StatusOK, out)
}

func (g *Gmail) draftGet(w http.ResponseWriter, r *http.Request, _ Grant) {
	s := g.st()
	s.mu.Lock()
	_, d := s.findDraft(r.PathValue("id"))
	s.mu.Unlock()
	if d == nil {
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "full"
	}
	writeJSON(w, http.StatusOK, d.wire(format))
}

// draftBody reads a draft write's body: the message's raw RFC 5322 (base64url) and its thread.
func draftBody(w http.ResponseWriter, r *http.Request) (raw, thread string, ok bool) {
	var in struct {
		Message struct {
			Raw      string `json:"raw"`
			ThreadID string `json:"threadId"`
		} `json:"message"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil || in.Message.Raw == "" {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "Missing draft message")
		return "", "", false
	}
	b, err := base64.URLEncoding.DecodeString(padB64(in.Message.Raw))
	if err != nil {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "Invalid value for ByteString")
		return "", "", false
	}
	return string(b), in.Message.ThreadID, true
}

func (g *Gmail) draftCreate(w http.ResponseWriter, r *http.Request, _ Grant) {
	raw, thread, ok := draftBody(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, g.newDraft(raw, thread))
}

// newDraft saves a new draft and returns its minimal wire form.
func (g *Gmail) newDraft(raw, thread string) any {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.draftSeq++
	n := strconv.Itoa(5100 + s.draftSeq)
	if thread == "" {
		thread = "td" + n
	}
	d := &gmailDraftRec{ID: "r" + n + "new", MsgID: "md" + n, ThreadID: thread, Raw: raw}
	s.drafts = append(s.drafts, d)
	return d.wire("minimal")
}

func (g *Gmail) draftUpdate(w http.ResponseWriter, r *http.Request, _ Grant) {
	raw, thread, ok := draftBody(w, r)
	if !ok {
		return
	}
	s := g.st()
	s.mu.Lock()
	_, d := s.findDraft(r.PathValue("id"))
	if d == nil {
		s.mu.Unlock()
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	s.draftSeq++
	d.MsgID, d.Raw = "md"+strconv.Itoa(5100+s.draftSeq), raw
	if thread != "" {
		d.ThreadID = thread
	}
	out := d.wire("minimal")
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (g *Gmail) draftDelete(w http.ResponseWriter, r *http.Request, _ Grant) {
	s := g.st()
	s.mu.Lock()
	i, _ := s.findDraft(r.PathValue("id"))
	if i >= 0 {
		s.drafts = slices.Delete(s.drafts, i, i+1)
	}
	s.mu.Unlock()
	if i < 0 {
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// draftSend serves users.drafts.send. As Gmail does, a request with a message (raw, threadId) saves that message to
// the draft first and sends it: the draft's earlier content is never sent.
func (g *Gmail) draftSend(w http.ResponseWriter, r *http.Request, _ Grant) {
	var in struct {
		ID      string `json:"id"`
		Message *struct {
			Raw      string `json:"raw"`
			ThreadID string `json:"threadId"`
		} `json:"message"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil || in.ID == "" {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "Missing draft id")
		return
	}
	var raw string
	if in.Message != nil && in.Message.Raw != "" {
		b, err := base64.URLEncoding.DecodeString(padB64(in.Message.Raw))
		if err != nil {
			googleErr(w, http.StatusBadRequest, "invalidArgument", "Invalid value for ByteString")
			return
		}
		raw = string(b)
	}
	s := g.st()
	s.mu.Lock()
	i, d := s.findDraft(in.ID)
	if d != nil {
		if raw != "" {
			s.draftSeq++
			d.MsgID, d.Raw = "md"+strconv.Itoa(5100+s.draftSeq), raw
			if in.Message.ThreadID != "" {
				d.ThreadID = in.Message.ThreadID
			}
		}
		if m, err := mail.ReadMessage(strings.NewReader(d.Raw)); err != nil ||
			m.Header.Get("To")+m.Header.Get("Cc")+m.Header.Get("Bcc") == "" {
			s.mu.Unlock()
			googleErr(w, http.StatusBadRequest, "invalidArgument", "Recipient address required")
			return
		}
		s.drafts = slices.Delete(s.drafts, i, i+1)
	}
	s.mu.Unlock()
	if d == nil {
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	id, thread := g.deliver(d.Raw, d.ThreadID)
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "threadId": thread, "labelIds": []string{"SENT"}})
}

// trash serves users.messages.trash (TRASH for INBOX) and untrash, which takes TRASH away and doesn't bring INBOX back.
func (g *Gmail) trash(in bool) func(http.ResponseWriter, *http.Request, Grant) {
	return func(w http.ResponseWriter, r *http.Request, _ Grant) {
		id := r.PathValue("id")
		if _, ok := g.message(id); !ok {
			googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
			return
		}
		change := map[string]any{"remove": []string{"TRASH"}}
		if in {
			change = map[string]any{"add": []string{"TRASH"}, "remove": []string{"INBOX"}}
		}
		g.apply(Change{Kind: ChangeUpdate, ID: id, Data: change})
		m, _ := g.message(id)
		writeJSON(w, http.StatusOK, map[string]any{"id": m.ID, "threadId": m.ThreadID(), "labelIds": m.Labels})
	}
}

// gmailMaxDepth bounds the part tree the fake reads.
const gmailMaxDepth = 8

// gmailFullPayload renders a raw RFC 5322 message's MIME tree as Gmail's full format does: partId "" for the root
// and "0", "1", "0.1", … below it; a multipart part lists its parts; a leaf carries its content, transfer-decoded,
// base64url at body.data, unless it has a file name, which gives it an attachmentId instead. ok is false for a
// message that doesn't parse.
func gmailFullPayload(raw, msgID string) (map[string]any, bool) {
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return nil, false
	}
	body, err := io.ReadAll(m.Body)
	if err != nil {
		return nil, false
	}
	return gmailPart(textproto.MIMEHeader(m.Header), body, "", msgID, nil, 0)
}

// gmailPart renders one MIME part (gmailFullPayload); files, when set, collects the bytes of every part with a file
// name by its partId.
func gmailPart(h textproto.MIMEHeader, body []byte, id, msgID string, files map[string][]byte, depth int) (map[string]any, bool) {
	ct := h.Get("Content-Type")
	if ct == "" {
		ct = "text/plain"
	}
	mt, params, err := mime.ParseMediaType(ct)
	if err != nil {
		mt, params = "text/plain", nil
	}
	var headers []map[string]string
	for k, vs := range h {
		for _, v := range vs {
			headers = append(headers, map[string]string{"name": k, "value": v})
		}
	}
	slices.SortFunc(headers, func(a, b map[string]string) int { return strings.Compare(a["name"], b["name"]) })
	out := map[string]any{"partId": id, "mimeType": mt, "filename": "", "headers": headers}
	if strings.HasPrefix(mt, "multipart/") {
		if depth >= gmailMaxDepth {
			return nil, false
		}
		mr := multipart.NewReader(bytes.NewReader(body), params["boundary"])
		var parts []map[string]any
		for i := 0; ; i++ {
			p, err := mr.NextRawPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, false
			}
			b, err := io.ReadAll(p)
			if err != nil {
				return nil, false
			}
			child := strconv.Itoa(i)
			if id != "" {
				child = id + "." + child
			}
			cp, ok := gmailPart(p.Header, b, child, msgID, files, depth+1)
			if !ok {
				return nil, false
			}
			parts = append(parts, cp)
		}
		out["body"], out["parts"] = map[string]any{"size": 0}, parts
		return out, true
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		if body, err = base64.StdEncoding.DecodeString(strings.Join(strings.Fields(string(body)), "")); err != nil {
			return nil, false
		}
	case "quoted-printable":
		if body, err = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body))); err != nil {
			return nil, false
		}
	}
	_, dp, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	name := dp["filename"]
	if name == "" {
		name = params["name"]
	}
	if name != "" {
		out["filename"] = name
		out["body"] = map[string]any{"size": len(body), "attachmentId": gmailAttachmentID(msgID, id)}
		if files != nil {
			files[id] = body
		}
		return out, true
	}
	out["body"] = map[string]any{"size": len(body), "data": base64.URLEncoding.EncodeToString(body)}
	return out, true
}

// draftAttachment returns the bytes of a part with a file name of the draft whose message is msgID.
func (g *Gmail) draftAttachment(msgID, part string) ([]byte, bool) {
	d := g.draftMessage(msgID)
	if d == nil {
		return nil, false
	}
	return gmailRawAttachment(d.Raw, msgID, part)
}

// draftMessage returns the draft whose message is msgID, or nil.
func (g *Gmail) draftMessage(msgID string) *gmailDraftRec {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.drafts {
		if d.MsgID == msgID {
			c := *d
			return &c
		}
	}
	return nil
}
