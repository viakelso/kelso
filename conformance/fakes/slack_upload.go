package fakes

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// Slack file uploads (docs/design/25-files.md, Per connector). Slack's external upload, as the fake
// serves it:
//
//   - files.getUploadURLExternal (files:write; filename, length) answers an upload URL on files.slack.com under
//     /upload/v1/ and the new file's id. The URL's ticket names the upload; it needs no token.
//   - POST to the upload URL with the bytes (raw, or a multipart form's file part) stores them when their length is
//     the declared one, and answers 200 "OK - <length>"; anything else is 400 and stores nothing. A request that
//     carries an Authorization header is recorded like every other (Env.Requests(HostSlackFiles)), so tests can
//     check that no token reached the upload URL.
//   - files.completeUploadExternal (files:write; files [{id, title}], channel_id, initial_comment, thread_ts)
//     shares each uploaded file of the caller in the channel, which the caller must be a member of, and posts the
//     comment with them. An unknown, foreign, unsent or already completed file is file_not_found / invalid.

// slackUploadPath is where the fake's upload URLs live on HostSlackFiles.
const slackUploadPath = "/upload/v1/"

// slackUpload is a pending external upload.
type slackUpload struct {
	FileID, Ticket, Name, Owner string
	Length                      int
	Data                        []byte
	Sent, Done                  bool
}

func (s *Slack) uploadByTicket(ticket string) *slackUpload {
	for _, u := range s.uploads {
		if u.Ticket == ticket {
			return u
		}
	}
	return nil
}

// getUploadURL answers files.getUploadURLExternal (s.mu held).
func (s *Slack) getUploadURL(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "files:write") {
		return
	}
	p := params(r)
	n, err := strconv.Atoi(p.Get("length"))
	switch {
	case p.Get("filename") == "":
		slackErr(w, "invalid_arguments")
		return
	case err != nil || n <= 0:
		slackErr(w, "invalid_arguments")
		return
	}
	if s.uploads == nil {
		s.uploads = map[string]*slackUpload{}
	}
	s.nextUpload++
	u := &slackUpload{FileID: fmt.Sprintf("F0UPLOAD%04d", s.nextUpload),
		Ticket: fmt.Sprintf("CwABAAAAXAoAAZ%04d-%s", s.nextUpload, SignedCanary), Name: p.Get("filename"),
		Owner: g.Account, Length: n}
	s.uploads[u.FileID] = u
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file_id": u.FileID,
		"upload_url": "https://" + HostSlackFiles + slackUploadPath + u.Ticket})
}

// receiveUpload serves POST <upload URL> on HostSlackFiles.
func (s *Slack) receiveUpload(w http.ResponseWriter, r *http.Request) {
	ticket := strings.TrimPrefix(r.URL.Path, slackUploadPath)
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<30+1))
	if err != nil {
		http.Error(w, "unreadable body", http.StatusBadRequest)
		return
	}
	if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		r.Body = http.MaxBytesReader(nil, r.Body, maxUploadBody)
		if err := r.ParseMultipartForm(1 << 20); err != nil || len(r.MultipartForm.File) != 1 { //nolint:gosec // G120: the body is bounded by MaxBytesReader just above; a test fake
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		for _, fhs := range r.MultipartForm.File {
			f, err := fhs[0].Open()
			if err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			body, err = io.ReadAll(f)
			_ = f.Close()
			if err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.uploadByTicket(ticket)
	switch {
	case u == nil:
		http.NotFound(w, r)
		return
	case u.Sent || len(body) != u.Length:
		http.Error(w, "upload refused", http.StatusBadRequest)
		return
	}
	u.Data, u.Sent = body, true
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("OK - " + strconv.Itoa(len(body))))
}

// completeUpload answers files.completeUploadExternal (s.mu held).
func (s *Slack) completeUpload(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "files:write") {
		return
	}
	p := params(r)
	var files []struct {
		ID    string `json:"id"`
		Title string `json:"title"`
	}
	if json.Unmarshal([]byte(p.Get("files")), &files) != nil || len(files) == 0 {
		slackErr(w, "invalid_arguments")
		return
	}
	var ups []*slackUpload
	for _, f := range files {
		u := s.uploads[f.ID]
		if u == nil || u.Owner != g.Account || !u.Sent || u.Done {
			slackErr(w, "file_not_found")
			return
		}
		ups = append(ups, u)
	}
	var c *SlackChannel
	if ch := p.Get("channel_id"); ch != "" {
		for _, x := range s.channels {
			if x.ID == ch && (!x.IsPrivate || slices.Contains(x.members, g.Account)) {
				c = x
			}
		}
		if c == nil {
			slackErr(w, "channel_not_found")
			return
		}
		if !slices.Contains(c.members, g.Account) {
			slackErr(w, "not_in_channel")
			return
		}
	}
	out := []map[string]any{}
	for i, u := range ups {
		title := files[i].Title
		if title == "" {
			title = u.Name
		}
		u.Done = true
		f := &SlackFile{ID: u.FileID, Name: u.Name, Title: title, Mimetype: "application/octet-stream", Filetype: "binary",
			User: g.Account, Created: 1768470000, Data: u.Data}
		if c != nil {
			f.Channels = []string{c.ID}
		}
		s.files.byID[f.ID] = f
		out = append(out, map[string]any{"id": f.ID, "title": title})
	}
	if c != nil {
		s.nextTS++
		m := SlackMessage{Type: "message", Text: p.Get("initial_comment"), TS: fmt.Sprintf("1768470000.%06d", s.nextTS),
			ThreadTS: p.Get("thread_ts")}
		if g.Bot {
			m.BotID = SlackBotID
		} else {
			m.User = g.Account
		}
		s.messages[c.ID] = append(s.messages[c.ID], m)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "files": out})
}

// SlackUploadData returns an uploaded file's bytes and whether it was shared (tests of uploads).
func (s *Slack) SlackUploadData(fileID string) ([]byte, bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.uploads[fileID]
	if u == nil {
		return nil, false, false
	}
	return slices.Clone(u.Data), u.Done, true
}
