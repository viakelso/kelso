package fakes

import (
	"net/http"
	"net/url"
	"strconv"
)

// Mattermost files (docs/design/25-files.md, Per connector). The fake serves, as Mattermost does,
// a file's info at GET /api/v4/files/{file}/info and its bytes at GET /api/v4/files/{file}, both to any user who
// may read the file's channel (403 otherwise, 404 for an unknown or deleted file). File ids are unique on the server,
// not per channel: the info names the channel, which is what the connector's download checks. The bytes come from
// the server itself with the token, with Content-Type, Content-Length and Content-Disposition.

// MMFile is a stored file: its info, as Mattermost answers it, and its bytes.
type MMFile struct {
	ID        string `json:"id"`
	UserID    string `json:"user_id"`
	PostID    string `json:"post_id"`
	ChannelID string `json:"channel_id"`
	CreateAt  int64  `json:"create_at"`
	UpdateAt  int64  `json:"update_at"`
	DeleteAt  int64  `json:"delete_at"`
	Name      string `json:"name"`
	Extension string `json:"extension"`
	Size      int64  `json:"size"`
	MimeType  string `json:"mime_type"`
	Data      []byte `json:"-"`
}

// Mattermost file fixtures: 26-character ids.
const (
	MattermostFileNotes   = "kelsofile00000000000000001" // a text file of the token's user's post in town square
	MattermostFileOther   = "kelsofile00000000000000002" // a PDF in off-topic, a public channel the token's user may read
	MattermostFileSecret  = "kelsofile00000000000000003" // a file in a private channel the token's user isn't in
	MattermostFileDeleted = "kelsofile00000000000000004" // a deleted file of town square
)

// MattermostFileNotesData is the bytes of MattermostFileNotes.
const MattermostFileNotesData = "Release notes: the importer handles empty rows now.\n"

// mmFixtureFiles returns the file fixtures, stamped at ms.
func mmFixtureFiles(ms int64) map[string]*MMFile {
	pdf := []byte("%PDF-1.7\n% fake\n")
	files := []*MMFile{
		{ID: MattermostFileNotes, UserID: MattermostUserID, PostID: MattermostPostOwn, ChannelID: MattermostTownSquare,
			Name: "notes.txt", Extension: "txt", MimeType: "text/plain", Data: []byte(MattermostFileNotesData)},
		{ID: MattermostFileOther, UserID: MattermostOtherUserID, PostID: MattermostPostOffTopic, ChannelID: MattermostOffTopic,
			Name: "plan.pdf", Extension: "pdf", MimeType: "application/pdf", Data: pdf},
		{ID: MattermostFileSecret, UserID: MattermostOtherUserID, PostID: MattermostPostSecret, ChannelID: MattermostSecret,
			Name: "secret.txt", Extension: "txt", MimeType: "text/plain", Data: []byte("secret")},
		{ID: MattermostFileDeleted, UserID: MattermostUserID, PostID: MattermostPostOwn, ChannelID: MattermostTownSquare,
			Name: "old.txt", Extension: "txt", MimeType: "text/plain", Data: []byte("old"), DeleteAt: ms},
	}
	out := map[string]*MMFile{}
	for _, f := range files {
		f.CreateAt, f.UpdateAt, f.Size = ms, ms, int64(len(f.Data))
		out[f.ID] = f
	}
	return out
}

// PutFile stores a file (its Size is set from Data); it replaces a file with the same id.
func (m *Mattermost) PutFile(f MMFile) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f.Size = int64(len(f.Data))
	m.files[f.ID] = &f
}

// fileRoutes adds the file routes to the API's mux and the fixtures to the state (handler calls it once).
func (m *Mattermost) fileRoutes(mux *http.ServeMux) {
	m.mu.Lock()
	if m.files == nil {
		m.files = mmFixtureFiles(1767225600000)
		for _, id := range []string{MattermostFileNotes, MattermostFileOther, MattermostFileSecret} {
			if p := m.posts[m.files[id].PostID]; p != nil {
				p.FileIDs = append(p.FileIDs, id)
			}
		}
	}
	m.mu.Unlock()
	mux.HandleFunc("GET /api/v4/files/{file}/info", m.auth(m.file(func(c *mmCall, f *MMFile) { writeJSON(c.w, http.StatusOK, f) })))
	mux.HandleFunc("GET /api/v4/files/{file}", m.auth(m.file(m.serveFile)))
	mux.HandleFunc("POST /api/v4/files", m.auth(m.uploadFiles))
}

// file resolves {file}: a live file in a channel the user may read.
func (m *Mattermost) file(next func(*mmCall, *MMFile)) func(*mmCall) {
	return func(c *mmCall) {
		f := m.files[c.r.PathValue("file")]
		if f == nil || f.DeleteAt != 0 {
			mmError(c.w, http.StatusNotFound, "app.file_info.get.app_error", "Unable to get the file info.")
			return
		}
		if cs := m.channels[f.ChannelID]; cs == nil || !m.readable(cs, c.user.ID) {
			forbidden(c.w)
			return
		}
		next(c, f)
	}
}

func (m *Mattermost) serveFile(c *mmCall, f *MMFile) {
	h := c.w.Header()
	h.Set("Content-Type", f.MimeType)
	h.Set("Content-Length", strconv.Itoa(len(f.Data)))
	h.Set("Content-Disposition", "attachment;filename=\""+f.Name+"\"; filename*=UTF-8''"+url.PathEscape(f.Name))
	h.Set("X-Content-Type-Options", "nosniff")
	c.w.WriteHeader(http.StatusOK)
	_, _ = c.w.Write(f.Data)
}
