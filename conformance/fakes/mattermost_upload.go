package fakes

import (
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"
)

// Mattermost file uploads (docs/design/25-files.md, Per connector). POST /api/v4/files takes a multipart
// body whose parts named files are the files, and the channel as channel_id in the query or the form; the caller must
// be a member of the channel (403 otherwise, 400 for an unknown channel). Mattermost stores each file unattached
// (no post id) and answers 201 with their infos. POST /api/v4/posts then attaches them through file_ids: each must be
// an unattached file the caller uploaded to the post's channel (400 otherwise), at most 10. The fake reads the whole
// body before storing anything, so a cut upload stores no file.

// MattermostMaxUpload is the fake server's MaxFileSize (Mattermost's default).
const MattermostMaxUpload = 100 << 20

func (m *Mattermost) uploadFiles(c *mmCall) {
	c.r.Body = http.MaxBytesReader(nil, c.r.Body, maxUploadBody)
	if err := c.r.ParseMultipartForm(1 << 20); err != nil {
		mmError(c.w, http.StatusBadRequest, "api.file.upload_file.read_request.app_error", "Unable to read the request.")
		return
	}
	defer func() { _ = c.r.MultipartForm.RemoveAll() }()
	cs := m.channels[c.r.Form.Get("channel_id")]
	switch {
	case cs == nil:
		mmError(c.w, http.StatusBadRequest, "api.file.upload_file.channel_id.app_error", "Invalid or missing channel_id.")
		return
	case !cs.member(c.user.ID):
		forbidden(c.w)
		return
	}
	parts := c.r.MultipartForm.File["files"]
	if len(parts) == 0 {
		mmError(c.w, http.StatusBadRequest, "api.file.upload_file.no_files.app_error", "No files in the request.")
		return
	}
	now := m.nowMs()
	infos := []*MMFile{}
	for _, fh := range parts {
		if fh.Size > MattermostMaxUpload {
			mmError(c.w, http.StatusRequestEntityTooLarge, "api.file.upload_file.too_large.app_error", "The file is too large.")
			return
		}
		f, err := fh.Open()
		if err != nil {
			mmError(c.w, http.StatusBadRequest, "api.file.upload_file.read_request.app_error", "Unable to read the file.")
			return
		}
		data, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			mmError(c.w, http.StatusBadRequest, "api.file.upload_file.read_request.app_error", "Unable to read the file.")
			return
		}
		ct := fh.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/octet-stream"
		}
		infos = append(infos, &MMFile{ID: m.newID(), UserID: c.user.ID, ChannelID: cs.ch.ID, CreateAt: now, UpdateAt: now,
			Name: fh.Filename, Extension: strings.TrimPrefix(path.Ext(fh.Filename), "."), MimeType: ct,
			Data: data, Size: int64(len(data))})
	}
	for _, f := range infos {
		m.files[f.ID] = f
	}
	writeJSON(c.w, http.StatusCreated, map[string]any{"file_infos": infos, "client_ids": []string{}})
}

// attachable checks a new post's file ids (Mattermost's attachFilesToPost); it answers the refusal itself. Callers
// hold m.mu.
func (m *Mattermost) attachable(c *mmCall, cs *mmChannelState, ids []string) bool {
	if len(ids) > 10 {
		mmError(c.w, http.StatusBadRequest, "model.post.is_valid.file_ids.app_error", "Invalid file ids.")
		return false
	}
	seen := map[string]bool{}
	for _, id := range ids {
		f := m.files[id]
		if f == nil || seen[id] || f.DeleteAt != 0 || f.PostID != "" || f.UserID != c.user.ID || f.ChannelID != cs.ch.ID {
			mmError(c.w, http.StatusBadRequest, "api.post.create_post.file_ids.app_error", "Invalid file ids.")
			return false
		}
		seen[id] = true
	}
	return true
}

// decodePost decodes a new post's body: string members, and file_ids, a list of strings.
func decodePost(c *mmCall) (map[string]string, []string, bool) {
	var in map[string]json.RawMessage
	b, err := io.ReadAll(c.r.Body)
	if err != nil || json.Unmarshal(b, &in) != nil {
		mmError(c.w, http.StatusBadRequest, "api.context.invalid_body_param.app_error", "Invalid or missing body in request body.")
		return nil, nil, false
	}
	out := map[string]string{}
	var ids []string
	for k, v := range in {
		var err error
		if k == "file_ids" {
			err = json.Unmarshal(v, &ids)
		} else {
			var s string
			err = json.Unmarshal(v, &s)
			out[k] = s
		}
		if err != nil || string(v) == "null" {
			mmError(c.w, http.StatusBadRequest, "api.context.invalid_body_param.app_error", "Invalid "+k+" in request body.")
			return nil, nil, false
		}
	}
	return out, ids, true
}

// MattermostFileData returns an uploaded file's name, post and bytes (tests of uploads).
func (m *Mattermost) MattermostFileData(id string) (name, post string, data []byte, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	f := m.files[id]
	if f == nil {
		return "", "", nil, false
	}
	return f.Name, f.PostID, append([]byte(nil), f.Data...), true
}
