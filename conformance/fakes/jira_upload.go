package fakes

import (
	"io"
	"net/http"
)

// Jira attachment uploads (docs/design/25-files.md, Per connector): POST
// /rest/api/2/issue/{issue}/attachments with a multipart body whose file parts are named file, answered with the
// list of attachments it created. Jira refuses the request without X-Atlassian-Token: no-check (its CSRF guard), and
// refuses a body without a file part. The fake reads the body fully and checks it against its Content-Length, so a
// cut upload never creates an attachment.

// JiraMaxUpload is the fake's attachment size limit.
const JiraMaxUpload = 100 << 20

// maxUploadBody bounds a multipart upload the fakes parse (the connectors' largest limit, 100 MiB, plus the
// envelope).
const maxUploadBody = 100<<20 + 1<<20

func (j *Jira) uploadAttachments(c *jiraCall) {
	if c.r.Header.Get("X-Atlassian-Token") != "no-check" {
		jiraError(c.w, http.StatusForbidden, "XSRF check failed")
		return
	}
	c.r.Body = http.MaxBytesReader(nil, c.r.Body, maxUploadBody)
	if err := c.r.ParseMultipartForm(1 << 20); err != nil {
		jiraError(c.w, http.StatusBadRequest, "The request is not a multipart request.")
		return
	}
	defer func() { _ = c.r.MultipartForm.RemoveAll() }()
	files := c.r.MultipartForm.File["file"]
	if len(files) == 0 {
		jiraError(c.w, http.StatusBadRequest, "No file attached.")
		return
	}
	out := []any{}
	for _, fh := range files {
		if fh.Size > JiraMaxUpload {
			jiraError(c.w, http.StatusRequestEntityTooLarge, "The attachment is larger than the limit.")
			return
		}
		f, err := fh.Open()
		if err != nil {
			jiraError(c.w, http.StatusBadRequest, "Unreadable file part.")
			return
		}
		data, err := io.ReadAll(f)
		_ = f.Close()
		if err != nil {
			jiraError(c.w, http.StatusBadRequest, "Unreadable file part.")
			return
		}
		ct := fh.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/octet-stream"
		}
		id := j.AddAttachment(c.issue.ID, fh.Filename, ct, c.who, data)
		out = append(out, map[string]any{"id": id, "filename": fh.Filename, "author": j.renderUser(c.who, c.cloud),
			"created": jt(j.clock.Now()), "size": len(data), "mimeType": ct,
			"self": "https://" + c.r.Host + "/rest/api/2/attachment/" + id})
	}
	writeJSON(c.w, http.StatusOK, out)
}

// JiraAttachmentData returns an attachment's bytes and name (tests of uploads).
func (j *Jira) JiraAttachmentData(id string) (string, []byte, bool) {
	f := j.attachments()
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.byID[id]
	if !ok {
		return "", nil, false
	}
	return a.Filename, append([]byte(nil), a.Data...), true
}

// JiraAttachmentCount is the number of attachments (tests of uploads).
func (j *Jira) JiraAttachmentCount() int {
	f := j.attachments()
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.ids)
}
