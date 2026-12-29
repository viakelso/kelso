package fakes

import (
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"time"
)

// Notion file uploads (docs/design/25-files.md, Per connector). Notion's single-part upload is three
// requests: POST /v1/file_uploads creates a pending file upload (filename, content_type, mode single_part), POST
// /v1/file_uploads/{id}/send takes the bytes as the multipart part file (API auth, Notion-Version) and marks it
// uploaded, and a block of type file, image or pdf whose content is {"type": "file_upload", "file_upload": {"id"}}
// attaches it, which turns it into a hosted file served through signed URLs like any other. The fake checks what
// Notion checks: the upload belongs to the integration that created it, is sent once, is at most 20 MiB (the paid
// plans' single-part limit), and is attached only after it was sent and only once; a pending upload expires after
// an hour. It reads the whole body before storing anything, so a cut upload leaves the upload pending.

// NotionMaxUpload is the single-part upload limit.
const NotionMaxUpload = 20 << 20

// SetUploadLimit plays a workspace whose plan takes smaller files than NotionMaxUpload (the free plan's 5 MiB):
// a larger file's send is refused with a validation_error that names the limit. 0 restores NotionMaxUpload.
func (n *Notion) SetUploadLimit(bytes int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.uploadLimit = bytes
}

// notionUploadBlocks are the block types a file upload may be attached as.
var notionUploadBlocks = []string{"file", "image", "pdf"}

// NotionUpload is a file upload object.
type NotionUpload struct {
	ID, Filename, ContentType, Status, Owner string
	Created, Expires                         time.Time
	Data                                     []byte
}

func (n *Notion) uploadJSON(u *NotionUpload) map[string]any {
	out := map[string]any{"object": "file_upload", "id": u.ID, "created_time": notionTime(u.Created),
		"last_edited_time": notionTime(u.Created), "expiry_time": notionTime(u.Expires), "status": u.Status,
		"filename": u.Filename, "content_type": u.ContentType, "content_length": nil,
		"upload_url": "https://" + HostNotion + "/v1/file_uploads/" + u.ID + "/send"}
	if u.Status != "pending" {
		out["content_length"] = len(u.Data)
		delete(out, "upload_url")
	}
	return out
}

func (n *Notion) createFileUpload(w http.ResponseWriter, r *http.Request, g Grant) {
	var body struct {
		Mode        string `json:"mode"`
		Filename    string `json:"filename"`
		ContentType string `json:"content_type"`
	}
	if !decodeNotion(w, r, &body) {
		return
	}
	if body.Mode != "" && body.Mode != "single_part" || body.Filename == "" || len(body.Filename) > 900 {
		notionErr(w, http.StatusBadRequest, "validation_error", "body failed validation.")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.uploads == nil {
		n.uploads = map[string]*NotionUpload{}
	}
	now := n.clock.Now().UTC()
	u := &NotionUpload{ID: n.newID(), Filename: body.Filename, ContentType: body.ContentType, Status: "pending",
		Owner: g.Account, Created: now, Expires: now.Add(time.Hour)}
	n.uploads[u.ID] = u
	writeJSON(w, http.StatusOK, n.uploadJSON(u))
}

// upload returns the integration's file upload id, or answers 404 (callers hold n.mu).
func (n *Notion) upload(w http.ResponseWriter, id string, g Grant) *NotionUpload {
	u := n.uploads[id]
	if u == nil || u.Owner != g.Account {
		notFound(w, id)
		return nil
	}
	if u.Status == "pending" && n.clock.Now().After(u.Expires) {
		u.Status = "expired"
	}
	return u
}

func (n *Notion) sendFileUpload(w http.ResponseWriter, r *http.Request, g Grant) {
	id, ok := pathID(w, r)
	if !ok {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, NotionMaxUpload+1<<20)
	r.Body = http.MaxBytesReader(nil, r.Body, maxUploadBody)
	if err := r.ParseMultipartForm(1 << 20); err != nil { //nolint:gosec // G120: the body is bounded by MaxBytesReader just above; a test fake
		notionErr(w, http.StatusBadRequest, "validation_error", "The request body is not a multipart form.")
		return
	}
	defer func() { _ = r.MultipartForm.RemoveAll() }()
	parts := r.MultipartForm.File["file"]
	if len(parts) != 1 {
		notionErr(w, http.StatusBadRequest, "validation_error", "Send exactly one file part named file.")
		return
	}
	f, err := parts[0].Open()
	if err != nil {
		notionErr(w, http.StatusBadRequest, "validation_error", "Unreadable file part.")
		return
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		notionErr(w, http.StatusBadRequest, "validation_error", "Unreadable file part.")
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	u := n.upload(w, id, g)
	switch {
	case u == nil:
		return
	case u.Status != "pending":
		notionErr(w, http.StatusBadRequest, "validation_error", "The file upload is "+u.Status+", not pending.")
		return
	case len(data) > NotionMaxUpload:
		notionErr(w, http.StatusBadRequest, "validation_error", "The file is larger than the single-part limit of 20MB.")
		return
	case n.uploadLimit > 0 && len(data) > n.uploadLimit:
		notionErr(w, http.StatusBadRequest, "validation_error", "The file is larger than this workspace's file size limit of "+
			strconv.Itoa(n.uploadLimit)+" bytes.")
		return
	}
	u.Data, u.Status = data, "uploaded"
	if ct := parts[0].Header.Get("Content-Type"); u.ContentType == "" {
		u.ContentType = ct
	}
	writeJSON(w, http.StatusOK, n.uploadJSON(u))
}

// uploadedBlock attaches a sent file upload to container id as a block of typ (appendChildren calls it, holding
// n.mu); it answers the refusal itself.
func (n *Notion) uploadedBlock(w http.ResponseWriter, id, typ string, raw json.RawMessage, at time.Time, g Grant) (*NotionBlock, bool) {
	var content struct {
		Type       string `json:"type"`
		FileUpload struct {
			ID string `json:"id"`
		} `json:"file_upload"`
		Caption []struct {
			Text struct {
				Content string `json:"content"`
			} `json:"text"`
		} `json:"caption"`
	}
	if json.Unmarshal(raw, &content) != nil || content.Type != "file_upload" {
		notionErr(w, http.StatusBadRequest, "validation_error", "The fake attaches only file uploads.")
		return nil, false
	}
	u := n.upload(w, notionID(content.FileUpload.ID), g)
	if u == nil {
		return nil, false
	}
	if u.Status != "uploaded" {
		notionErr(w, http.StatusBadRequest, "validation_error", "The file upload is "+u.Status+", not uploaded.")
		return nil, false
	}
	u.Status = "attached"
	parent := NotionParent{"page_id", id}
	if n.blocks[id] != nil {
		parent = NotionParent{"block_id", id}
	}
	var caption string
	for _, c := range content.Caption {
		caption += c.Text.Content
	}
	b := &NotionBlock{ID: n.newID(), Type: typ, Text: caption, Parent: parent, Created: at, Edited: at, EditedBy: g.Account}
	n.blocks[b.ID] = b
	n.children[id] = append(n.children[id], b.ID)
	n.PutBlockFile(b.ID, NotionFile{FileID: n.newID(), Name: u.Filename, Data: u.Data})
	return b, true
}

// NotionUploadData returns a file upload's status and bytes (tests of uploads).
func (n *Notion) NotionUploadData(id string) (string, []byte, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	u := n.uploads[id]
	if u == nil {
		return "", nil, false
	}
	return u.Status, append([]byte(nil), u.Data...), true
}
