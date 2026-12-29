package fakes

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// Linear file uploads (docs/design/25-files.md, Per connector).
//
//   - The fileUpload mutation (contentType, filename, size) answers a signed upload URL on HostLinearStorage
//     (https://storage.googleapis.com/linear-uploads-test/<org>/<id>/<name>?X-Goog-Signature=…), the headers the URL
//     was signed with (Content-Disposition and x-goog-content-length-range, as a signed GCS upload has) and the
//     asset URL on HostLinearUploads;
//   - PUT to the upload URL stores the bytes when the signature, the signed headers and the size match (403
//     otherwise, as GCS answers), and refuses any Authorization header (a token sent to the storage host is a leak);
//     the body is read whole and checked against its Content-Length, so a cut upload stores nothing;
//   - attachmentCreate (issueId, url, title) attaches a URL to an issue; UploadComment is commentCreate.
//
// LinearSignedHeaders, when set, replaces the headers fileUpload answers (tests of a header the connector lacks).

// HostLinearStorage is the host of Linear's signed upload URLs.
const HostLinearStorage = "storage.googleapis.com"

// linearBucket is the fake's storage bucket.
const linearBucket = "linear-uploads-test"

func init() { Hosts = append(Hosts, HostLinearStorage) }

type linearPending struct {
	name, typ string
	size      int64
	id        string
}

// linearUploadState is the fake's pending signed uploads (path → upload), under the fake's lock.
type linearUploadState struct {
	pending map[string]linearPending
	headers [][2]string // LinearSignedHeaders
}

// LinearSignedHeaders sets the headers fileUpload answers from now on (nil: the default ones).
func (l *Linear) LinearSignedHeaders(h [][2]string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.up.headers = h
}

// LinearUploaded returns an uploaded file by name (tests of uploads).
func (l *Linear) LinearUploaded(name string) (LinearUpload, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, u := range l.files.uploads {
		if u.Name == url.PathEscape(name) && len(u.Data) > 0 {
			return u, true
		}
	}
	return LinearUpload{}, false
}

// LinearAttachments returns the URLs attached to an issue (tests of uploads).
func (l *Linear) LinearAttachments(issue string) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	is := l.issueByRef(issue)
	var out []string
	for _, a := range l.files.attachments {
		if is != nil && a.Issue == is.ID {
			out = append(out, a.URL)
		}
	}
	return out
}

func (l *Linear) uploadSig(path string) string {
	m := hmac.New(sha256.New, []byte("linear-fake-storage"))
	m.Write([]byte(path))
	return hex.EncodeToString(m.Sum(nil))
}

func (l *Linear) opFileUpload(w http.ResponseWriter, v linearVars, _ Grant) {
	name, typ := v.str("filename"), v.str("contentType")
	size, ok := v["size"].(float64)
	if name == "" || typ == "" || !ok || size < 0 {
		linearErr(w, http.StatusBadRequest, "INVALID_INPUT", "contentType, filename and size are required")
		return
	}
	if l.up.pending == nil {
		l.up.pending = map[string]linearPending{}
	}
	id := l.newID(9)
	path := "/" + linearBucket + "/" + LinearOrgID + "/" + id + "/" + url.PathEscape(name)
	l.up.pending[path] = linearPending{name: name, typ: typ, size: int64(size), id: id}
	disp := "attachment; filename=\"" + strings.NewReplacer(`"`, "", "\r", "", "\n", "").Replace(name) + "\""
	headers := []map[string]string{{"key": "Content-Disposition", "value": disp},
		{"key": "x-goog-content-length-range", "value": strconv.FormatInt(int64(size), 10) + "," + strconv.FormatInt(int64(size), 10)}}
	if l.up.headers != nil {
		headers = nil
		for _, h := range l.up.headers {
			headers = append(headers, map[string]string{"key": h[0], "value": h[1]})
		}
	}
	linearData(w, "fileUpload", map[string]any{"success": true, "uploadFile": map[string]any{
		"uploadUrl":   "https://" + HostLinearStorage + path + "?X-Goog-Algorithm=GOOG4-HMAC-SHA256&X-Goog-Signature=" + l.uploadSig(path),
		"assetUrl":    "https://" + HostLinearUploads + "/" + LinearOrgID + "/" + id + "/" + url.PathEscape(name),
		"contentType": typ, "filename": name, "size": int64(size), "headers": headers,
	}})
}

func (l *Linear) storageHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "<Error><Code>InvalidAuthentication</Code></Error>", http.StatusBadRequest)
			return
		}
		data, ok := readUploadBody(r)
		l.mu.Lock()
		defer l.mu.Unlock()
		path := r.URL.EscapedPath()
		p, known := l.up.pending[path]
		switch {
		case !known || !hmac.Equal([]byte(r.URL.Query().Get("X-Goog-Signature")), []byte(l.uploadSig(path))):
			http.Error(w, "<Error><Code>SignatureDoesNotMatch</Code></Error>", http.StatusForbidden)
			return
		case !ok || int64(len(data)) != p.size:
			http.Error(w, "<Error><Code>EntityTooLarge</Code></Error>", http.StatusBadRequest)
			return
		case l.up.headers == nil && (r.Header.Get("Content-Disposition") == "" ||
			r.Header.Get("X-Goog-Content-Length-Range") == ""):
			http.Error(w, "<Error><Code>MalformedSecurityHeader</Code></Error>", http.StatusBadRequest)
			return
		}
		delete(l.up.pending, path)
		key := LinearOrgID + "/" + p.id + "/" + url.PathEscape(p.name)
		l.files.uploads[key] = LinearUpload{ID: p.id, Name: url.PathEscape(p.name), Type: r.Header.Get("Content-Type"), Data: data}
		w.WriteHeader(http.StatusOK)
	})
}

func (l *Linear) opAttachmentCreate(w http.ResponseWriter, v linearVars, g Grant) {
	in := v.input()
	is := l.issueByRef(in.str("issueId"))
	u, title := in.str("url"), in.str("title")
	switch {
	case is == nil || is.Trashed:
		linearNotFound(w, "Issue")
		return
	case u == "" || title == "":
		linearErr(w, http.StatusBadRequest, "INVALID_INPUT", "url and title are required")
		return
	}
	id := l.newID(8)
	l.files.attachments = append(l.files.attachments, linearAttachment{ID: id, Issue: is.ID, URL: u, Creator: g.Account,
		Title: title, Created: l.clock.Now()})
	linearData(w, "attachmentCreate", map[string]any{"success": true, "attachment": map[string]any{
		"id": id, "title": title, "url": u, "createdAt": l.clock.Now().UTC().Format("2006-01-02T15:04:05.000Z")}})
}
