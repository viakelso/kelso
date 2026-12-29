package fakes

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// Jira attachments (docs/design/25-files.md, Per connector). An issue's attachment field lists its
// attachments; GET /rest/api/2/attachment/content/{id} on a Cloud site answers 303 to Atlassian's media host
// (HostAtlassianMedia) with a short-lived signed URL, as Jira Cloud does, and the media host serves the bytes. The
// media host refuses a request that carries an Authorization header (401), as the real one answers credentials it
// didn't issue: a broker that kept the site's credential on the redirect fails there. The Data Center host has no
// content route under /rest/api/2/ (404), as on a real server, whose attachments live at /secure/attachment/….
//
// Signed URLs carry SignedCanary, so tests can grep outputs and errors for them (FindSignedURL in the conformance
// kit).

// HostAtlassianMedia is Atlassian's media host, where Jira Cloud redirects attachment content.
const HostAtlassianMedia = "api.media.atlassian.com"

func init() { Hosts = append(Hosts, HostAtlassianMedia) }

// Jira fixture attachments.
const (
	JiraAttachmentText   = "30001" // KEL-1 (JiraIssuePlain): notes.txt, text/plain, by JiraOtherHandle
	JiraAttachmentPDF    = "30002" // KEL-1: report.pdf, application/pdf, by JiraHandle
	JiraAttachmentOps    = "30003" // OPS-1 (JiraIssueOps): runbook.md, another project's attachment
	JiraAttachmentHidden = "30004" // SEC-1 (JiraIssueHidden): an issue JiraHandle can't browse
)

// JiraAttachment is one attachment of an issue.
type JiraAttachment struct {
	ID       string
	IssueID  string
	Filename string
	MimeType string
	Author   string // a handle
	Created  time.Time
	Data     []byte
}

// jiraFiles is the attachment state, with its own lock: the media host serves without the site's lock.
type jiraFiles struct {
	mu   sync.Mutex
	key  []byte
	byID map[string]*JiraAttachment
	ids  []string // in creation order
}

func newJiraFiles() *jiraFiles {
	f := &jiraFiles{key: []byte(canary.New("jira-media-sign")), byID: map[string]*JiraAttachment{}}
	at := jiraFixtureTime(14, 10, 0)
	for _, a := range []JiraAttachment{
		{ID: JiraAttachmentText, IssueID: JiraIssuePlain, Filename: "notes.txt", MimeType: "text/plain", Author: JiraOtherHandle,
			Data: []byte("Retry the deploy after the cache warms up.\n")},
		{ID: JiraAttachmentPDF, IssueID: JiraIssuePlain, Filename: "report.pdf", MimeType: "application/pdf", Author: JiraHandle,
			Data: []byte("%PDF-1.7\n% fake report\n%%EOF\n")},
		{ID: JiraAttachmentOps, IssueID: JiraIssueOps, Filename: "runbook.md", MimeType: "text/markdown", Author: JiraOtherHandle,
			Data: []byte("# Runbook\n")},
		{ID: JiraAttachmentHidden, IssueID: JiraIssueHidden, Filename: "keys.txt", MimeType: "text/plain", Author: JiraOtherHandle,
			Data: []byte("restricted\n")},
	} {
		a.Created = at
		f.put(a)
	}
	return f
}

func (f *jiraFiles) put(a JiraAttachment) {
	f.mu.Lock()
	defer f.mu.Unlock()
	p := a
	f.byID[a.ID] = &p
	f.ids = append(f.ids, a.ID)
}

// AddAttachment attaches a file to an issue (by id) and returns its id.
func (j *Jira) AddAttachment(issueID, filename, mimeType, authorHandle string, data []byte) string {
	f := j.attachments()
	f.mu.Lock()
	id := strconv.Itoa(30001 + len(f.ids))
	f.mu.Unlock()
	f.put(JiraAttachment{ID: id, IssueID: issueID, Filename: filename, MimeType: mimeType, Author: authorHandle,
		Created: j.clock.Now(), Data: data})
	return id
}

// ReplaceAttachmentData changes an attachment's bytes in place (Jira never does; tests of the size check do).
func (j *Jira) ReplaceAttachmentData(id string, data []byte) {
	f := j.attachments()
	f.mu.Lock()
	defer f.mu.Unlock()
	if a, ok := f.byID[id]; ok {
		a.Data = data
	}
}

// jiraFileState holds a Jira fake's attachments (its files field), created on first use.
type jiraFileState struct {
	once sync.Once
	f    *jiraFiles
}

// attachments returns the attachment state.
func (j *Jira) attachments() *jiraFiles {
	j.files.once.Do(func() { j.files.f = newJiraFiles() })
	return j.files.f
}

// renderAttachments adds the attachment field to an issue's fields (renderIssue).
func (j *Jira) renderAttachments(is *jiraIssueState, all map[string]any, cloud bool) {
	f := j.attachments()
	f.mu.Lock()
	defer f.mu.Unlock()
	host := HostJiraServer
	if cloud {
		host = HostAtlassianCloud
	}
	list := []any{}
	for _, id := range f.ids {
		a := f.byID[id]
		if a.IssueID != is.ID {
			continue
		}
		list = append(list, map[string]any{
			"self": "https://" + host + "/rest/api/2/attachment/" + a.ID, "id": a.ID, "filename": a.Filename,
			"author": j.renderUser(a.Author, cloud), "created": jt(a.Created), "size": len(a.Data),
			"mimeType": a.MimeType, "content": "https://" + host + "/rest/api/2/attachment/content/" + a.ID,
		})
	}
	all["attachment"] = list
}

// fileRoutes registers the attachment content route (handler).
func (j *Jira) fileRoutes(mux *http.ServeMux, api string) {
	mux.HandleFunc("GET "+api+"/attachment/content/{id}", j.auth(j.attachmentContent))
	mux.HandleFunc("POST "+api+"/issue/{issue}/attachments", j.auth(j.issue(j.uploadAttachments))) // jira_upload.go
}

// attachmentContent answers 303 to the media host on Cloud; Data Center has no such route.
func (j *Jira) attachmentContent(c *jiraCall) {
	if !c.cloud {
		jiraError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	f := j.attachments()
	f.mu.Lock()
	a, ok := f.byID[c.r.PathValue("id")]
	var issueID string
	if ok {
		issueID = a.IssueID
	}
	f.mu.Unlock()
	is := j.find(issueID)
	if !ok || is == nil || !j.visible(j.project(is.ProjectID), c.who) {
		jiraError(c.w, http.StatusNotFound, "The attachment does not exist or you do not have permission to see it.")
		return
	}
	c.w.Header().Set("Location", f.signedURL(a.ID, j.clock.Now().Add(5*time.Minute)))
	c.w.WriteHeader(http.StatusSeeOther)
}

// signedURL is a media host URL for an attachment, valid until exp.
func (f *jiraFiles) signedURL(id string, exp time.Time) string {
	e := strconv.FormatInt(exp.Unix(), 10)
	q := url.Values{"token": {f.sign(id, e)}, "client": {"kelso-fake"}, "exp": {e}, "dl": {"true"}}
	return "https://" + HostAtlassianMedia + "/file/" + mediaID(id) + "/binary?" + q.Encode()
}

func (f *jiraFiles) sign(id, exp string) string {
	m := hmac.New(sha256.New, f.key)
	m.Write([]byte(id + "\x00" + exp))
	return SignedCanary + "-" + hex.EncodeToString(m.Sum(nil))
}

// mediaID is the media host's file id for an attachment (a UUID-shaped name, as Atlassian's).
func mediaID(id string) string {
	return "00000000-0000-4000-8000-" + strings.Repeat("0", 12-len(id)) + id
}

// mediaHandler serves the media host: a signed, unexpired URL without credentials gets the bytes.
func (j *Jira) mediaHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Multiple authentication methods are not allowed"})
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/file/")
		mid, ok2 := strings.CutSuffix(rest, "/binary")
		f := j.attachments()
		q := r.URL.Query()
		f.mu.Lock()
		var a *JiraAttachment
		for _, id := range f.ids {
			if mediaID(id) == mid {
				a = f.byID[id]
			}
		}
		var data []byte
		var name, typ string
		if a != nil {
			data, name, typ = append([]byte(nil), a.Data...), a.Filename, a.MimeType
		}
		f.mu.Unlock()
		if a == nil && ok && ok2 && j.confluenceMedia != nil { // a Confluence attachment
			if b, n, ct, found := j.confluenceMedia(mid, q.Get("token"), q.Get("exp")); found {
				serveMedia(w, r, b, n, ct)
				return
			}
		}
		e, err := strconv.ParseInt(q.Get("exp"), 10, 64)
		if !ok || !ok2 || a == nil || err != nil || j.clock.Now().Unix() > e ||
			!hmac.Equal([]byte(q.Get("token")), []byte(f.sign(a.ID, q.Get("exp")))) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "token is invalid or expired"})
			return
		}
		serveMedia(w, r, data, name, typ)
	})
}

// serveMedia writes a media host answer: the bytes with their type and name.
func serveMedia(w http.ResponseWriter, r *http.Request, data []byte, name, typ string) {
	w.Header().Set("Content-Type", typ)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(name))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = w.Write(data)
	}
}
