package fakes

import (
	"net/http"
	"slices"
	"strings"
	"time"
)

// Linear uploads (docs/design/25-files.md, Per connector). Files uploaded to Linear live on
// HostLinearUploads at /<organization id>/<upload id>/<name>, and Linear documents that they need the API's
// Authorization header (an OAuth bearer token or a personal API key without a scheme); the fake serves them to a
// credential of the organization's user and answers 401 otherwise. Every request is recorded
// (Env.Requests(HostLinearUploads)), so tests can check what reached the host (no public-file-urls-expire-in, which
// would make Linear sign its file URLs).
//
// An upload is referenced from an issue by its URL: in the description, in a comment, or as an attachment's url.
// The IssueUploads query (the connector's linear.issue.uploads document) answers the issue's creator, description,
// attachments and comments.

// HostLinearUploads is Linear's file host.
const HostLinearUploads = "uploads.linear.app"

func init() { Hosts = append(Hosts, HostLinearUploads) }

// LinearUpload is one uploaded file.
type LinearUpload struct {
	ID   string // the upload id (a UUID); default a fixed one per upload
	Name string // the last path segment, escaped as it appears in the URL
	Type string
	Data []byte
}

// linearFiles is the Linear fake's uploads and attachments (Linear.files).
type linearFiles struct {
	uploads     map[string]LinearUpload // path without the leading slash → upload
	attachments []linearAttachment
}

type linearAttachment struct {
	ID, Issue, URL, Creator string
	// Title, Subtitle and SourceType are what an integration or a person wrote (linear_links.go); Created is when.
	Title, Subtitle, SourceType string
	Created                     time.Time
}

func newLinearFiles() *linearFiles { return &linearFiles{uploads: map[string]LinearUpload{}} }

// PutUpload stores an upload of the fixture organization and returns its URL.
func (l *Linear) PutUpload(u LinearUpload) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if u.ID == "" {
		u.ID = linearID(9, len(l.files.uploads)+1)
	}
	if u.Type == "" {
		u.Type = "application/octet-stream"
	}
	path := LinearOrgID + "/" + u.ID + "/" + u.Name
	l.files.uploads[path] = u
	return "https://" + HostLinearUploads + "/" + path
}

// AppendDescription appends text to an issue's description.
func (l *Linear) AppendDescription(issue, text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if is := l.issueByRef(issue); is != nil {
		is.Description += text
	}
}

// AddComment adds a comment by user to an issue and returns its id.
func (l *Linear) AddComment(issue, user, body string) string {
	l.mu.Lock()
	defer l.mu.Unlock()
	is := l.issueByRef(issue)
	if is == nil {
		return ""
	}
	c := &LinearComment{ID: l.newID(7), Issue: is.ID, User: user, Body: body, Created: l.clock.Now(), Updated: l.clock.Now()}
	l.comments = append(l.comments, c)
	return c.ID
}

// AddAttachment attaches a URL to an issue, by creator.
func (l *Linear) AddAttachment(issue, url, creator string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if is := l.issueByRef(issue); is != nil {
		l.files.attachments = append(l.files.attachments, linearAttachment{ID: l.newID(8), Issue: is.ID, URL: url, Creator: creator})
	}
}

// opIssueUploads answers the IssueUploads query (l.mu held): the issue's creator, description, attachments (first
// 50) and comments (first 100; the fake orders createdAt newest first, one of the two directions Linear may use),
// each with pageInfo.hasNextPage as Linear answers a connection's first page.
func (l *Linear) opIssueUploads(w http.ResponseWriter, v linearVars, _ Grant) {
	is := l.issueByRef(v.str("id"))
	if is == nil || is.Trashed {
		linearNotFound(w, "Issue")
		return
	}
	atts := []map[string]any{}
	moreAtts := false
	for _, a := range l.files.attachments {
		if a.Issue == is.ID {
			if len(atts) == 50 {
				moreAtts = true
				break
			}
			atts = append(atts, map[string]any{"id": a.ID, "url": a.URL, "creator": l.userRef(a.Creator)})
		}
	}
	var cs []*LinearComment
	for _, c := range l.comments {
		if c.Issue == is.ID {
			cs = append(cs, c)
		}
	}
	slices.SortStableFunc(cs, func(a, b *LinearComment) int { return b.Created.Compare(a.Created) })
	comments := []map[string]any{}
	for _, c := range cs[:min(len(cs), 100)] {
		comments = append(comments, map[string]any{"id": c.ID, "body": c.Body, "user": l.userRef(c.User)})
	}
	t := l.team(is.Team)
	linearData(w, "issue", map[string]any{"id": is.ID, "identifier": l.identifier(is),
		"team": map[string]any{"id": t.ID, "key": t.Key}, "creator": l.userRef(is.Creator), "description": is.Description,
		"attachments": map[string]any{"nodes": atts, "pageInfo": map[string]any{"hasNextPage": moreAtts}},
		"comments":    map[string]any{"nodes": comments, "pageInfo": map[string]any{"hasNextPage": len(cs) > 100}}})
}

// uploadsHandler serves HostLinearUploads.
func (l *Linear) uploadsHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if _, ok := l.tokens.Lookup(ServiceLinear, linearCredential(r)); !ok {
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		l.mu.Lock()
		u, ok := l.files.uploads[strings.TrimPrefix(r.URL.EscapedPath(), "/")]
		l.mu.Unlock()
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", u.Type)
		w.Header().Set("Last-Modified", ScriptEpoch.Format(time.RFC1123))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(u.Data)
		}
	})
}
