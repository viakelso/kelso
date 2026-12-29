package fakes

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// Slack files (docs/design/25-files.md, Per connector). The Slack fake serves files.info on
// HostSlack and the file bytes on HostSlackFiles, the way Slack does:
//
//   - files.info (scope files:read) answers a file object with its name, title, mimetype, size, uploader, the
//     conversations it is shared in (channels, groups, ims and the shares map), is_external and
//     url_private_download. A file shared only in conversations the token can't see is file_not_found.
//   - files.slack.com serves GET /files-pri/<team>-<file>/download/<name> to a bearer token of the workspace with
//     files:read that can see the file. Without one it answers what Slack answers a browser without a session: 200
//     with an HTML sign-in page, never the file. Every request is recorded (Env.Requests(HostSlackFiles)), so tests
//     can check which credential reached the file host.
//
// An external file (is_external, a remote file another app added) has its external URL as url_private and
// url_private_download, on a host that is not Slack's: the connector refuses it (file_external) and never sends
// the token there.

// HostSlackFiles is Slack's file host.
const HostSlackFiles = "files.slack.com"

func init() { Hosts = append(Hosts, HostSlackFiles) }

// Slack fixture files.
const (
	SlackFileReport   = "F0KELSORPT" // report.txt in #general, by SlackUserID
	SlackFileBudget   = "F0KELSOBDG" // budget.pdf in #finance only
	SlackFileExternal = "F0KELSOEXT" // a remote file in #general, hosted elsewhere
)

// SlackFileReportText is the content of SlackFileReport.
const SlackFileReportText = "Quarterly report\nRevenue: up.\n"

// SlackFile is a file object of the fake.
type SlackFile struct {
	ID       string
	Name     string
	Title    string
	Mimetype string
	Filetype string
	User     string
	Created  int64
	Updated  int64
	// Channels are the conversations it is shared in (C… public, G… private, D… direct).
	Channels []string
	// External marks a remote file; ExternalURL is its url_private.
	External    bool
	ExternalURL string
	Data        []byte
	// URLName overrides the name segment of url_private_download (already escaped), for hostile URL tests.
	URLName string
	// URLHost overrides the host of url_private_download, for hostile URL tests.
	URLHost string
}

// slackFiles is the Slack fake's file store (Slack.files).
type slackFiles struct {
	byID map[string]*SlackFile
}

// initFiles adds the file fixtures and files:read and files:write to the fixture tokens (bot, user and the user view
// token, whose oauth_user variant asks for files:read since slack 1.3.0 and files:write since 1.17.0).
func (s *Slack) initFiles(t *Tokens) {
	for _, tok := range []string{SlackBotToken, SlackUserToken, SlackUserViewToken} {
		if g, ok := t.Lookup(ServiceSlack, tok); ok {
			g.Scopes = append(slices.Clone(g.Scopes), "files:read", "files:write")
			t.Add(tok, g)
		}
	}
	s.files = &slackFiles{byID: map[string]*SlackFile{}}
	for _, f := range []SlackFile{
		{ID: SlackFileReport, Name: "report.txt", Title: "Q1 report", Mimetype: "text/plain", Filetype: "text",
			User: SlackUserID, Created: 1768469400, Channels: []string{SlackGeneral}, Data: []byte(SlackFileReportText)},
		{ID: SlackFileBudget, Name: "budget.pdf", Title: "Budget", Mimetype: "application/pdf", Filetype: "pdf",
			User: SlackUserID, Created: 1768469400, Channels: []string{SlackFinance}, Data: []byte("%PDF-1.7\n%budget\n")},
		{ID: SlackFileExternal, Name: "design.doc", Title: "Design", Mimetype: "application/msword", Filetype: "doc",
			User: SlackOutsiderID, Created: 1768469520, Channels: []string{SlackGeneral}, External: true,
			ExternalURL: "https://docs.example.net/d/design.doc"},
	} {
		s.files.byID[f.ID] = &f
	}
}

// PutFile stores a file (replacing one with the same id).
func (s *Slack) PutFile(f SlackFile) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files.byID[f.ID] = &f
}

// downloadURL is a file's url_private_download.
func (f *SlackFile) downloadURL() string {
	if f.External {
		return f.ExternalURL
	}
	host, name := HostSlackFiles, url.PathEscape(f.Name)
	if f.URLHost != "" {
		host = f.URLHost
	}
	if f.URLName != "" {
		name = f.URLName
	}
	return "https://" + host + "/files-pri/" + SlackTeamID + "-" + f.ID + "/download/" + name
}

// visible reports whether account can see f: it is a member of a conversation f is shared in.
func (s *Slack) visible(f *SlackFile, account string) bool {
	for _, ch := range f.Channels {
		for _, c := range s.channels {
			if c.ID == ch && slices.Contains(c.members, account) {
				return true
			}
		}
	}
	return false
}

// filesInfo answers files.info (s.mu held).
func (s *Slack) filesInfo(w http.ResponseWriter, r *http.Request, g Grant) {
	if !needSlackScope(w, g, "files:read") {
		return
	}
	f, ok := s.files.byID[params(r).Get("file")]
	if !ok || !s.visible(f, g.Account) {
		slackErr(w, "file_not_found")
		return
	}
	obj := map[string]any{
		"id": f.ID, "name": f.Name, "title": f.Title, "mimetype": f.Mimetype, "filetype": f.Filetype,
		"size": len(f.Data), "user": f.User, "created": f.Created, "timestamp": f.Created,
		"is_external": f.External, "url_private": f.downloadURL(), "url_private_download": f.downloadURL(),
		"permalink": "https://kelso-test.slack.com/files/" + f.User + "/" + f.ID + "/" + url.PathEscape(f.Name),
	}
	if f.Updated > 0 {
		obj["updated"] = f.Updated
	}
	if f.External {
		obj["external_type"] = "gdrive"
		obj["size"] = 0
	}
	channels, groups, ims := []string{}, []string{}, []string{}
	public, private := map[string]any{}, map[string]any{}
	for _, ch := range f.Channels {
		share := []map[string]any{{"ts": strconv.FormatInt(f.Created, 10) + ".000100"}}
		switch {
		case strings.HasPrefix(ch, "C"):
			channels = append(channels, ch)
			public[ch] = share
		case strings.HasPrefix(ch, "G"):
			groups = append(groups, ch)
			private[ch] = share
		default:
			ims = append(ims, ch)
			private[ch] = share
		}
	}
	obj["channels"], obj["groups"], obj["ims"] = channels, groups, ims
	obj["shares"] = map[string]any{"public": public, "private": private}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "file": obj, "comments": []any{}})
}

// slackSignIn is what files.slack.com answers a request without a valid session or token.
const slackSignIn = "<!DOCTYPE html><html><head><title>Slack</title></head><body>Sign in to Slack</body></html>"

// filesHandler serves HostSlackFiles.
func (s *Slack) filesHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signIn := func() {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(slackSignIn))
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, slackUploadPath) { // slack_upload.go
			s.receiveUpload(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		g, ok := s.tokens.Lookup(ServiceSlack, bearer(r))
		if !ok || !hasAny(g.Scopes, "files:read") {
			signIn()
			return
		}
		rest, ok := strings.CutPrefix(r.URL.EscapedPath(), "/files-pri/")
		ref, _, ok2 := strings.Cut(rest, "/download/")
		team, id, ok3 := strings.Cut(ref, "-")
		if !ok || !ok2 || !ok3 || team != SlackTeamID {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		f, found := s.files.byID[id]
		visible := found && !f.External && s.visible(f, g.Account)
		var data []byte
		var typ string
		if visible {
			data, typ = slices.Clone(f.Data), f.Mimetype
		}
		s.mu.Unlock()
		if !visible {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", typ)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}
