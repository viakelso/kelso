package linear

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

// File downloads (docs/design/25-files.md, Per connector).
//
// Files uploaded to Linear live on uploads.linear.app at /<organization id>/<upload id>/<name> (the last part may be
// several segments), and Linear documents that they need the API's Authorization header: the download's first hop
// is on that host with the credential (the file host linear-uploads, cred: inject). An upload URL is not a bearer
// link (it works only with the credential), so it may appear in outputs. The connector never sends Linear's
// public-file-urls-expire-in header, which would make Linear sign every file URL in its answers into a bearer link;
// the manifest's request header allow-list (Accept only) refuses it too.
//
// linear.issue.uploads lists the upload URLs an issue references: in its description, in an attachment's url, and in
// the bodies of its comments. The query asks for the first 50 attachments and the first 100 comments in createdAt
// order, explicitly: Linear documents createdAt as its default pagination order (linear.app/developers/pagination,
// checked 2026-12) but not the direction, so which 100 comments of a longer thread are searched is Linear's
// choice. Comment uploads are covered because files are often dropped into comments; the comments and attachments
// past those pages are not (recorded in the setup notes), which fails closed
// (file_not_in_target). Each upload's author is who wrote the text or created the attachment; an upload in the
// description is attributed to the issue's creator, although anyone who may edit the description can add one (a
// residual in the setup notes, as in linear.issue.get's field map).
//
// linear.upload.download is the download op. It takes the issue and the upload URL; its metadata step is
// linear.issue.uploads, a declared read (kit.ReadOp), and binding is metadata: the URL must be one the issue
// references, else file_not_in_target naming issue. That binding proves the URL is referenced from an issue of the
// target team, not that the file was uploaded to that team: a URL pasted into an allowed issue from elsewhere in the
// organization is downloadable, which is the stated residual (the URL was already text in the allowed issue). The
// host is checked exactly, and the requested URL must match a reference of the issue in its organization id, upload
// id and name; nothing compares the organization id with the connection's workspace. Linear gives no
// size, type or version of an upload: the metadata has the name only, the size is unknown (-1), and the declared type
// is unknown, which policy counts as binary.

// uploadsHost is the host of the linear-uploads file host.
const uploadsHost = "uploads.linear.app"

// maxUploads bounds the uploads listed for one issue; past it, truncated.uploads counts them.
const maxUploads = 200

// uploadRef is an upload URL in text: a markdown link's label and target, or a bare URL.
var (
	uploadLink = regexp.MustCompile(`!?\[([^\]\n]{0,512})\]\((https://uploads\.linear\.app/[^\s()<>]+)\)`)
	uploadBare = regexp.MustCompile(`https://uploads\.linear\.app/[^\s()<>\[\]"'` + "`" + `]+`)
)

// uploadPath is an upload URL's path: the organization id, the upload id and the name segments, unescaped.
type uploadPath struct {
	Org, File string
	Name      []string
}

// key is the path's canonical form, "<org>/<file>/<name…>".
func (p uploadPath) key() string { return p.Org + "/" + p.File + "/" + strings.Join(p.Name, "/") }

// parseUpload parses an upload URL: https on exactly uploads.linear.app, no userinfo or port, a path of an
// organization id, an upload id (both lower-case UUIDs) and at least one name segment, each unescaping to one plain
// path segment. A query and a fragment are dropped (a signed query is never carried; the route has none).
func parseUpload(raw string) (uploadPath, bool) {
	if len(raw) > 4096 {
		return uploadPath{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != uploadsHost || u.User != nil || u.Opaque != "" {
		return uploadPath{}, false
	}
	segs := strings.Split(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	if len(segs) < 3 || len(segs) > 32 || !uuidRE.MatchString(segs[0]) || !uuidRE.MatchString(segs[1]) {
		return uploadPath{}, false
	}
	p := uploadPath{Org: segs[0], File: segs[1]}
	for _, s := range segs[2:] {
		n, err := url.PathUnescape(s)
		if err != nil || !kit.PlainSegment(n) {
			return uploadPath{}, false
		}
		p.Name = append(p.Name, n)
	}
	return p, true
}

// Upload is an upload an issue references.
type Upload struct {
	URL      string       `json:"url"`
	Name     string       `json:"name"`
	Source   string       `json:"source"` // description, attachment or comment
	Author   string       `json:"author,omitempty"`
	Download *kit.FileRef `json:"download"`
}

// Uploads is what linear.issue.uploads returns.
type Uploads struct {
	Issue   string   `json:"issue"`
	ID      string   `json:"id"`
	Team    string   `json:"team"`
	Uploads []Upload `json:"uploads"`
	// Truncated: uploads past maxUploads (counted), or not looked for in attachments past the first 50 or comments
	// past the first 100 (null: how many there are isn't known).
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// uploadsCollector collects the uploads text references, in order, once per path. A link's label names the file; a
// bare URL, or a label that is blank or holds control characters, is named by its last path segment.
type uploadsCollector struct {
	issue string
	seen  map[string]bool
	out   []Upload
	total int // distinct uploads referenced, those past maxUploads too
}

func (c *uploadsCollector) add(raw, label, source, author string) {
	p, ok := parseUpload(raw)
	if !ok || c.seen[p.key()] {
		return
	}
	c.seen[p.key()] = true
	if c.total++; len(c.out) >= maxUploads {
		return
	}
	name := strings.TrimSpace(label)
	if name == "" || strings.ContainsFunc(name, unicode.IsControl) || !utf8.ValidString(name) {
		name = p.Name[len(p.Name)-1]
	}
	c.out = append(c.out, Upload{URL: "https://" + uploadsHost + "/" + p.Org + "/" + p.File + "/" + escapeName(p.Name),
		Name: name, Source: source, Author: author,
		Download: &kit.FileRef{Op: "linear.upload.download", Args: map[string]any{"issue": c.issue,
			"url": "https://" + uploadsHost + "/" + p.Org + "/" + p.File + "/" + escapeName(p.Name)}}})
}

func (c *uploadsCollector) text(s, source, author string) {
	for _, m := range uploadLink.FindAllStringSubmatch(s, -1) {
		c.add(m[2], m[1], source, author)
	}
	for _, raw := range uploadBare.FindAllString(s, -1) {
		c.add(strings.TrimRight(raw, ".,;:!?"), "", source, author)
	}
}

func escapeName(name []string) string {
	out := make([]string, len(name))
	for i, n := range name {
		out[i] = url.PathEscape(n)
	}
	return strings.Join(out, "/")
}

// docIssueUploads reads what an issue's uploads can be referenced from.
var docIssueUploads = doc{name: "IssueUploads", text: `query IssueUploads($id: String!) { issue(id: $id) { id identifier
team { key } creator { id } description attachments(first: 50, orderBy: createdAt) { nodes { url creator { id } } pageInfo { hasNextPage } }
comments(first: 100, orderBy: createdAt) { nodes { body user { id } } pageInfo { hasNextPage } } } }`}

// --- linear.issue.uploads ---

// IssueUploads lists the upload URLs an issue references.
var IssueUploads = kit.Op[IssueRef, Uploads]{
	ID: "linear.issue.uploads", Version: 1, Title: "List an issue's uploaded files",
	Summary:    "List files uploaded to Linear issue {issue}",
	Targets:    issueTargets,
	RuleFields: func(in IssueRef) map[string][]string { return issueRuleFields(in.Issue) },
	Run: func(ctx kit.Ctx, in IssueRef) (Uploads, error) {
		var raw struct {
			Issue *struct {
				ID          string `json:"id"`
				Identifier  string `json:"identifier"`
				Team        lnKey  `json:"team"`
				Creator     *lnRef `json:"creator"`
				Description string `json:"description"`
				Attachments struct {
					Nodes []struct {
						URL     string `json:"url"`
						Creator *lnRef `json:"creator"`
					} `json:"nodes"`
					PageInfo struct {
						HasNextPage bool `json:"hasNextPage"`
					} `json:"pageInfo"`
				} `json:"attachments"`
				Comments struct {
					Nodes []struct {
						Body string `json:"body"`
						User *lnRef `json:"user"`
					} `json:"nodes"`
					PageInfo struct {
						HasNextPage bool `json:"hasNextPage"`
					} `json:"pageInfo"`
				} `json:"comments"`
			} `json:"issue"`
		}
		if err := gql(ctx, docIssueUploads, map[string]any{"id": in.Issue}, &raw); err != nil {
			return Uploads{}, err
		}
		is := raw.Issue
		if is == nil {
			return Uploads{}, &kit.Error{Class: kit.ErrNotFound, Message: "entity not found"}
		}
		if is.Team.Key != teamOf(in.Issue) {
			return Uploads{}, moved
		}
		id := func(r *lnRef) string {
			if r == nil {
				return ""
			}
			return r.ID
		}
		c := &uploadsCollector{issue: in.Issue, seen: map[string]bool{}}
		c.text(is.Description, "description", id(is.Creator))
		for _, a := range is.Attachments.Nodes {
			c.add(a.URL, "", "attachment", id(a.Creator))
		}
		for _, cm := range is.Comments.Nodes {
			c.text(cm.Body, "comment", id(cm.User))
		}
		out := Uploads{Issue: is.Identifier, ID: is.ID, Team: is.Team.Key, Uploads: c.out}
		if out.Uploads == nil {
			out.Uploads = []Upload{}
		}
		switch {
		case is.Attachments.PageInfo.HasNextPage || is.Comments.PageInfo.HasNextPage:
			out.Truncated.CutUnknown("uploads")
		case c.total > len(c.out):
			out.Truncated.Cut("uploads", c.total)
		}
		return out, nil
	},
}

// --- linear.upload.download ---

// UploadDownloadIn names an upload referenced from an issue.
type UploadDownloadIn struct {
	IssueRef
	URL string `json:"url" doc:"The upload's URL on uploads.linear.app, as the issue shows it (linear.issue.uploads lists them)." jsonschema:"minLength=30,maxLength=4096"`
	kit.DeliverField
}

// UploadDownload downloads a file uploaded to Linear and referenced from an issue.
var UploadDownload = kit.Op[UploadDownloadIn, kit.FileResult]{
	ID: "linear.upload.download", Version: 1, Title: "Download an uploaded file",
	Summary:    "Download a file of Linear issue {issue}",
	Targets:    issueTargets,
	RuleFields: func(in UploadDownloadIn) map[string][]string { return issueRuleFields(in.Issue) },
	Run: func(ctx kit.Ctx, in UploadDownloadIn) (kit.FileResult, error) {
		if !kit.ValidDeliver(in.Deliver) {
			return kit.FileResult{}, invalidInput("input.deliver: metadata, inline or handle")
		}
		want, ok := parseUpload(in.URL)
		if !ok {
			return kit.FileResult{}, invalidInput("input.url: not a file URL on uploads.linear.app, or its name holds a character kelso doesn't put in a path (';', '\\', a %XX escape)")
		}
		var ups Uploads
		if err := kit.ReadOp(ctx, "linear.issue.uploads", IssueRef{Issue: in.Issue}, &ups); err != nil {
			return kit.FileResult{}, err
		}
		var found *Upload
		for i := range ups.Uploads {
			if p, ok := parseUpload(ups.Uploads[i].URL); ok && p.key() == want.key() {
				found = &ups.Uploads[i]
				break
			}
		}
		if found == nil || ups.Issue != in.Issue {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "issue"}
		}
		meta := kit.FileMeta{Name: fitName(found.Name, want.Name[len(want.Name)-1]), Size: -1, Author: fitField(found.Author),
			Item: &kit.FileItem{Type: "linear.issue", ID: ups.ID, Key: ups.Issue}}
		req := ctx.Request("GET", "/{org}/{file}/{name+}", kit.PathParam("org", want.Org),
			kit.PathParam("file", want.File), kit.PathParam("name", strings.Join(want.Name, "/")))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// fitName fits a service's file name into kit.FileMeta's bounds: invalid UTF-8 and NUL are
// replaced, and a name over kit.MaxFileNameBytes is cut on a rune boundary, keeping a short extension. An empty
// name becomes fallback. A sender or editor chooses the name, so an over-long one must not make the file
// undownloadable (kit.ErrFileMeta is an internal error).
func fitName(s, fallback string) string {
	s = strings.ReplaceAll(strings.ToValidUTF8(s, "�"), "\x00", "�")
	if s == "" {
		return fallback
	}
	if len(s) <= kit.MaxFileNameBytes {
		return s
	}
	ext := ""
	if i := strings.LastIndexByte(s, '.'); i > 0 && len(s)-i <= 16 {
		ext = s[i:]
	}
	stem := s[:kit.MaxFileNameBytes-len(ext)]
	for !utf8.ValidString(stem) {
		stem = stem[:len(stem)-1]
	}
	return stem + ext
}

// fitField is s when it is a valid kit.FileMeta author (UTF-8, no control characters, within
// kit.MaxFileFieldBytes), else "": an author the service can't state within the bounds is left out.
func fitField(s string) string {
	if len(s) > kit.MaxFileFieldBytes || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) {
		return ""
	}
	return s
}
