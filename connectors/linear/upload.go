package linear

// File uploads (docs/design/25-files.md, Uploads). linear.file.upload puts a staged file in Linear's file
// storage and shows it on an issue:
//
//  1. the issue is resolved by the declared read of linear.issue.get, as for every write;
//  2. the fileUpload mutation (content type, name, size) answers a signed upload URL on Google Cloud Storage, the
//     headers that URL was signed with, and the file's asset URL on uploads.linear.app;
//  3. the bytes go to the upload URL by PUT (the upload step) on the file host linear-storage (cred: none: the URL is
//     a bearer link Linear signed for this file, so no token is sent; its path and query are passed unchanged,
//     never logged or returned), with the signed headers;
//  4. the asset URL is attached to the issue (attachmentCreate), or, with a comment, written into a new comment on
//     it (commentCreate; an image as an inline image), as Linear's editor does.
//
// The asset URL needs the connection's credential to read (Linear's file storage authentication), so it is not a
// bearer link and is returned. Linear refuses a size other than the one fileUpload named, which the stage fixes.

import (
	"net/url"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

const (
	// linearStorageHost is the host of Linear's signed upload URLs (Google Cloud Storage).
	linearStorageHost = "storage.googleapis.com"
	// linearAssetHost is the host of an uploaded file's asset URL.
	linearAssetHost = "uploads.linear.app"
)

// uploadHeaders are the signed headers the upload step may carry: the manifest's headers.request names them, and a
// header the broker would drop would break the signature, so fileUpload answering another one fails the call
// before any byte is sent.
var uploadHeaders = map[string]string{
	"content-type": "Content-Type", "cache-control": "Cache-Control", "content-disposition": "Content-Disposition",
	"x-goog-content-length-range": "X-Goog-Content-Length-Range",
}

var (
	docFileUpload = doc{name: "FileUpload", mutation: true, root: "fileUpload",
		text: `mutation FileUpload($contentType: String!, $filename: String!, $size: Int!) {
fileUpload(contentType: $contentType, filename: $filename, size: $size) { success
uploadFile { uploadUrl assetUrl contentType filename size headers { key value } } } }`}

	docAttachmentCreate = doc{name: "AttachmentCreate", mutation: true, root: "attachmentCreate",
		text: `mutation AttachmentCreate($issue: String!, $url: String!, $title: String!) {
attachmentCreate(input: {issueId: $issue, url: $url, title: $title}) { success attachment { id title url createdAt } } }`}

	docUploadComment = doc{name: "UploadComment", mutation: true, root: "commentCreate",
		text: `mutation UploadComment($issue: String!, $body: String!) {
commentCreate(input: {issueId: $issue, body: $body}) { success comment { ` + commentFields + ` } } }`}
)

// FileUploadIn uploads a staged file to an issue.
type FileUploadIn struct {
	IssueRef
	Comment string `json:"comment,omitempty" kelso:"summary_trim=60,free_text" doc:"Post the file in a new comment with this text (Markdown; @mentions notify people). Without it the file is attached to the issue." jsonschema:"maxLength=65536"`
	Title   string `json:"title,omitempty" kelso:"free_text" doc:"The attachment's title; the staged file's name by default." jsonschema:"maxLength=255"`
	kit.FileField
}

// FileUploaded is the uploaded file and where it shows.
type FileUploaded struct {
	Issue      string      `json:"issue"`
	AssetURL   string      `json:"asset_url"`
	Attachment *Attachment `json:"attachment,omitempty"`
	Comment    *Comment    `json:"comment,omitempty"`
}

// Attachment is an issue attachment kelso created.
type Attachment struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	URL       string `json:"url"`
	CreatedAt string `json:"created_at,omitempty"`
}

var errUploadURL = &kit.CallError{Code: problem.UpstreamError, Reason: "Linear answered an upload URL off its storage host"}

// signedUpload checks Linear's upload URL: https on the storage host, a bucket of Linear's (linear…), no userinfo,
// port or fragment. It returns the escaped path and the raw query, unchanged.
func signedUpload(raw string) (string, string, bool) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host != linearStorageHost || u.User != nil || u.Fragment != "" {
		return "", "", false
	}
	p := u.EscapedPath()
	bucket, rest, ok := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if !ok || !strings.HasPrefix(bucket, "linear") || rest == "" {
		return "", "", false
	}
	return p, u.RawQuery, true
}

// assetURL checks the file's asset URL: https on uploads.linear.app, a path, nothing else.
func assetURL(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Host == linearAssetHost && u.User == nil && len(u.Path) > 1 &&
		u.RawQuery == "" && u.Fragment == ""
}

// markdownLink is the file as Markdown: an inline image for images, a link otherwise.
func markdownLink(name, typ, href string) string {
	label := strings.NewReplacer("[", "(", "]", ")", "\n", " ", "\r", " ").Replace(name)
	if strings.HasPrefix(typ, "image/") {
		return "![" + label + "](" + href + ")"
	}
	return "[" + label + "](" + href + ")"
}

func previewUpload(ctx kit.Ctx, in FileUploadIn) (kit.Preview, error) {
	p := kit.Preview{Text: "Attach a file to Linear issue " + in.Issue}
	if in.Comment != "" {
		p = kit.Preview{After: in.Comment, Text: "Post a file in a new comment on Linear issue " + in.Issue}
	}
	if st, err := kit.StageOf(ctx); err == nil {
		p.Text += ": " + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")"
	}
	p.RiskNotes = []string{"Everyone who can see the issue can open the file; Linear notifies the issue's subscribers."}
	return p, nil
}

// FileUpload uploads a file to an issue.
var FileUpload = kit.Op[FileUploadIn, FileUploaded]{
	ID: "linear.file.upload", Version: 1, Title: "Upload a file to an issue",
	Summary:    `Upload a file to Linear issue {issue}`,
	Targets:    issueTargets,
	RuleFields: func(in FileUploadIn) map[string][]string { return issueRuleFields(in.Issue) },
	Preview:    previewUpload,
	Run: func(ctx kit.Ctx, in FileUploadIn) (FileUploaded, error) {
		id, err := resolve(ctx, in.Issue)
		if err != nil {
			return FileUploaded{}, err
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return FileUploaded{}, err
		}
		var got struct {
			Result struct {
				Success    bool `json:"success"`
				UploadFile *struct {
					UploadURL string `json:"uploadUrl"`
					AssetURL  string `json:"assetUrl"`
					Headers   []struct {
						Key   string `json:"key"`
						Value string `json:"value"`
					} `json:"headers"`
				} `json:"uploadFile"`
			} `json:"fileUpload"`
		}
		if err := gql(ctx, docFileUpload, map[string]any{"contentType": st.Type, "filename": st.Name, "size": st.Size}, &got); err != nil {
			return FileUploaded{}, err
		}
		uf := got.Result.UploadFile
		if !got.Result.Success || uf == nil {
			return FileUploaded{}, kit.ErrUpstreamBody
		}
		path, query, ok := signedUpload(uf.UploadURL)
		if !ok {
			return FileUploaded{}, errUploadURL
		}
		if !assetURL(uf.AssetURL) {
			return FileUploaded{}, kit.ErrUpstreamBody
		}
		// Linear's documented upload: the file's type, a year of caching, then the signed headers (which win).
		hdr := map[string]string{"Content-Type": st.Type, "Cache-Control": "public, max-age=31536000"}
		for _, h := range uf.Headers {
			name, ok := uploadHeaders[strings.ToLower(h.Key)]
			if !ok {
				return FileUploaded{}, &kit.CallError{Code: problem.UpstreamError,
					Reason: "Linear signed the upload URL with the header " + strconv.Quote(h.Key) +
						", which this connector version doesn't send; nothing was uploaded"}
			}
			hdr[name] = h.Value
		}
		opts := []kit.RequestOption{kit.SignedPath(path)}
		if query != "" {
			opts = append(opts, kit.SignedQuery(query))
		}
		for _, name := range []string{"Cache-Control", "Content-Disposition", "X-Goog-Content-Length-Range"} {
			if v, ok := hdr[name]; ok {
				opts = append(opts, kit.Header(name, v))
			}
		}
		ctype := hdr["Content-Type"]
		resp, err := kit.Upload(ctx, ctx.Request("PUT", "/{bucket}/{object+}", opts...), kit.UploadBody{ContentType: ctype})
		if err != nil { // the file isn't on the issue before the next request
			return FileUploaded{}, kit.NotDone(err)
		}
		if resp.Status < 200 || resp.Status > 299 {
			return FileUploaded{}, kit.NotDone(kit.ErrorFor(resp, now(ctx)))
		}
		out := FileUploaded{Issue: in.Issue, AssetURL: uf.AssetURL}
		if in.Comment != "" {
			body := strings.TrimRight(in.Comment, "\n") + "\n\n" + markdownLink(st.Name, st.Type, uf.AssetURL)
			var raw struct {
				Result struct {
					Success bool       `json:"success"`
					Comment *lnComment `json:"comment"`
				} `json:"commentCreate"`
			}
			if err := gql(ctx, docUploadComment, map[string]any{"issue": id, "body": body}, &raw); err != nil {
				return FileUploaded{}, err
			}
			if !raw.Result.Success || raw.Result.Comment == nil {
				return FileUploaded{}, kit.ErrUpstreamBody
			}
			c := projectComment(*raw.Result.Comment)
			out.Comment = &c
			return out, nil
		}
		title := in.Title
		if title == "" {
			title = st.Name
		}
		var raw struct {
			Result struct {
				Success    bool `json:"success"`
				Attachment *struct {
					ID        string `json:"id"`
					Title     string `json:"title"`
					URL       string `json:"url"`
					CreatedAt string `json:"createdAt"`
				} `json:"attachment"`
			} `json:"attachmentCreate"`
		}
		if err := gql(ctx, docAttachmentCreate, map[string]any{"issue": id, "url": uf.AssetURL, "title": title}, &raw); err != nil {
			return FileUploaded{}, err
		}
		a := raw.Result.Attachment
		if !raw.Result.Success || a == nil {
			return FileUploaded{}, kit.ErrUpstreamBody
		}
		out.Attachment = &Attachment{ID: a.ID, Title: a.Title, URL: a.URL, CreatedAt: a.CreatedAt}
		return out, nil
	},
}
