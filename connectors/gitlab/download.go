package gitlab

// File downloads (docs/design/25-files.md, Per connector): uploads and repository files.
//
//	gitlab.upload.get        an upload's metadata: a HEAD of its download route (the upload download's metadata step)
//	gitlab.upload.download   a file uploaded to a project (an issue or merge request attachment), by secret and name
//	gitlab.file.get          a repository file's blob id at a ref (the file download's metadata step)
//	gitlab.file.download     a repository file, fetched by its blob id
//
// Both downloads bind by route: every request names the project in its path, and GitLab answers only for files of
// that project, so a rule on targets.project holds for the file. Both file steps start on the API host (the fence),
// which carries the credential. GitLab answers repository blobs itself; an instance that keeps uploads in object
// storage without proxying them (direct download) answers an upload with a redirect to its storage host, which the
// broker follows (files.max_hops is 1) only to a host the broker's operator accepted for the connection
// (file_hosts), without the credential.
//
// Uploads. GitLab 17.4 added GET /projects/:id/uploads/:secret/:filename, the download of a project upload by the
// secret and file name its Markdown link carries (/uploads/<secret>/<name>). The upload list
// (GET /projects/:id/uploads), which the design named as the metadata step, needs the Maintainer role and pages
// (checked against GitLab's documentation in 2026-12; setup.yaml), so the metadata step is a HEAD of the
// download route itself: it binds the project the same way and answers the declared type. The
// manifest's response header allow-list doesn't carry Content-Length (widening it is a new major), so the size is
// unknown (-1) and the broker caps the file at the connection's files limit. An instance before 17.4 answers the
// route 404, which reaches the caller as not_found (a HEAD has no body to tell a missing route from a missing upload).
// On an instance with direct download from object storage the HEAD answers a redirect, which a declared read doesn't
// follow: GitLab redirects only after it found the project's upload and authorized the caller, so a 3xx is "found"
// with an unknown type. Its Location (a signed URL) is never read (the response allow-list drops it anyway); the
// file step's redirect is followed by the broker, only to the operator's file_hosts and without the credential.
// Without such a host the file step fails at the broker, not here.
//
// Repository files. The repository files API takes the file path as one URL-encoded segment ("lib%2Fa.rb"), which
// the kit and the broker refuse (an encoded slash in a path segment), and "{name+}" placeholders are allowed on file
// routes only. So the metadata step lists the file's directory with the tree API, where the path is a query
// parameter (GET /projects/:id/repository/tree?path=&ref=), and finds the file's blob id; the file step fetches that
// blob (GET /projects/:id/repository/blobs/:sha/raw). A blob is addressed by its content, so the bytes can't change
// between the decision and the fetch, and the blob id is the fingerprint's version. The tree API gives no size: the
// size is unknown (-1). Symbolic links (mode 120000) and submodules are not files: not_found.
//
// Refs. A project's repository can read objects of its fork network (a fork shares its source's object pool), so a
// raw commit sha could name a commit the project's own refs never had, and the file would be read and audited as
// this project's. The ref is therefore a branch or tag name, resolved to a commit through the project's own branch
// and tag lists (GET /projects/:id/repository/branches?search=^name$, then .../tags), and the tree is listed at that
// commit; a commit sha (40 or 64 hex digits, or a hex string that names no branch or tag) is refused with
// invalid_input. No ref means the project's default branch.

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ItemTypeProject is the item type of a downloaded file's item (kit.FileItem): the project the upload or the
// repository file belongs to. GitLab doesn't say which issue or merge request links an upload.
const ItemTypeProject = "gitlab.project"

// blobKind is the kind of value a sealed blob id is (kit.SealValue).
const blobKind = "gitlab.blob.id"

// maxTreePages bounds the tree pages the file lookup reads (100 entries each): with the file step, a Run stays
// within the gateway's 8 declared reads.
const maxTreePages = 5

// --- uploads ---

// UploadRef names a project upload by the secret and file name of its Markdown link (/uploads/<secret>/<name>).
// The secret and the name are route parameters an approval binds, so they are targets too.
type UploadRef struct {
	ProjectRef
	Secret   string `json:"secret" kelso:"summary,target" doc:"The upload's secret: the 32 hex digits after /uploads/ in its Markdown link." jsonschema:"minLength=32,maxLength=32,pattern=^[0-9a-f]{32}$"`
	Filename string `json:"filename" kelso:"summary,target" doc:"The upload's file name: the last part of its Markdown link, unescaped. A name that contains a percent sign can't be downloaded." jsonschema:"minLength=1,maxLength=255"`
}

// Upload is what GitLab says about an upload. Type is the declared media type; GitLab gives no size here.
type Upload struct {
	ProjectID int64  `json:"project_id"`
	Secret    string `json:"secret"`
	Filename  string `json:"filename"`
	Type      string `json:"type,omitempty"`
}

var uploadTargets = kit.Targets{"project": CanonicalProject, "secret": CanonicalSecret, "filename": CanonicalFilename}

// CanonicalSecret canonicalises an upload secret: 32 hex digits, lower case.
func CanonicalSecret(_ kit.Ctx, v string) (string, error) {
	s := strings.ToLower(v)
	if len(s) != 32 || strings.Trim(s, "0123456789abcdef") != "" {
		return "", errBadUpload
	}
	return s, nil
}

// CanonicalFilename checks an upload's file name: one plain path segment (no "/" or "\", not "." or "..", no
// percent escape, no control character), as the route takes it. It is not rewritten.
func CanonicalFilename(_ kit.Ctx, v string) (string, error) {
	if !kit.PlainSegment(v) || len(v) > 255 {
		return "", errBadUpload
	}
	return v, nil
}

// errBadUpload refuses a secret or file name an upload link can't have.
var errBadUpload = &kit.CallError{Code: problem.InvalidInput, Reason: "not an upload's secret or file name"}

// UploadGetIn names an upload.
type UploadGetIn struct {
	UploadRef
}

// UploadGet reads an upload's metadata with a HEAD of its download route (GitLab 17.4 or later; the file's
// comment).
var UploadGet = kit.Op[UploadGetIn, Upload]{
	ID: "gitlab.upload.get", Version: 1, Title: "Get an upload", Summary: "Read upload {filename} of project {project}",
	Targets: uploadTargets,
	Run: func(ctx kit.Ctx, in UploadGetIn) (Upload, error) {
		if err := in.check(); err != nil {
			return Upload{}, err
		}
		resp, err := ctx.DoRaw(ctx.Request("HEAD", "/projects/{project}/uploads/{secret}/{filename}",
			in.path(in.Secret, in.Filename)))
		if err != nil {
			return Upload{}, err
		}
		switch {
		case redirected(resp.Status):
			// Direct download from object storage: found, type unknown (the file's comment). Location isn't read.
			return Upload{ProjectID: in.Project, Secret: in.Secret, Filename: in.Filename}, nil
		case resp.Status < 200 || resp.Status > 299:
			return Upload{}, ErrorFor(resp, now(ctx))
		}
		return Upload{ProjectID: in.Project, Secret: in.Secret, Filename: in.Filename,
			Type: kit.NormalizeMediaType(resp.Header.Get("Content-Type"))}, nil
	},
}

// redirected reports a redirect status (not 304, which isn't one).
func redirected(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	}
	return false
}

// check refuses a secret or name the canonicalisers refuse (Run is reached without Describe in some tests and
// declared reads).
func (u UploadRef) check() error {
	if _, err := CanonicalSecret(nil, u.Secret); err != nil || u.Secret != strings.ToLower(u.Secret) {
		return errBadUpload
	}
	if _, err := CanonicalFilename(nil, u.Filename); err != nil {
		return errBadUpload
	}
	return nil
}

// UploadDownloadIn names an upload to download.
type UploadDownloadIn struct {
	UploadRef
	kit.DeliverField
}

// UploadDownload downloads a project upload (an attachment of an issue, a merge request or a note). Binding by
// route: the project, the secret and the name are all in the request, and GitLab serves only that project's
// upload.
var UploadDownload = kit.Op[UploadDownloadIn, kit.FileResult]{
	ID: "gitlab.upload.download", Version: 1, Title: "Download an upload",
	Summary: "Download upload {filename} of project {project}",
	Targets: uploadTargets,
	Run: func(ctx kit.Ctx, in UploadDownloadIn) (kit.FileResult, error) {
		if err := in.check(); err != nil {
			return kit.FileResult{}, err
		}
		var up Upload
		if err := kit.ReadOp(ctx, UploadGet.ID, UploadGetIn{UploadRef: in.UploadRef}, &up); err != nil {
			return kit.FileResult{}, err
		}
		// Defensive only: the metadata op echoes its own input. The binding is the route (the project, the secret and
		// the name are the file step's path parameters).
		if up.ProjectID != in.Project || up.Secret != in.Secret || up.Filename != in.Filename {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "project"}
		}
		meta := kit.FileMeta{Name: in.Filename, Size: -1, Type: up.Type,
			Item: &kit.FileItem{Type: ItemTypeProject, ID: strconv.FormatInt(in.Project, 10)}}
		req := ctx.Request("GET", "/projects/{project}/uploads/{secret}/{filename}", in.path(in.Secret, in.Filename))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}

// --- repository files ---

// FileRef names a repository file at a ref.
type FileRef struct {
	ProjectRef
	Path string `json:"path" kelso:"summary" doc:"The file's path in the repository, relative to its root (docs/guide.md)." jsonschema:"minLength=1,maxLength=1024"`
	Ref  string `json:"ref,omitempty" kelso:"summary" doc:"A branch or tag name of the project (not a commit sha); the project's default branch when absent." jsonschema:"maxLength=255,pattern=^[^\\s\\x00-\\x1f\\x7f~^:?*\\[\\\\]+$"`
}

// RepoFile is a repository file as the tree lists it.
type RepoFile struct {
	ProjectID int64  `json:"project_id"`
	Path      string `json:"path"`
	Name      string `json:"name"`
	Ref       string `json:"ref,omitempty"`
	// Commit is the commit the ref named when the lookup ran ("" for the default branch, which the tree resolves).
	Commit string `json:"commit,omitempty"`
	BlobID string `json:"blob_id" doc:"Names this version of the file to gitlab.file.download, which reads it itself. It is sealed: not GitLab's blob id, and another value on every read. To see whether the file changed, compare commit (given when ref is)."`
	Mode   string `json:"mode,omitempty"`
}

// glTreeEntry is one entry of GitLab's tree listing.
type glTreeEntry struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"` // blob, tree or commit (a submodule)
	Path string `json:"path"`
	Mode string `json:"mode"`
}

// errNoFile is the answer for a path that is no file at the ref (missing, a directory or a submodule).
var errNoFile = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "file not found at that ref"}

// splitPath checks a repository path and splits it into its directory ("" for the root) and name. A path is
// relative, its segments non-empty and not "." or "..", without control characters; nothing is rewritten.
func splitPath(p string) (dir, name string, ok bool) {
	if p == "" || len(p) > 1024 || !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) {
		return "", "", false
	}
	segs := strings.Split(p, "/")
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return "", "", false
		}
	}
	return strings.Join(segs[:len(segs)-1], "/"), segs[len(segs)-1], true
}

// FileGetIn names a repository file.
type FileGetIn struct {
	FileRef
}

// FileGet finds a repository file's blob at a ref: it resolves the ref to a commit through the project's own branches
// and tags, lists the file's directory at that commit (the tree API, up to 500 entries in 5 pages) and returns the
// entry with the file's name. A missing path, a directory, a symbolic link or a submodule is not_found; a commit sha
// as the ref is invalid_input.
var FileGet = kit.Op[FileGetIn, RepoFile]{
	ID: "gitlab.file.get", Version: 1, Title: "Get a repository file", Summary: "Read file {path} of project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in FileGetIn) (RepoFile, error) {
		dir, name, ok := splitPath(in.Path)
		if !ok {
			return RepoFile{}, &kit.CallError{Code: problem.InvalidInput, Reason: "path is a relative path of non-empty segments"}
		}
		commit, err := resolveRef(ctx, in.ProjectRef, in.Ref)
		if err != nil {
			return RepoFile{}, err
		}
		page := "1"
		for range maxTreePages {
			req := ctx.Request("GET", "/projects/{project}/repository/tree", in.path(),
				kit.QueryIf("path", dir), kit.QueryIf("ref", commit), kit.Query("per_page", "100"), kit.Query("page", page))
			entries, next, err := list[glTreeEntry](ctx, req)
			if err != nil {
				return RepoFile{}, err
			}
			for _, e := range entries {
				if e.Name != name || e.Path != in.Path {
					continue
				}
				if e.Type != "blob" || (e.Mode != "100644" && e.Mode != "100755") || !blobID(e.ID) {
					return RepoFile{}, errNoFile
				}
				// The blob id is a digest of the file as GitLab holds it; a digest kelso gives is of what it delivered.
				id, err := kit.SealValue(ctx, e.ID, blobKind, strconv.FormatInt(in.Project, 10), e.Path)
				if err != nil {
					return RepoFile{}, err
				}
				return RepoFile{ProjectID: in.Project, Path: e.Path, Name: e.Name, Ref: in.Ref, Commit: commit, BlobID: id,
					Mode: e.Mode}, nil
			}
			if next == "" {
				return RepoFile{}, errNoFile
			}
			page = next
		}
		return RepoFile{}, &kit.CallError{Code: problem.InvalidInput,
			Reason: "the file's directory has more entries than the lookup reads (500)"}
	},
}

// glRef is a branch or a tag as GitLab lists them.
type glRef struct {
	Name   string `json:"name"`
	Commit struct {
		ID string `json:"id"`
	} `json:"commit"`
}

// errShaRef refuses a commit sha as a ref (the file's comment, Refs).
var errShaRef = &kit.CallError{Code: problem.InvalidInput,
	Reason: "ref must be a branch or tag name of the project, not a commit sha"}

// resolveRef resolves a branch or tag name to its commit through the project's own refs ("" stays "": the tree
// lists the default branch). A name that is neither is not_found, or invalid_input when it looks like a commit sha.
func resolveRef(ctx kit.Ctx, p ProjectRef, ref string) (string, error) {
	if ref == "" {
		return "", nil
	}
	if blobID(ref) {
		return "", errShaRef
	}
	for _, route := range []string{"/projects/{project}/repository/branches", "/projects/{project}/repository/tags"} {
		req := ctx.Request("GET", route, p.path(),
			kit.Query("search", "^"+ref+"$"), kit.Query("per_page", "100"))
		refs, _, err := list[glRef](ctx, req)
		if err != nil {
			return "", err
		}
		for _, r := range refs {
			if r.Name == ref && blobID(r.Commit.ID) {
				return r.Commit.ID, nil
			}
		}
	}
	if len(ref) >= 4 && strings.Trim(ref, "0123456789abcdefABCDEF") == "" {
		return "", errShaRef
	}
	return "", &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "no branch or tag of that name"}
}

// blobID reports whether s is a git object id: 40 (SHA-1) or 64 (SHA-256) lower-case hex digits.
func blobID(s string) bool {
	return (len(s) == 40 || len(s) == 64) && strings.Trim(s, "0123456789abcdef") == ""
}

// FileDownloadIn names a repository file to download.
type FileDownloadIn struct {
	FileRef
	kit.DeliverField
}

// FileDownload downloads a repository file: the metadata step finds its blob id (gitlab.file.get as a declared op
// read), and the file step fetches that blob of the same project, so the bytes are the ones the decision saw.
var FileDownload = kit.Op[FileDownloadIn, kit.FileResult]{
	ID: "gitlab.file.download", Version: 1, Title: "Download a repository file",
	Summary: "Download file {path} of project {project}",
	Targets: projectTargets,
	Run: func(ctx kit.Ctx, in FileDownloadIn) (kit.FileResult, error) {
		var f RepoFile
		if err := kit.ReadOp(ctx, FileGet.ID, FileGetIn{FileRef: in.FileRef}, &f); err != nil {
			return kit.FileResult{}, err
		}
		// Defensive only: the metadata op echoes the project and path of its input. The binding is the route (the blob
		// is fetched under the project).
		blob, ok, err := kit.OpenValue(ctx, f.BlobID, blobKind, strconv.FormatInt(in.Project, 10), in.Path)
		if err != nil {
			return kit.FileResult{}, err
		}
		if f.ProjectID != in.Project || f.Path != in.Path || !ok || !blobID(blob) {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "project"}
		}
		meta := kit.FileMeta{Name: f.Name, Size: -1, Version: blob,
			Item: &kit.FileItem{Type: ItemTypeProject, ID: strconv.FormatInt(in.Project, 10)}}
		req := ctx.Request("GET", "/projects/{project}/repository/blobs/{sha}/raw", in.path(blob))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}
