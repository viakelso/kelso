package github

// File downloads (docs/design/25-files.md, Per connector): release assets and repository files.
//
//	github.release.asset.get       a release asset's metadata (the asset download's metadata step)
//	github.release.asset.download  a release asset's bytes
//	github.file.get                a repository file's blob at a ref (the file download's metadata step)
//	github.file.download           a repository file, fetched by its blob sha
//
// Both downloads bind by route: every request names the repository (owner and name) in its path, and GitHub answers
// only for that repository's assets and blobs, so a rule on targets.repo holds for the file.
//
// Release assets. GET /repos/{owner}/{name}/releases/assets/{asset} with Accept: application/octet-stream answers
// the bytes or, usually, 302 to a short-lived signed URL on GitHub's release asset host
// (release-assets.githubusercontent.com; older assets objects.githubusercontent.com), which the broker follows once
// without the credential (files.hosts, cred: none; checked 2026-12, setup.yaml). The asset's size is exact.
//
// Repository files. The contents API takes the file path as several path segments, which routes can't carry
// ("{path+}" is allowed on file routes only), and the GraphQL object lookup is a read_post route, a new major with raw
// on. So the metadata step resolves the ref to a commit, takes its tree and walks the trees one directory at a time
// (GET /repos/{owner}/{name}/git/trees/{sha}), which gives the file's blob sha and its exact size; the file step
// fetches that blob raw (GET /repos/{owner}/{name}/git/blobs/{sha}, Accept: application/vnd.github.raw+json). A blob
// is addressed by its content, so the bytes are the ones the decision saw, and the blob sha is the fingerprint's
// version. Every request of the walk is a declared read and a run has at most maxReads (the gateway's
// MaxReadsPerRun): the path has at most maxDirs directories, fewer when the ref takes more reads to resolve.
//
// Refs. GitHub resolves a commit sha across a repository's whole fork network (one object store: forks, private
// forks, deleted forks), so a raw sha could name a commit the repository's own refs never had, and the file would be
// read and audited as this repository's. The ref is therefore a branch or tag name, resolved through the
// repository's own refs: GET /repos/{owner}/{name}/git/matching-refs/heads/{first} (then tags/{first}), where
// {first} is the name's first segment, so a name with slashes stays one path parameter, and the exact name is picked
// from the matches. An annotated tag is peeled (GET .../git/tags/{sha}); the commit's tree comes from
// GET .../git/commits/{sha}. A commit sha is refused with invalid_input. No ref means the default branch's head
// (GET .../commits?per_page=1, which reads the repository's own default branch).

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Item types of a downloaded file's item (kit.FileItem). Key is the repository ("owner/name", lower case), which the
// field maps' scope.repo points at.
const (
	ItemTypeReleaseAsset = "github.release.asset"
	ItemTypeRepo         = "github.repo"
)

// maxReads is the gateway's bound on the declared reads of a run (opruntime.MaxReadsPerRun); maxDirs bounds the
// directories of a file path: with the default branch (one read for its commit) and one tree read per level, a
// six-directory path takes all 8.
const (
	maxReads = 8
	maxDirs  = 6
)

// --- release assets ---

// AssetRef names a release asset of a repository. The asset id is a route parameter an approval binds, so it is a
// target too.
type AssetRef struct {
	RepoRef
	Asset string `json:"asset" kelso:"summary,target" doc:"The release asset's numeric id (the id of an entry of a release's assets)." jsonschema:"minLength=1,maxLength=16,pattern=^[1-9][0-9]*$"`
}

// ReleaseAsset is a release asset's metadata.
type ReleaseAsset struct {
	ID int64 `json:"id"`
	// Repo is "owner/name" in lower case: the repository the request named.
	Repo        string `json:"repo"`
	Name        string `json:"name"`
	Label       string `json:"label,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	// Size is the asset's size in bytes, as GitHub states it.
	Size int64 `json:"size"`
	// State is uploaded once the asset can be downloaded (open while an upload is in progress).
	State     string `json:"state"`
	Uploader  string `json:"uploader,omitempty"`
	CreatedAt string `json:"created_at,omitempty"`
	UpdatedAt string `json:"updated_at,omitempty"`
}

type ghAsset struct {
	ID          int64   `json:"id"`
	Name        string  `json:"name"`
	Label       *string `json:"label"`
	ContentType string  `json:"content_type"`
	Size        int64   `json:"size"`
	State       string  `json:"state"`
	Uploader    *ghUser `json:"uploader"`
	CreatedAt   string  `json:"created_at"`
	UpdatedAt   string  `json:"updated_at"`
}

// CanonicalAssetID canonicalises a release asset id: decimal digits without a leading zero, at most 2^53.
func CanonicalAssetID(ctx kit.Ctx, v string) (string, error) { return CanonicalRepoID(ctx, v) }

var assetTargets = kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo, "asset": CanonicalAssetID}

// errBadAsset refuses an asset id that isn't one.
var errBadAsset = &kit.CallError{Code: problem.InvalidInput, Reason: "asset is a release asset's numeric id"}

// AssetGetIn names a release asset.
type AssetGetIn struct {
	AssetRef
}

// ReleaseAssetGet reads a release asset's metadata.
var ReleaseAssetGet = kit.Op[AssetGetIn, ReleaseAsset]{
	ID: "github.release.asset.get", Version: 1, Title: "Get a release asset",
	Summary: "Read release asset {asset} of {owner}/{name}",
	Targets: assetTargets, RuleFields: func(in AssetGetIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in AssetGetIn) (ReleaseAsset, error) {
		if _, err := CanonicalAssetID(ctx, in.Asset); err != nil {
			return ReleaseAsset{}, errBadAsset
		}
		var a ghAsset
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/releases/assets/{asset}", in.path(in.Asset)), &a); err != nil {
			return ReleaseAsset{}, err
		}
		out := ReleaseAsset{ID: a.ID, Repo: strings.ToLower(in.full()), Name: a.Name, ContentType: a.ContentType, Size: a.Size,
			State: a.State, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt}
		if a.Label != nil {
			out.Label = *a.Label
		}
		if a.Uploader != nil {
			out.Uploader = a.Uploader.Login
		}
		return out, nil
	},
}

// AssetDownloadIn names a release asset to download.
type AssetDownloadIn struct {
	AssetRef
	kit.DeliverField
}

// ReleaseAssetDownload downloads a release asset. Binding by route: the repository and the asset id are in the
// request, and GitHub serves only that repository's asset. An asset still being uploaded is not_found.
var ReleaseAssetDownload = kit.Op[AssetDownloadIn, kit.FileResult]{
	ID: "github.release.asset.download", Version: 1, Title: "Download a release asset",
	Summary: "Download release asset {asset} of {owner}/{name}",
	Targets: assetTargets, RuleFields: func(in AssetDownloadIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in AssetDownloadIn) (kit.FileResult, error) {
		var a ReleaseAsset
		if err := kit.ReadOp(ctx, ReleaseAssetGet.ID, AssetGetIn{AssetRef: in.AssetRef}, &a); err != nil {
			return kit.FileResult{}, err
		}
		if a.Repo != in.full() || a.ID <= 0 || strconv.FormatInt(a.ID, 10) != in.Asset {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "asset"}
		}
		if a.State != "uploaded" {
			return kit.FileResult{}, &kit.Error{Class: kit.ErrNotFound, Message: "the asset's upload isn't complete"}
		}
		size := a.Size
		if size < 0 {
			size = -1
		}
		// No version: an asset's bytes are immutable under its id (a replaced file is a new asset), so the exact size
		// and type are the fingerprint; updated_at moves on a rename or a label edit, which changes no byte.
		meta := kit.FileMeta{Name: a.Name, Size: size, Type: a.ContentType, Author: a.Uploader,
			Item: &kit.FileItem{Type: ItemTypeReleaseAsset, ID: in.Asset, Key: in.full()}}
		req := ctx.Request("GET", "/repos/{owner}/{name}/releases/assets/{asset}", in.path(in.Asset),
			kit.Header("Accept", "application/octet-stream"), kit.Header("X-GitHub-Api-Version", APIVersion))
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
	RepoRef
	Path string `json:"path" kelso:"summary" doc:"The file's path in the repository, relative to its root (docs/guide.md), at most 6 directories deep." jsonschema:"minLength=1,maxLength=1024"`
	Ref  string `json:"ref,omitempty" kelso:"summary" doc:"A branch or tag name of the repository (not a commit sha); the default branch when absent." jsonschema:"maxLength=255,pattern=^[^\\s\\x00-\\x1f\\x7f~^:?*\\[\\\\]+$"`
}

// RepoFile is a repository file at a ref; its size is exact.
type RepoFile struct {
	// Repo is "owner/name" in lower case: the repository the requests named.
	Repo   string `json:"repo"`
	Path   string `json:"path"`
	Name   string `json:"name"`
	Ref    string `json:"ref,omitempty"`
	Commit string `json:"commit"`
	SHA    string `json:"sha" doc:"Names this version of the file to github.file.put. It is sealed: not GitHub's blob sha, and another value on every read. To see whether the file changed, compare commit."`
	Size   int64  `json:"size"`
	Mode   string `json:"mode,omitempty"`
}

// ghMatchingRef is one entry of the matching-refs list; ghGitTag an annotated tag; ghGitCommit a commit object.
type ghMatchingRef struct {
	Ref    string `json:"ref"`
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

type ghGitTag struct {
	Object struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	} `json:"object"`
}

type ghGitCommit struct {
	SHA  string `json:"sha"`
	Tree struct {
		SHA string `json:"sha"`
	} `json:"tree"`
}

type ghCommitItem struct {
	SHA    string `json:"sha"`
	Commit struct {
		Tree struct {
			SHA string `json:"sha"`
		} `json:"tree"`
	} `json:"commit"`
}

type ghTree struct {
	SHA       string        `json:"sha"`
	Tree      []ghTreeEntry `json:"tree"`
	Truncated bool          `json:"truncated"`
}

type ghTreeEntry struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"` // blob, tree or commit (a submodule)
	SHA  string `json:"sha"`
	Size *int64 `json:"size"`
}

// errNoFile is the answer for a path that is no regular file at the ref (missing, a directory, a submodule or a
// symbolic link).
var errNoFile = &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "file not found at that ref"}

// splitPath checks a repository path and splits it into its segments. A path is relative, its segments non-empty and
// not "." or "..", without control characters, and at most maxDirs directories deep; nothing is rewritten.
func splitPath(p string) ([]string, bool) {
	if p == "" || len(p) > 1024 || !utf8.ValidString(p) || strings.ContainsFunc(p, unicode.IsControl) {
		return nil, false
	}
	segs := strings.Split(p, "/")
	if len(segs) > maxDirs+1 {
		return nil, false
	}
	for _, s := range segs {
		if s == "" || s == "." || s == ".." {
			return nil, false
		}
	}
	return segs, true
}

// objectID reports whether s is a git object id: 40 (SHA-1) or 64 (SHA-256) lower-case hex digits.
func objectID(s string) bool {
	return (len(s) == 40 || len(s) == 64) && strings.Trim(s, "0123456789abcdef") == ""
}

// FileGetIn names a repository file.
type FileGetIn struct {
	FileRef
}

// FileGet finds a repository file's blob at a ref: the ref's commit through the repository's own refs, then its tree
// one directory at a time. A missing path, a directory, a submodule or a symbolic link is not_found; a commit sha as
// the ref is invalid_input.
var FileGet = kit.Op[FileGetIn, RepoFile]{
	ID: "github.file.get", Version: 1, Title: "Get a file at a ref", Summary: "Read file {path} of {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in FileGetIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in FileGetIn) (RepoFile, error) {
		segs, ok := splitPath(in.Path)
		if !ok {
			return RepoFile{}, &kit.CallError{Code: problem.InvalidInput,
				Reason: "path is a relative path of non-empty segments, at most 6 directories deep"}
		}
		commit, tree, reads, err := resolveRef(ctx, in.RepoRef, in.Ref)
		if err != nil {
			return RepoFile{}, err
		}
		if reads+len(segs) > maxReads {
			return RepoFile{}, &kit.CallError{Code: problem.InvalidInput,
				Reason: "path is too deep for this ref: the lookup reads one directory at a time, 8 reads at most"}
		}
		for i, seg := range segs {
			var t ghTree
			if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/git/trees/{sha}", in.path(tree)), &t); err != nil {
				return RepoFile{}, err
			}
			e, found := findEntry(t.Tree, seg)
			if !found {
				if t.Truncated {
					return RepoFile{}, &kit.CallError{Code: problem.InvalidInput, Reason: "the file's directory is too large to list"}
				}
				return RepoFile{}, errNoFile
			}
			last := i == len(segs)-1
			switch {
			case !objectID(e.SHA):
				return RepoFile{}, errNoFile
			case !last && e.Type == "tree":
				tree = e.SHA
			case last && e.Type == "blob" && (e.Mode == "100644" || e.Mode == "100755") && e.Size != nil && *e.Size >= 0:
				sha, err := sealBlob(ctx, in.RepoRef, in.Path, e.SHA)
				if err != nil {
					return RepoFile{}, err
				}
				return RepoFile{Repo: in.full(), Path: in.Path, Name: seg, Ref: in.Ref, Commit: commit, SHA: sha,
					Size: *e.Size, Mode: e.Mode}, nil
			default:
				return RepoFile{}, errNoFile
			}
		}
		return RepoFile{}, errNoFile
	},
}

// blobSHA is the kind of value a sealed blob sha is.
const blobSHA = "github.blob.sha"

// sealBlob seals a blob sha for the caller, bound to the repository and path it was found at (kit.SealValue): it
// is a digest of the file as GitHub holds it, and a digest kelso gives is of what it delivered.
func sealBlob(ctx kit.Ctx, r RepoRef, path, sha string) (string, error) {
	return kit.SealValue(ctx, sha, blobSHA, strings.ToLower(r.full()), path)
}

// openBlob returns the blob sha sealBlob sealed for the same repository and path; ok is false for anything else.
func openBlob(ctx kit.Ctx, r RepoRef, path, sealed string) (sha string, ok bool, err error) {
	sha, ok, err = kit.OpenValue(ctx, sealed, blobSHA, strings.ToLower(r.full()), path)
	return sha, ok && objectID(sha), err
}

// errShaRef refuses a commit sha as a ref (the file's comment, Refs).
var errShaRef = &kit.CallError{Code: problem.InvalidInput,
	Reason: "ref must be a branch or tag name of the repository, not a commit sha"}

// resolveRef resolves a ref to a commit and its tree through the repository's own refs, and reports the reads it
// sent. "" is the default branch's head.
func resolveRef(ctx kit.Ctx, r RepoRef, ref string) (commit, tree string, reads int, err error) {
	if ref == "" {
		var commits []ghCommitItem
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/commits", r.path(), kit.Query("per_page", "1")), &commits); err != nil {
			return "", "", 1, err
		}
		if len(commits) == 0 || !objectID(commits[0].SHA) || !objectID(commits[0].Commit.Tree.SHA) {
			return "", "", 1, errNoFile
		}
		return commits[0].SHA, commits[0].Commit.Tree.SHA, 1, nil
	}
	if objectID(ref) {
		return "", "", 0, errShaRef
	}
	first, _, _ := strings.Cut(ref, "/")
	if !kit.PlainSegment(first) || strings.Contains(ref, "//") || strings.HasSuffix(ref, "/") {
		return "", "", 0, &kit.CallError{Code: problem.InvalidInput, Reason: "ref is not a branch or tag name"}
	}
	var obj struct{ typ, sha string }
	for _, route := range []string{"/repos/{owner}/{name}/git/matching-refs/heads/{prefix}", "/repos/{owner}/{name}/git/matching-refs/tags/{prefix}"} {
		var refs []ghMatchingRef
		reads++
		if err := do(ctx, request(ctx, "GET", route, r.path(first)), &refs); err != nil {
			return "", "", reads, err
		}
		want := "refs/heads/" + ref
		if strings.Contains(route, "/tags/") {
			want = "refs/tags/" + ref
		}
		for _, m := range refs {
			if m.Ref == want {
				obj.typ, obj.sha = m.Object.Type, m.Object.SHA
			}
		}
		if obj.sha != "" {
			break
		}
	}
	if obj.sha == "" {
		if len(ref) >= 4 && strings.Trim(ref, "0123456789abcdefABCDEF") == "" {
			return "", "", reads, errShaRef
		}
		return "", "", reads, &kit.Error{Class: kit.ErrNotFound, Status: 404, Message: "no branch or tag of that name"}
	}
	if obj.typ == "tag" && objectID(obj.sha) { // an annotated tag: peel it once
		var t ghGitTag
		reads++
		if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/git/tags/{sha}", r.path(obj.sha)), &t); err != nil {
			return "", "", reads, err
		}
		obj.typ, obj.sha = t.Object.Type, t.Object.SHA
	}
	if obj.typ != "commit" || !objectID(obj.sha) {
		return "", "", reads, errNoFile
	}
	var c ghGitCommit
	reads++
	if err := do(ctx, request(ctx, "GET", "/repos/{owner}/{name}/git/commits/{sha}", r.path(obj.sha)), &c); err != nil {
		return "", "", reads, err
	}
	if c.SHA != obj.sha || !objectID(c.Tree.SHA) {
		return "", "", reads, errNoFile
	}
	return c.SHA, c.Tree.SHA, reads, nil
}

// findEntry returns the tree entry named name (an entry's path in a non-recursive tree is its name).
func findEntry(entries []ghTreeEntry, name string) (ghTreeEntry, bool) {
	for _, e := range entries {
		if e.Path == name {
			return e, true
		}
	}
	return ghTreeEntry{}, false
}

// FileDownloadIn names a repository file to download.
type FileDownloadIn struct {
	FileRef
	kit.DeliverField
}

// FileDownload downloads a repository file: the metadata step finds its blob (github.file.get as a declared op
// read), and the file step fetches that blob of the same repository raw, so the bytes are the ones the decision saw.
var FileDownload = kit.Op[FileDownloadIn, kit.FileResult]{
	ID: "github.file.download", Version: 1, Title: "Download a repository file",
	Summary: "Download file {path} of {owner}/{name}",
	Targets: repoTargets, RuleFields: func(in FileDownloadIn) map[string][]string { return in.ruleFields() },
	Run: func(ctx kit.Ctx, in FileDownloadIn) (kit.FileResult, error) {
		var f RepoFile
		if err := kit.ReadOp(ctx, FileGet.ID, FileGetIn{FileRef: in.FileRef}, &f); err != nil {
			return kit.FileResult{}, err
		}
		// Defensive only: the metadata op echoes the repository and path of its input. The binding is the route (the
		// blob is fetched under the repository).
		sha, ok, err := openBlob(ctx, in.RepoRef, in.Path, f.SHA)
		if err != nil {
			return kit.FileResult{}, err
		}
		if f.Repo != in.full() || f.Path != in.Path || !ok || f.Size < 0 {
			return kit.FileResult{}, &kit.ErrNotInTarget{Field: "repo"}
		}
		meta := kit.FileMeta{Name: f.Name, Size: f.Size, Version: sha,
			Item: &kit.FileItem{Type: ItemTypeRepo, ID: in.full(), Key: in.full()}}
		req := ctx.Request("GET", "/repos/{owner}/{name}/git/blobs/{sha}", in.path(sha),
			kit.Header("Accept", "application/vnd.github.raw+json"), kit.Header("X-GitHub-Api-Version", APIVersion))
		d, err := kit.Download(ctx, req, meta)
		if err != nil {
			return kit.FileResult{}, err
		}
		return d.Result, nil
	},
}
