package fakes

import (
	"crypto/sha1" //nolint:gosec // git's object ids are SHA-1; the fake computes them as git does
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
)

// GitLab files (docs/design/25-files.md, Per connector): repository files and project uploads.
//
//   - GET /projects/:id/repository/tree?path=&ref=&per_page=&page= lists a directory's entries at a ref (blobs and
//     trees, sorted by name, 20 a page by default and 100 at most, X-Next-Page and Link for the next page); a path
//     that is no directory answers 404 "Tree Not Found", as GitLab does;
//   - GET /projects/:id/repository/blobs/:sha/raw answers a blob of the project's repository by its id (git's SHA-1
//     of the content), as text/plain for text and application/octet-stream otherwise; a blob stays reachable after
//     a later push replaces the file, as in git;
//   - GET and HEAD /projects/:id/uploads/:secret/:filename (GitLab 17.4) answer an upload of the project with its
//     declared type; an upload of another project is 404. An upload kept in object storage (GitLabStorageUploadSecret,
//     direct download) answers both with 302 to a signed URL on HostFilesStorage (Env.Files), as GitLab does;
//   - GET /projects/:id/repository/branches and .../tags list the project's refs, filtered by search (^ and $ anchor
//     it, as GitLab's search does); each carries its commit id;
//   - the tree takes a branch name or a commit id as ref. A project reads the objects of its fork network's pool
//     (GitLabProject is a fork of GitLabOtherProject here), so a commit id of GitLabOtherProject lists that commit's
//     tree under GitLabProject too, as a pooled fork does: the reason the connector resolves only branch and tag
//     names (GitLabPoolCommit).
//
// Fixtures: project GitLabProject has README.md, docs/guide.md, docs/img/logo.png and GitLabManyFiles files under
// many/ on main (docs/guide.md differs on the branch release/1.0), and the uploads GitLabUploadSecret
// (design.pdf), GitLabUploadTextSecret (notes.txt) and GitLabStorageUploadSecret (large.bin, in object storage), the
// tag v1.0 (release/1.0's commit) and a symbolic link docs/latest.md; GitLabOtherProject has GitLabOtherUploadSecret
// (secret.txt) and a repository of its own (docs/pool-only.md).

// GitLab file fixtures.
const (
	GitLabDefaultBranch = "main"
	GitLabReleaseBranch = "release/1.0"
	GitLabManyFiles     = 230 // files under many/: three pages of 100

	GitLabUploadSecret      = "0123456789abcdef0123456789abcdef"
	GitLabUploadName        = "design.pdf"
	GitLabUploadTextSecret  = "fedcba9876543210fedcba9876543210"
	GitLabUploadTextName    = "notes.txt"
	GitLabOtherUploadSecret = "00112233445566778899aabbccddeeff"
	GitLabOtherUploadName   = "secret.txt"

	GitLabStorageUploadSecret = "abcdefabcdefabcdefabcdefabcdef01"
	GitLabStorageUploadName   = "large.bin"
	GitLabReleaseTag          = "v1.0"
)

// GitLabStorageUploadData is the object-storage upload's content.
var GitLabStorageUploadData = []byte("bytes kept in object storage\n")

// GitLabCommit is the fake's commit id of a project's ref (stable: the fake has one commit per ref).
func GitLabCommit(project int64, ref string) string {
	return objectID("gitlab-commit", strconv.FormatInt(project, 10), ref)
}

// GitLabPoolCommit is a commit only GitLabOtherProject's refs reach, which GitLabProject's tree still lists (the
// shared object pool).
func GitLabPoolCommit() string { return GitLabCommit(GitLabOtherProject, GitLabDefaultBranch) }

// GitLab file fixture contents.
var (
	GitLabGuide        = []byte("# Guide\n\nRun make check before you push.\n")
	GitLabReleaseGuide = []byte("# Guide (1.0)\n")
	GitLabUploadData   = []byte("%PDF-1.7\n% design\n%%EOF\n")
)

type glUpload struct {
	typ     string
	data    []byte
	storage bool // kept in object storage: answered with a redirect
}

// glFileState is a GitLab fake's repositories and uploads (its files field), guarded by the fake's lock.
type glFileState struct {
	repos   map[int64]map[string]map[string][]byte // project → ref → path → content
	uploads map[int64]map[string]glUpload          // project → secret/filename → upload
	blobs   map[int64]map[string][]byte            // project → blob id → content, every blob ever put (git keeps them)
	links   map[string]bool                        // "project/ref/path" of symbolic links
	tags    map[int64]map[string]string            // project → tag → the ref it points at
	pool    map[int64][]int64                      // project → the projects whose objects it reads (its fork network)
	store   *FileHost                              // object storage for uploads (SetObjectStore)
}

// keepBlob records a blob of a project's repository.
func (fs *glFileState) keepBlob(project int64, data []byte) {
	if fs.blobs[project] == nil {
		fs.blobs[project] = map[string][]byte{}
	}
	fs.blobs[project][GitBlobID(data)] = data
}

func (g *GitLab) fileState() *glFileState {
	if g.files.repos == nil {
		g.files.repos = map[int64]map[string]map[string][]byte{}
		g.files.uploads = map[int64]map[string]glUpload{}
		g.files.blobs = map[int64]map[string][]byte{}
		main := map[string][]byte{
			"README.md":         []byte("# Widgets\n"),
			"docs/guide.md":     GitLabGuide,
			"docs/img/logo.png": append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 24)...),
			"docs/latest.md":    []byte("guide.md"), // a symbolic link (links)
		}
		for i := range GitLabManyFiles {
			main[fmt.Sprintf("many/f%03d.txt", i)] = []byte(strconv.Itoa(i) + "\n")
		}
		release := map[string][]byte{"README.md": main["README.md"], "docs/guide.md": GitLabReleaseGuide}
		g.files.repos[GitLabProject] = map[string]map[string][]byte{GitLabDefaultBranch: main, GitLabReleaseBranch: release}
		for _, files := range g.files.repos[GitLabProject] {
			for _, data := range files {
				g.files.keepBlob(GitLabProject, data)
			}
		}
		g.files.uploads[GitLabProject] = map[string]glUpload{
			GitLabUploadSecret + "/" + GitLabUploadName:               {typ: "application/pdf", data: GitLabUploadData},
			GitLabUploadTextSecret + "/" + GitLabUploadTextName:       {typ: "text/plain; charset=utf-8", data: []byte("Steps to reproduce: …\n")},
			GitLabStorageUploadSecret + "/" + GitLabStorageUploadName: {typ: "application/octet-stream", data: GitLabStorageUploadData, storage: true},
		}
		g.files.uploads[GitLabOtherProject] = map[string]glUpload{
			GitLabOtherUploadSecret + "/" + GitLabOtherUploadName: {typ: "text/plain", data: []byte("not for kelso-gl\n")},
		}
		g.files.links = map[string]bool{fmt.Sprintf("%d/%s/docs/latest.md", GitLabProject, GitLabDefaultBranch): true}
		g.files.tags = map[int64]map[string]string{GitLabProject: {GitLabReleaseTag: GitLabReleaseBranch}}
		g.files.pool = map[int64][]int64{GitLabProject: {GitLabOtherProject}}
		g.files.repos[GitLabOtherProject] = map[string]map[string][]byte{
			GitLabDefaultBranch: {"docs/guide.md": []byte("# Pool-only guide\n"), "docs/pool-only.md": []byte("pool only\n")},
		}
		for _, files := range g.files.repos[GitLabOtherProject] {
			for _, data := range files {
				g.files.keepBlob(GitLabOtherProject, data)
			}
		}
	}
	return &g.files
}

// GitBlobID is git's object id of a blob with content data.
func GitBlobID(data []byte) string {
	h := sha1.New() //nolint:gosec // git object ids
	fmt.Fprintf(h, "blob %d\x00", len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}

// PutRepoFile sets a repository file's content at a ref.
func (g *GitLab) PutRepoFile(project int64, ref, path string, data []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	fs := g.fileState()
	if fs.repos[project] == nil {
		fs.repos[project] = map[string]map[string][]byte{}
	}
	if fs.repos[project][ref] == nil {
		fs.repos[project][ref] = map[string][]byte{}
	}
	fs.repos[project][ref][path] = data
	fs.keepBlob(project, data)
}

// fileRoutes registers the file routes (handler).
// SetObjectStore sets the object storage that keeps the uploads marked storage (Env wires Env.Files).
func (g *GitLab) SetObjectStore(f *FileHost) {
	g.mu.Lock()
	defer g.mu.Unlock()
	fs := g.fileState()
	fs.store = f
	for project, ups := range fs.uploads {
		for key, up := range ups {
			if up.storage {
				secret, name, _ := strings.Cut(key, "/")
				f.Put(FileObject{ID: storageID(project, secret), Name: name, Type: up.typ, Data: up.data, Host: HostFilesStorage})
			}
		}
	}
}

// storageID is an object-storage upload's object id.
func storageID(project int64, secret string) string {
	return "gitlab-" + strconv.FormatInt(project, 10) + "-" + secret
}

func (g *GitLab) fileRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v4/projects/{project}/repository/tree", g.auth(g.project(g.tree)))
	mux.HandleFunc("GET /api/v4/projects/{project}/repository/branches", g.auth(g.project(g.refList(false))))
	mux.HandleFunc("GET /api/v4/projects/{project}/repository/tags", g.auth(g.project(g.refList(true))))
	mux.HandleFunc("GET /api/v4/projects/{project}/repository/blobs/{sha}/raw", g.auth(g.project(g.rawBlob)))
	mux.HandleFunc("GET /api/v4/projects/{project}/uploads/{secret}/{filename}", g.auth(g.project(g.upload)))
	g.uploadRoutes(mux) // gitlab_upload.go
}

type glTreeItem struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Path string `json:"path"`
	Mode string `json:"mode"`
}

func (g *GitLab) tree(c *glCall) {
	q := c.r.URL.Query()
	project, ref := g.treeRef(c.ps.project.ID, q.Get("ref"))
	files := g.fileState().repos[project][ref]
	dir := strings.Trim(q.Get("path"), "/")
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	seen := map[string]bool{}
	var items []glTreeItem
	for p, data := range files {
		rest, ok := strings.CutPrefix(p, prefix)
		if !ok {
			continue
		}
		name, _, isDir := strings.Cut(rest, "/")
		if seen[name] {
			continue
		}
		seen[name] = true
		if isDir {
			items = append(items, glTreeItem{ID: GitBlobID([]byte("tree:" + prefix + name)), Name: name, Type: "tree", Path: prefix + name, Mode: "040000"})
			continue
		}
		mode := "100644"
		if g.fileState().links[fmt.Sprintf("%d/%s/%s", project, ref, p)] {
			mode = "120000"
		}
		items = append(items, glTreeItem{ID: GitBlobID(data), Name: name, Type: "blob", Path: p, Mode: mode})
	}
	if files == nil || len(items) == 0 {
		glError(c.w, http.StatusNotFound, "404 Tree Not Found")
		return
	}
	slices.SortFunc(items, func(a, b glTreeItem) int { return strings.Compare(a.Name, b.Name) })
	per, err := strconv.Atoi(q.Get("per_page"))
	if err != nil || per < 1 {
		per = 20
	}
	per = min(per, 100)
	page, err := strconv.Atoi(q.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	start := min((page-1)*per, len(items))
	end := min(start+per, len(items))
	if end < len(items) {
		next := strconv.Itoa(page + 1)
		c.w.Header().Set("X-Next-Page", next)
		u := url.URL{Scheme: "https", Host: HostGitLab, Path: c.r.URL.Path}
		nq := c.r.URL.Query()
		nq.Set("page", next)
		u.RawQuery = nq.Encode()
		c.w.Header().Set("Link", "<"+u.String()+`>; rel="next"`)
	}
	writeJSON(c.w, http.StatusOK, items[start:end])
}

// treeRef resolves a tree's ref: a branch name of the project, or a commit id of the project or of a project in its
// pool ("" is the default branch).
func (g *GitLab) treeRef(project int64, ref string) (int64, string) {
	fs := g.fileState()
	if ref == "" {
		return project, GitLabDefaultBranch
	}
	if fs.repos[project][ref] != nil {
		return project, ref
	}
	for _, p := range append([]int64{project}, fs.pool[project]...) {
		for name := range fs.repos[p] {
			if GitLabCommit(p, name) == ref {
				return p, name
			}
		}
	}
	return project, ref
}

// refList lists a project's branches or tags, filtered by search (^ and $ anchor it).
func (g *GitLab) refList(tags bool) func(*glCall) {
	return func(c *glCall) {
		fs := g.fileState()
		project := c.ps.project.ID
		search := c.r.URL.Query().Get("search")
		prefix, suffix := strings.HasPrefix(search, "^"), strings.HasSuffix(search, "$")
		term := strings.TrimSuffix(strings.TrimPrefix(search, "^"), "$")
		match := func(name string) bool {
			switch {
			case prefix && suffix:
				return name == term
			case prefix:
				return strings.HasPrefix(name, term)
			case suffix:
				return strings.HasSuffix(name, term)
			}
			return strings.Contains(name, term)
		}
		targets := map[string]string{} // name → the branch whose commit it names
		if tags {
			for t, b := range fs.tags[project] {
				targets[t] = b
			}
		} else {
			for b := range fs.repos[project] {
				targets[b] = b
			}
		}
		names := make([]string, 0, len(targets))
		for n := range targets {
			if match(n) {
				names = append(names, n)
			}
		}
		slices.Sort(names)
		out := make([]map[string]any, 0, len(names))
		for _, n := range names {
			out = append(out, map[string]any{"name": n, "commit": map[string]any{"id": GitLabCommit(project, targets[n])}})
		}
		writeJSON(c.w, http.StatusOK, out)
	}
}

func (g *GitLab) rawBlob(c *glCall) {
	data, ok := g.fileState().blobs[c.ps.project.ID][c.r.PathValue("sha")]
	if !ok {
		glError(c.w, http.StatusNotFound, "404 Blob Not Found")
		return
	}
	typ := "text/plain; charset=utf-8"
	if dt := http.DetectContentType(data); dt == "application/octet-stream" || strings.HasPrefix(dt, "image/") {
		typ = "application/octet-stream"
	}
	c.w.Header().Set("Content-Type", typ)
	c.w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	c.w.WriteHeader(http.StatusOK)
	if c.r.Method == http.MethodGet {
		_, _ = c.w.Write(data)
	}
}

func (g *GitLab) upload(c *glCall) {
	up, ok := g.fileState().uploads[c.ps.project.ID][c.r.PathValue("secret")+"/"+c.r.PathValue("filename")]
	if !ok {
		glError(c.w, http.StatusNotFound, "404 Not found")
		return
	}
	if store := g.fileState().store; up.storage && store != nil {
		c.w.Header().Set("Location", store.SignedURL(storageID(c.ps.project.ID, c.r.PathValue("secret")), 5*time.Minute))
		c.w.WriteHeader(http.StatusFound)
		return
	}
	h := c.w.Header()
	h.Set("Content-Type", up.typ)
	h.Set("Content-Length", strconv.Itoa(len(up.data)))
	h.Set("Content-Disposition", "attachment; filename*=UTF-8''"+url.PathEscape(c.r.PathValue("filename")))
	c.w.WriteHeader(http.StatusOK)
	if c.r.Method == http.MethodGet {
		_, _ = c.w.Write(up.data)
	}
}
