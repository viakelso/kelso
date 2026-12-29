package fakes

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/clock"
)

// GitHub files (docs/design/25-files.md, Per connector): release assets and repository files.
//
//   - GET /repos/:owner/:repo/releases/assets/:id answers the asset's JSON, or with Accept: application/octet-stream
//     302 to a short-lived signed URL on its asset host (HostGitHubReleaseAssets, or HostGitHubObjects for an older
//     asset), as GitHub does; an asset of another repository is 404. The asset hosts refuse a request that carries
//     an Authorization header (401), so a broker that kept the API credential on the redirect fails there.
//   - GET /repos/:owner/:repo/commits?sha=&per_page= lists commits from a ref (a branch with slashes, or a commit
//     sha), newest first; each carries its tree's sha. An unknown ref is 404.
//   - GET /repos/:owner/:repo/git/matching-refs/{heads|tags}/:prefix lists the repository's own refs whose name
//     starts with refs/<ns>/<prefix>; GET .../git/tags/:sha answers an annotated tag; GET .../git/commits/:sha a
//     commit with its tree.
//   - As on GitHub, a commit, tree or blob sha resolves across the repository's fork network: GitHubForkRepo (a
//     private fork the fixture user can't open) shares widgets' object store, so its commit GitHubForkCommit lists
//     through widgets' commits?sha=, git/commits and trees. That is why the connector resolves only branch and tag
//     names.
//   - GET /repos/:owner/:repo/git/trees/:sha answers one tree (not recursive): entries with path (the name), mode,
//     type and sha, and size for blobs.
//   - GET /repos/:owner/:repo/git/blobs/:sha answers a blob as JSON (base64) or, with
//     Accept: application/vnd.github.raw+json, its bytes. A blob stays reachable after a later push replaces the
//     file, as in git.
//
// Object ids are git's (GitBlobID for blobs); trees and commits get fake but stable ids. Fixtures: GitHubRepo has
// README.md, docs/guide.md, docs/img/logo.png, a symbolic link docs/latest.md, a file six directories deep and one
// seven deep on main, and docs/guide.md differs on release/1.0; GitHubPublicRepo has README.md. Assets: see the
// GitHubAsset* constants.

// GitHub's release asset hosts.
const (
	HostGitHubReleaseAssets = "release-assets.githubusercontent.com"
	HostGitHubObjects       = "objects.githubusercontent.com"
)

func init() { Hosts = append(Hosts, HostGitHubReleaseAssets, HostGitHubObjects) }

// GitHub file fixtures.
const (
	GitHubForkRepo        = "widgets-fork" // a fork in widgets' network: shares its object store
	GitHubForkBranch      = "fork-only"
	GitHubAnnotatedTag    = "v1.0" // annotated, on release/1.0
	GitHubLightweightTag  = "v0.9" // lightweight, on main
	GitHubForkSecretGuide = "# Guide (fork only)\n"

	GitHubReleaseBranch = "release/1.0"
	GitHubDeepFile      = "a/b/c/d/e/f/deep.txt"   // six directories: the deepest path the lookup reads
	GitHubTooDeepFile   = "a/b/c/d/e/f/g/deep.txt" // seven

	GitHubAssetTarball = 8800001 // widgets: widgets-1.0.tar.gz on HostGitHubReleaseAssets, by GitHubLogin
	GitHubAssetNotes   = 8800002 // widgets: NOTES.txt on HostGitHubObjects (an asset from before GitHub's move)
	GitHubAssetPending = 8800003 // widgets: an upload in progress (state open)
	GitHubAssetSite    = 8800010 // site: site.zip, another repository's asset
)

// GitHub file fixture contents.
var (
	GitHubGuide        = []byte("# Guide\n\nRun the tests before you push.\n")
	GitHubReleaseGuide = []byte("# Guide (1.0)\n")
	GitHubTarball      = append([]byte("\x1f\x8b\x08\x00"), []byte("fake tarball of widgets 1.0")...)
)

// GHAsset is a release asset.
type GHAsset struct {
	ID          int64
	Repo        string // owner/name
	Name        string
	Label       string
	ContentType string
	State       string
	Uploader    string // a login
	Host        string
	Data        []byte
	release     int64 // the release an upload added it to (github_upload.go)
}

// ghFiles is the repositories' files and assets, with its own lock: the asset hosts serve without the API's.
type ghFiles struct {
	mu     sync.Mutex
	clock  *clock.Fake
	key    []byte
	refs   map[string]map[string]map[string]ghFile // repo → ref → path → file
	blobs  map[string]map[string][]byte            // repo → blob sha → content (every blob ever put)
	assets map[int64]*GHAsset
	tags   map[string]map[string]ghTag // repo → tag name → tag
}

type ghTag struct {
	ref       string // the branch whose head it names
	annotated bool
}

// network returns the repositories whose objects repo's API resolves (its fork network).
func network(repo string) []string {
	widgets, fork := GitHubOrg+"/"+GitHubRepo, GitHubOrg+"/"+GitHubForkRepo
	if repo == widgets || repo == fork {
		return []string{widgets, fork}
	}
	return []string{repo}
}

// commit returns a ref's commit sha and root tree.
func (f *ghFiles) commit(repo, ref string) (sha, root string) {
	_, root = f.trees(repo, ref)
	return objectID("commit", repo, ref, root), root
}

// findCommit finds a commit by sha in repo's network.
func (f *ghFiles) findCommit(repo, sha string) (string, string, bool) {
	for _, r := range network(repo) {
		for ref := range f.refs[r] {
			if c, root := f.commit(r, ref); c == sha {
				return c, root, true
			}
		}
	}
	return "", "", false
}

// GitHubCommit returns the fake's commit sha of a repository's ref (the head; one commit per ref).
func (g *GitHub) GitHubCommit(owner, repo, ref string) string {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	c, _ := f.commit(owner+"/"+repo, ref)
	return c
}

type ghFile struct {
	data []byte
	mode string
}

type ghFileState struct {
	once sync.Once
	f    *ghFiles
}

// files returns the file state, created with the fixtures on first use.
func (g *GitHub) files() *ghFiles {
	g.fileState.once.Do(func() {
		f := &ghFiles{key: []byte(canary.New("github-asset-sign")), refs: map[string]map[string]map[string]ghFile{},
			blobs: map[string]map[string][]byte{}, assets: map[int64]*GHAsset{}, clock: clock.NewFake(ScriptEpoch)}
		widgets := GitHubOrg + "/" + GitHubRepo
		site := GitHubOrg + "/" + GitHubPublicRepo
		for p, d := range map[string]string{
			"README.md": "# Widgets\n", "docs/guide.md": string(GitHubGuide), "docs/img/logo.png": "\x89PNG\r\n\x1a\n\x00\x00",
			GitHubDeepFile: "deep\n", GitHubTooDeepFile: "too deep\n",
		} {
			f.put(widgets, "main", p, []byte(d), "100644")
		}
		f.put(widgets, "main", "docs/latest.md", []byte("guide.md"), "120000")
		f.put(widgets, GitHubReleaseBranch, "README.md", []byte("# Widgets\n"), "100644")
		f.put(widgets, GitHubReleaseBranch, "docs/guide.md", GitHubReleaseGuide, "100644")
		f.put(site, "main", "README.md", []byte("# Site\n"), "100644")
		fork := GitHubOrg + "/" + GitHubForkRepo
		f.put(fork, GitHubForkBranch, "docs/guide.md", []byte(GitHubForkSecretGuide), "100644")
		f.tags = map[string]map[string]ghTag{widgets: {
			GitHubAnnotatedTag: {ref: GitHubReleaseBranch, annotated: true}, GitHubLightweightTag: {ref: "main"},
		}}
		for _, a := range []GHAsset{
			{ID: GitHubAssetTarball, Repo: widgets, Name: "widgets-1.0.tar.gz", ContentType: "application/gzip", State: "uploaded",
				Uploader: GitHubLogin, Host: HostGitHubReleaseAssets, Data: GitHubTarball},
			{ID: GitHubAssetNotes, Repo: widgets, Name: "NOTES.txt", Label: "Release notes", ContentType: "text/plain", State: "uploaded",
				Uploader: GitHubLogin, Host: HostGitHubObjects, Data: []byte("Widgets 1.0: first release.\n")},
			{ID: GitHubAssetPending, Repo: widgets, Name: "widgets-1.0.zip", ContentType: "application/zip", State: "open",
				Uploader: GitHubLogin, Host: HostGitHubReleaseAssets},
			{ID: GitHubAssetSite, Repo: site, Name: "site.zip", ContentType: "application/zip", State: "uploaded",
				Uploader: GitHubOtherLogin, Host: HostGitHubReleaseAssets, Data: []byte("PK\x03\x04site")},
		} {
			f.assets[a.ID] = &a
		}
		g.fileState.f = f
	})
	return g.fileState.f
}

func (f *ghFiles) put(repo, ref, path string, data []byte, mode string) {
	if f.refs[repo] == nil {
		f.refs[repo] = map[string]map[string]ghFile{}
		f.blobs[repo] = map[string][]byte{}
	}
	if f.refs[repo][ref] == nil {
		f.refs[repo][ref] = map[string]ghFile{}
	}
	f.refs[repo][ref][path] = ghFile{data: data, mode: mode}
	f.blobs[repo][GitBlobID(data)] = data
}

// PutRepoFile sets a repository file's content at a ref (a push).
func (g *GitHub) PutRepoFile(owner, repo, ref, path string, data []byte) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.put(owner+"/"+repo, ref, path, data, "100644")
}

// AddAsset adds a release asset (ID, Repo and Host required).
func (g *GitHub) AddAsset(a GHAsset) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	f.assets[a.ID] = &a
}

// ghTreeOut is a tree entry as GitHub answers it.
type ghTreeOut struct {
	Path string `json:"path"`
	Mode string `json:"mode"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size *int   `json:"size,omitempty"`
	URL  string `json:"url"`
}

// objectID is a stable fake git id for a tree or a commit.
func objectID(parts ...string) string {
	return GitBlobID([]byte(strings.Join(parts, "\x00")))
}

// trees builds a ref's trees: tree sha → entries, and the root's sha.
func (f *ghFiles) trees(repo, ref string) (map[string][]ghTreeOut, string) {
	files := f.refs[repo][ref]
	out := map[string][]ghTreeOut{}
	var build func(dir string) string
	build = func(dir string) string {
		prefix := ""
		if dir != "" {
			prefix = dir + "/"
		}
		seen := map[string]bool{}
		var entries []ghTreeOut
		paths := make([]string, 0, len(files))
		for p := range files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, p := range paths {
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
				entries = append(entries, ghTreeOut{Path: name, Mode: "040000", Type: "tree", SHA: build(prefix + name)})
				continue
			}
			fl := files[p]
			n := len(fl.data)
			entries = append(entries, ghTreeOut{Path: name, Mode: fl.mode, Type: "blob", SHA: GitBlobID(fl.data), Size: &n})
		}
		parts := []string{"tree"}
		for _, e := range entries {
			parts = append(parts, e.Mode, e.Path, e.SHA)
		}
		sha := objectID(parts...)
		for i := range entries {
			kind := "blobs"
			if entries[i].Type == "tree" {
				kind = "trees"
			}
			entries[i].URL = "https://" + HostGitHubAPI + "/repos/" + repo + "/git/" + kind + "/" + entries[i].SHA
		}
		out[sha] = entries
		return sha
	}
	return out, build("")
}

// fileRoutes registers the file routes (handler).
func (g *GitHub) fileRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /repos/{owner}/{repo}/commits", g.auth(g.repo(g.listCommits)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/git/trees/{sha}", g.auth(g.repo(g.getTree)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/git/matching-refs/{ns}/{prefix...}", g.auth(g.repo(g.matchingRefs)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/git/tags/{sha}", g.auth(g.repo(g.getGitTag)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/git/commits/{sha}", g.auth(g.repo(g.getGitCommit)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/git/blobs/{sha}", g.auth(g.repo(g.getBlob)))
	mux.HandleFunc("GET /repos/{owner}/{repo}/releases/assets/{id}", g.auth(g.repo(g.getAsset)))
	mux.HandleFunc("PUT /repos/{owner}/{repo}/contents/{path...}", g.auth(g.repo(g.putContents))) // github_upload.go
}

func (g *GitHub) listCommits(c *ghCall) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	repo := c.repo.repo.FullName
	ref := c.r.URL.Query().Get("sha")
	if ref == "" {
		ref = c.repo.repo.DefaultBranch
	}
	var sha, root string
	if f.refs[repo][ref] != nil {
		sha, root = f.commit(repo, ref)
	} else if s, r, ok := f.findCommit(repo, ref); ok { // a commit sha, anywhere in the fork network
		sha, root = s, r
	} else {
		ghError(c.w, http.StatusNotFound, "No commit found for SHA: "+ref)
		return
	}
	writeJSON(c.w, http.StatusOK, []map[string]any{{
		"sha": sha, "url": "https://" + HostGitHubAPI + "/repos/" + repo + "/commits/" + sha,
		"commit": map[string]any{"message": "Update files", "tree": map[string]any{"sha": root,
			"url": "https://" + HostGitHubAPI + "/repos/" + repo + "/git/trees/" + root}},
	}})
}

func (g *GitHub) getTree(c *ghCall) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	repo, sha := c.repo.repo.FullName, c.r.PathValue("sha")
	for _, r := range network(repo) {
		for ref := range f.refs[r] {
			if trees, _ := f.trees(r, ref); trees[sha] != nil {
				writeJSON(c.w, http.StatusOK, map[string]any{"sha": sha, "tree": trees[sha], "truncated": false,
					"url": "https://" + HostGitHubAPI + "/repos/" + repo + "/git/trees/" + sha})
				return
			}
		}
	}
	ghError(c.w, http.StatusNotFound, "Not Found")
}

func (g *GitHub) matchingRefs(c *ghCall) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	repo, ns := c.repo.repo.FullName, c.r.PathValue("ns")
	prefix := "refs/" + ns + "/" + c.r.PathValue("prefix")
	type obj struct {
		Type string `json:"type"`
		SHA  string `json:"sha"`
	}
	out := []map[string]any{}
	add := func(name string, o obj) {
		if strings.HasPrefix(name, prefix) {
			out = append(out, map[string]any{"ref": name, "url": "https://" + HostGitHubAPI + "/repos/" + repo + "/git/" + name, "object": o})
		}
	}
	switch ns {
	case "heads":
		for ref := range f.refs[repo] {
			sha, _ := f.commit(repo, ref)
			add("refs/heads/"+ref, obj{"commit", sha})
		}
	case "tags":
		for name, t := range f.tags[repo] {
			if t.annotated {
				add("refs/tags/"+name, obj{"tag", objectID("tag", repo, name)})
				continue
			}
			sha, _ := f.commit(repo, t.ref)
			add("refs/tags/"+name, obj{"commit", sha})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i]["ref"].(string) < out[j]["ref"].(string) })
	writeJSON(c.w, http.StatusOK, out)
}

func (g *GitHub) getGitTag(c *ghCall) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	repo, sha := c.repo.repo.FullName, c.r.PathValue("sha")
	for name, t := range f.tags[repo] {
		if t.annotated && objectID("tag", repo, name) == sha {
			commit, _ := f.commit(repo, t.ref)
			writeJSON(c.w, http.StatusOK, map[string]any{"sha": sha, "tag": name, "message": "Release " + name,
				"object": map[string]any{"type": "commit", "sha": commit}})
			return
		}
	}
	ghError(c.w, http.StatusNotFound, "Not Found")
}

func (g *GitHub) getGitCommit(c *ghCall) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	sha, root, ok := f.findCommit(c.repo.repo.FullName, c.r.PathValue("sha"))
	if !ok {
		ghError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"sha": sha, "message": "Update files", "tree": map[string]any{"sha": root}})
}

func (g *GitHub) getBlob(c *ghCall) {
	f := g.files()
	f.mu.Lock()
	var data []byte
	ok := false
	for _, r := range network(c.repo.repo.FullName) {
		if d, found := f.blobs[r][c.r.PathValue("sha")]; found && !ok {
			data, ok = d, true
		}
	}
	f.mu.Unlock()
	if !ok {
		ghError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	if c.r.Header.Get("Accept") == "application/vnd.github.raw+json" {
		c.w.Header().Set("Content-Type", "application/vnd.github.raw+json; charset=utf-8")
		c.w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		c.w.WriteHeader(http.StatusOK)
		_, _ = c.w.Write(data)
		return
	}
	writeJSON(c.w, http.StatusOK, map[string]any{"sha": c.r.PathValue("sha"), "size": len(data), "encoding": "base64",
		"content": base64.StdEncoding.EncodeToString(data)})
}

func (g *GitHub) getAsset(c *ghCall) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	id, err := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
	a := f.assets[id]
	if err != nil || a == nil || a.Repo != c.repo.repo.FullName {
		ghError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	if c.r.Header.Get("Accept") == "application/octet-stream" {
		if a.State != "uploaded" {
			ghError(c.w, http.StatusNotFound, "Not Found")
			return
		}
		c.w.Header().Set("Location", f.signedURL(a, f.clock.Now().Add(5*time.Minute)))
		c.w.WriteHeader(http.StatusFound)
		return
	}
	uploader := g.users[a.Uploader]
	var label any
	if a.Label != "" {
		label = a.Label
	}
	writeJSON(c.w, http.StatusOK, map[string]any{
		"url": fmt.Sprintf("https://%s/repos/%s/releases/assets/%d", HostGitHubAPI, a.Repo, a.ID), "id": a.ID,
		"browser_download_url": fmt.Sprintf("https://github.com/%s/releases/download/v1.0/%s", a.Repo, url.PathEscape(a.Name)),
		"name":                 a.Name, "label": label, "state": a.State, "content_type": a.ContentType, "size": len(a.Data),
		"download_count": 3, "created_at": fixtureTime, "updated_at": fixtureTime,
		"uploader": map[string]any{"login": uploader.Login, "id": uploader.ID, "type": "User"},
	})
}

// signedURL is an asset host URL for an asset, valid until exp.
func (f *ghFiles) signedURL(a *GHAsset, exp time.Time) string {
	e := strconv.FormatInt(exp.Unix(), 10)
	q := url.Values{"sig": {f.sign(a.Host, a.ID, e)}, "exp": {e}, "response-content-disposition": {"attachment; filename=" + a.Name}}
	return "https://" + a.Host + "/assets/" + strconv.FormatInt(a.ID, 10) + "?" + q.Encode()
}

func (f *ghFiles) sign(host string, id int64, exp string) string {
	m := hmac.New(sha256.New, f.key)
	m.Write([]byte(host + "\x00" + strconv.FormatInt(id, 10) + "\x00" + exp))
	return SignedCanary + "-" + hex.EncodeToString(m.Sum(nil))
}

// assetHost serves one of GitHub's asset hosts with the env's clock: a signed, unexpired URL without credentials gets
// the bytes.
func (g *GitHub) assetHost(host string, clk *clock.Fake) http.Handler {
	f := g.files()
	f.mu.Lock()
	f.clock = clk
	f.mu.Unlock()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "" {
			http.Error(w, "Only one auth mechanism allowed", http.StatusUnauthorized)
			return
		}
		rest, ok := strings.CutPrefix(r.URL.Path, "/assets/")
		id, err := strconv.ParseInt(rest, 10, 64)
		q := r.URL.Query()
		f.mu.Lock()
		a := f.assets[id]
		var data []byte
		var typ, name string
		valid := ok && err == nil && a != nil && a.Host == host
		if valid {
			data, typ, name = slices.Clone(a.Data), a.ContentType, a.Name
			e, perr := strconv.ParseInt(q.Get("exp"), 10, 64)
			valid = perr == nil && f.clock.Now().Unix() <= e &&
				hmac.Equal([]byte(q.Get("sig")), []byte(f.sign(host, id, q.Get("exp"))))
		}
		f.mu.Unlock()
		if !valid {
			http.Error(w, "Signature expired or invalid", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", typ)
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.Header().Set("Content-Disposition", "attachment; filename="+name)
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(data)
		}
	})
}
