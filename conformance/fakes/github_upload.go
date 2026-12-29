package fakes

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// GitHub uploads (docs/design/25-files.md, Per connector).
//
//   - POST /repos/:owner/:repo/releases/:id/assets?name=&label= on the upload host (HostGitHubUploads) takes the
//     raw body with the token, as GitHub does, and answers the new asset (201). A second asset of the same name in
//     the release is 422, an unknown release 404; the body is read whole and checked against its Content-Length, so
//     a cut upload creates nothing.
//   - PUT /repos/:owner/:repo/contents/:path on the API takes {message, content (base64), branch?, sha?} and
//     commits the file: a new file without sha, a replaced file with the sha of its current blob (409 on a stale
//     one, 422 on a missing one), as GitHub does.
//
// Releases: GitHubRelease is widgets' release 1.0.

// HostGitHubUploads is GitHub's upload host.
const HostGitHubUploads = "uploads.github.com"

// GitHubRelease is the id of widgets' release 1.0.
const GitHubRelease = 6600001

func init() { Hosts = append(Hosts, HostGitHubUploads) }

// GitHubUploadedAsset returns the bytes of a release asset by release and name (tests of uploads).
func (g *GitHub) GitHubUploadedAsset(name string) (GHAsset, bool) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.assets {
		if a.Name == name && a.release == GitHubRelease {
			return *a, true
		}
	}
	return GHAsset{}, false
}

// GitHubRepoFile returns a repository file's content at a ref (tests of uploads).
func (g *GitHub) GitHubRepoFile(owner, repo, ref, path string) ([]byte, bool) {
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	fl, ok := f.refs[owner+"/"+repo][ref][path]
	return fl.data, ok
}

func (g *GitHub) uploadsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /repos/{owner}/{repo}/releases/{id}/assets", g.auth(g.repo(g.uploadAsset)))
	mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { ghError(w, http.StatusNotFound, "Not Found") })
	return mux
}

// readUploadBody reads a request body whole, checked against its Content-Length.
func readUploadBody(r *http.Request) ([]byte, bool) {
	if r.ContentLength < 0 || r.ContentLength > maxUploadBody {
		return nil, false
	}
	b, err := io.ReadAll(http.MaxBytesReader(nil, r.Body, maxUploadBody))
	return b, err == nil && int64(len(b)) == r.ContentLength
}

func (g *GitHub) uploadAsset(c *ghCall) {
	if !c.needScope("repo") {
		return
	}
	id, err := strconv.ParseInt(c.r.PathValue("id"), 10, 64)
	if err != nil || id != GitHubRelease || c.repo.repo.FullName != GitHubOrg+"/"+GitHubRepo {
		ghError(c.w, http.StatusNotFound, "Not Found")
		return
	}
	name := c.r.URL.Query().Get("name")
	if name == "" {
		ghError(c.w, http.StatusUnprocessableEntity, "name is required")
		return
	}
	data, ok := readUploadBody(c.r)
	if !ok {
		ghError(c.w, http.StatusBadRequest, "Bad Content-Length")
		return
	}
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.assets {
		if a.release == id && a.Name == name {
			writeJSON(c.w, http.StatusUnprocessableEntity, map[string]any{"message": "Validation Failed",
				"errors": []map[string]string{{"resource": "ReleaseAsset", "code": "already_exists", "field": "name"}}})
			return
		}
	}
	a := &GHAsset{ID: g.id(), Repo: c.repo.repo.FullName, Name: name, Label: c.r.URL.Query().Get("label"),
		ContentType: c.r.Header.Get("Content-Type"), State: "uploaded", Uploader: c.user.Login,
		Host: HostGitHubReleaseAssets, Data: data, release: id}
	f.assets[a.ID] = a
	out := map[string]any{"id": a.ID, "name": a.Name, "label": a.Label, "content_type": a.ContentType,
		"size": len(data), "state": a.State, "uploader": map[string]any{"login": a.Uploader},
		"created_at": "2026-12-10T00:00:00Z", "updated_at": "2026-12-10T00:00:00Z"}
	writeJSON(c.w, http.StatusCreated, out)
}

func (g *GitHub) putContents(c *ghCall) {
	if !c.needScope("repo") {
		return
	}
	body, ok := readUploadBody(c.r)
	if !ok {
		ghError(c.w, http.StatusBadRequest, "Bad Content-Length")
		return
	}
	var in struct {
		Message string  `json:"message"`
		Content *string `json:"content"`
		Branch  string  `json:"branch"`
		SHA     string  `json:"sha"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.Message == "" || in.Content == nil {
		ghError(c.w, http.StatusUnprocessableEntity, "Invalid request.")
		return
	}
	data, err := base64.StdEncoding.DecodeString(*in.Content)
	if err != nil {
		ghError(c.w, http.StatusUnprocessableEntity, "content is not valid Base64")
		return
	}
	path := c.r.PathValue("path")
	ref := in.Branch
	if ref == "" {
		ref = c.repo.repo.DefaultBranch
	}
	repo := c.repo.repo.FullName
	f := g.files()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.refs[repo] != nil && f.refs[repo][ref] == nil && ref != c.repo.repo.DefaultBranch {
		ghError(c.w, http.StatusNotFound, "Branch "+ref+" not found")
		return
	}
	old, exists := f.refs[repo][ref][path]
	switch {
	case exists && in.SHA == "":
		ghError(c.w, http.StatusUnprocessableEntity, `Invalid request. "sha" wasn't supplied.`)
		return
	case exists && in.SHA != GitBlobID(old.data), !exists && in.SHA != "":
		ghError(c.w, http.StatusConflict, path+" does not match "+in.SHA)
		return
	}
	f.put(repo, ref, path, data, "100644")
	sha := GitBlobID(data)
	commit, _ := f.commit(repo, ref)
	status := http.StatusCreated
	if exists {
		status = http.StatusOK
	}
	writeJSON(c.w, status, map[string]any{
		"content": map[string]any{"name": path[strings.LastIndex(path, "/")+1:], "path": path, "sha": sha, "size": len(data)},
		"commit": map[string]any{"sha": commit, "message": in.Message,
			"html_url": "https://github.com/" + repo + "/commit/" + commit},
	})
}
