package fakes

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// GitLab uploads (docs/design/25-files.md, Per connector).
//
//   - POST /projects/:id/uploads takes a multipart body whose part file is the upload (the body is read whole and
//     checked against its Content-Length, so a cut upload stores nothing) and answers {id, alt, url, full_path,
//     markdown} (201), as GitLab does; the upload is then served by GET /projects/:id/uploads/:secret/:filename.
//   - POST /projects/:id/repository/commits takes {branch, commit_message, start_branch?, actions: [{action,
//     file_path, content, encoding}]} and commits: create refuses an existing file and update a missing one (400),
//     start_branch creates branch from it (400 when branch exists), encoding base64 decodes content.

func (g *GitLab) uploadRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/v4/projects/{project}/uploads", g.auth(g.project(g.createUpload)))
	mux.HandleFunc("POST /api/v4/projects/{project}/repository/commits", g.auth(g.project(g.createCommit)))
}

// GitLabUploadByName returns an upload's bytes by its file name (tests of uploads).
func (g *GitLab) GitLabUploadByName(project int64, name string) ([]byte, string, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for key, up := range g.fileState().uploads[project] {
		if strings.HasSuffix(key, "/"+name) {
			return up.data, key, true
		}
	}
	return nil, "", false
}

// GitLabRepoFile returns a repository file's content at a ref (tests of uploads).
func (g *GitLab) GitLabRepoFile(project int64, ref, path string) ([]byte, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	b, ok := g.fileState().repos[project][ref][path]
	return b, ok
}

func (g *GitLab) createUpload(c *glCall) {
	if !c.writable() {
		return
	}
	body, ok := readUploadBody(c.r)
	if !ok {
		glError(c.w, http.StatusBadRequest, "400 Bad request - body")
		return
	}
	c.r.Body = io.NopCloser(bytes.NewReader(body))
	if err := c.r.ParseMultipartForm(1 << 20); err != nil {
		glError(c.w, http.StatusBadRequest, "400 Bad request - file is missing")
		return
	}
	defer func() { _ = c.r.MultipartForm.RemoveAll() }()
	files := c.r.MultipartForm.File["file"]
	if len(files) != 1 {
		glError(c.w, http.StatusBadRequest, "400 Bad request - file is missing")
		return
	}
	f, err := files[0].Open()
	if err != nil {
		glError(c.w, http.StatusBadRequest, "400 Bad request - file")
		return
	}
	data, err := io.ReadAll(f)
	_ = f.Close()
	if err != nil {
		glError(c.w, http.StatusBadRequest, "400 Bad request - file")
		return
	}
	name := files[0].Filename
	typ := files[0].Header.Get("Content-Type")
	fs := g.fileState()
	// GitLab's secret is random; the fake's is stable (golden files): the project, the count and the content.
	rb := sha256.Sum256([]byte(fmt.Sprintf("%d/%d/%s/", c.ps.project.ID, len(fs.uploads[c.ps.project.ID]), name) + string(data)))
	secret := hex.EncodeToString(rb[:16])
	if fs.uploads[c.ps.project.ID] == nil {
		fs.uploads[c.ps.project.ID] = map[string]glUpload{}
	}
	fs.uploads[c.ps.project.ID][secret+"/"+name] = glUpload{typ: typ, data: data}
	u := "/uploads/" + secret + "/" + url.PathEscape(name)
	md := "[" + name + "](" + u + ")"
	if strings.HasPrefix(typ, "image/") {
		md = "!" + md
	}
	writeJSON(c.w, http.StatusCreated, map[string]any{"id": len(fs.uploads[c.ps.project.ID]), "alt": name, "url": u,
		"full_path": "/-/project/" + c.r.PathValue("project") + u, "markdown": md})
}

func (g *GitLab) createCommit(c *glCall) {
	if !c.writable() {
		return
	}
	body, ok := readUploadBody(c.r)
	if !ok {
		glError(c.w, http.StatusBadRequest, "400 Bad request - body")
		return
	}
	var in struct {
		Branch      string `json:"branch"`
		Message     string `json:"commit_message"`
		StartBranch string `json:"start_branch"`
		Actions     []struct {
			Action   string `json:"action"`
			FilePath string `json:"file_path"`
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
		} `json:"actions"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || in.Branch == "" || in.Message == "" || len(in.Actions) == 0 {
		glError(c.w, http.StatusBadRequest, "400 Bad request - branch, commit_message, actions are missing")
		return
	}
	fs := g.fileState()
	pid := c.ps.project.ID
	refs := fs.repos[pid]
	files, exists := refs[in.Branch]
	switch {
	case in.StartBranch != "" && exists:
		glError(c.w, http.StatusBadRequest, "A branch called '"+in.Branch+"' already exists.")
		return
	case in.StartBranch != "":
		from, ok := refs[in.StartBranch]
		if !ok {
			glError(c.w, http.StatusBadRequest, "You can only create or edit files when you are on a branch")
			return
		}
		files = map[string][]byte{}
		for p, d := range from {
			files[p] = d
		}
	case !exists:
		glError(c.w, http.StatusBadRequest, "You can only create or edit files when you are on a branch")
		return
	}
	next := map[string][]byte{}
	for p, d := range files {
		next[p] = d
	}
	for _, a := range in.Actions {
		data := []byte(a.Content)
		if a.Encoding == "base64" {
			d, err := base64.StdEncoding.DecodeString(a.Content)
			if err != nil {
				glError(c.w, http.StatusBadRequest, "400 Bad request - content is not base64")
				return
			}
			data = d
		}
		_, there := next[a.FilePath]
		switch {
		case a.Action == "create" && there:
			glError(c.w, http.StatusBadRequest, "A file with this name already exists")
			return
		case a.Action == "update" && !there:
			glError(c.w, http.StatusBadRequest, "A file with this name doesn't exist")
			return
		case a.Action != "create" && a.Action != "update":
			glError(c.w, http.StatusBadRequest, "400 Bad request - action does not have a valid value")
			return
		}
		next[a.FilePath] = data
		fs.keepBlob(pid, data)
	}
	refs[in.Branch] = next
	id := GitLabCommit(pid, in.Branch+"\x00"+in.Message)
	title, _, _ := strings.Cut(in.Message, "\n")
	writeJSON(c.w, http.StatusCreated, map[string]any{"id": id, "short_id": id[:8], "title": title,
		"message": in.Message, "web_url": c.ps.project.WebURL + "/-/commit/" + id})
}
