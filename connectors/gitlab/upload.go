package gitlab

// File uploads (docs/design/25-files.md, Uploads): project uploads and repository files.
//
//	gitlab.upload.create  a staged file as a project upload, optionally posted in a comment on an issue or a merge
//	                      request
//	gitlab.file.put       a staged file as a repository file's content, in one commit on a branch
//
// A project upload is one multipart POST /projects/{project}/uploads (the part named file); GitLab answers the
// upload's Markdown (a link, or an image for images), which shows the file wherever it is written in the project.
// With an issue or a merge request named, the op then posts a note whose body is the comment and that Markdown, as
// the web editor does. The note is in no planned request: the approval binds it through the descriptor hash (25
// Approvals, the destination).
//
// Repository files go through the commits API (POST /projects/{project}/repository/commits, one create or update
// action), whose path is a body member rather than a route segment; the file is the action's content with encoding
// base64, which the broker encodes as it forwards the staged bytes (kit.EncBase64).

import (
	"encoding/json"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// UploadCreateIn uploads a staged file to a project.
type UploadCreateIn struct {
	ProjectRef
	// On and IID name the issue or merge request whose comment shows the file; both or neither.
	On      string `json:"on,omitempty" kelso:"summary" doc:"Post the file in a comment on an issue or a merge request: issue or merge_request (with iid). Without it the file is only uploaded and its Markdown returned." jsonschema:"enum=issue|merge_request"`
	IID     int64  `json:"iid,omitempty" kelso:"summary" doc:"The issue's or merge request's iid (with on)." jsonschema:"minimum=1,maximum=2147483647"`
	Comment string `json:"comment,omitempty" kelso:"summary_trim=60,free_text" doc:"Text of the comment before the file's link (Markdown; with on). A line starting with / is refused (quick actions)." jsonschema:"maxLength=1000000"`
	kit.FileField
}

// Uploaded is a project upload: its Markdown and, when it was posted, the note.
type Uploaded struct {
	ProjectID int64  `json:"project_id"`
	Alt       string `json:"alt"`
	URL       string `json:"url"`
	FullPath  string `json:"full_path,omitempty"`
	Markdown  string `json:"markdown"`
	Note      *Note  `json:"note,omitempty"`
}

func (in UploadCreateIn) kind() (itemKind, bool, error) {
	switch {
	case in.On == "" && in.IID == 0 && in.Comment == "":
		return itemKind{}, false, nil
	case in.On == "issue" && in.IID > 0:
		return issueKind, true, nil
	case in.On == "merge_request" && in.IID > 0:
		return mrKind, true, nil
	}
	return itemKind{}, false, invalid("on and iid name the issue or merge request together; comment needs them")
}

func stageNote(ctx kit.Ctx) string {
	st, err := kit.StageOf(ctx)
	if err != nil {
		return ""
	}
	return ": " + strconv.Quote(st.Name) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")"
}

var errUnknownNote = &kit.CallError{Code: problem.UnknownOutcome, Reason: "GitLab may have posted the comment before the call failed; check the item before retrying"}

// UploadCreate uploads a file to a project, and posts it in a comment when an item is named.
var UploadCreate = kit.Op[UploadCreateIn, Uploaded]{
	ID: "gitlab.upload.create", Version: 1, Title: "Upload a file",
	Summary: "Upload a file to GitLab project {project}", Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in UploadCreateIn) (kit.Preview, error) {
		k, on, err := in.kind()
		if err != nil {
			return kit.Preview{}, err
		}
		if HasQuickActionLine(in.Comment) {
			return kit.Preview{}, errQuickAction()
		}
		p := kit.Preview{Text: "Upload a file to project " + strconv.FormatInt(in.Project, 10) + stageNote(ctx)}
		p.RiskNotes = []string{"Anyone who has the upload's link and can see the project can download it."}
		if on {
			p.After = in.Comment
			p.Text += "\nand post it in a comment on " + k.name(ItemRef{ProjectRef: in.ProjectRef, IID: in.IID})
			p.RiskNotes = append(p.RiskNotes, "The comment is visible to everyone who can see the "+k.noun+"; GitLab notifies its participants.")
		}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in UploadCreateIn) (Uploaded, error) {
		k, on, err := in.kind()
		if err != nil {
			return Uploaded{}, err
		}
		if HasQuickActionLine(in.Comment) {
			return Uploaded{}, errQuickAction()
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return Uploaded{}, err
		}
		prefix, suffix, ctype := kit.Multipart("file", st.Name, st.Type, nil)
		resp, err := kit.Upload(ctx, ctx.Request("POST", "/projects/{project}/uploads", in.path()),
			kit.UploadBody{Prefix: prefix, Suffix: suffix, ContentType: ctype})
		if err != nil {
			return Uploaded{}, err
		}
		var up struct {
			Alt      string `json:"alt"`
			URL      string `json:"url"`
			FullPath string `json:"full_path"`
			Markdown string `json:"markdown"`
		}
		if err := decode(ctx, resp, &up); err != nil {
			return Uploaded{}, err
		}
		if up.Markdown == "" {
			return Uploaded{}, kit.ErrUpstreamBody
		}
		out := Uploaded{ProjectID: in.Project, Alt: up.Alt, URL: up.URL, FullPath: up.FullPath, Markdown: up.Markdown}
		if !on {
			return out, nil
		}
		body := up.Markdown
		if c := strings.TrimSpace(in.Comment); c != "" {
			body = c + "\n\n" + up.Markdown
		}
		item := ItemRef{ProjectRef: in.ProjectRef, IID: in.IID}
		nresp, err := ctx.DoRaw(ctx.Request("POST", k.route("/notes"), item.path(), kit.JSON(map[string]any{"body": body})))
		if err != nil {
			return Uploaded{}, err
		}
		var n glNote
		if err := decode(ctx, nresp, &n); err != nil {
			return Uploaded{}, err
		}
		if n.ID <= 0 {
			return Uploaded{}, errUnknownNote
		}
		note := projectNote(n, in.Project)
		out.Note = &note
		return out, nil
	},
}

// FilePutIn commits a staged file to a repository path.
type FilePutIn struct {
	ProjectRef
	Path    string `json:"path" kelso:"summary,free_text" doc:"The file's path in the repository, with / between directories (no leading /)." jsonschema:"minLength=1,maxLength=1024"`
	Branch  string `json:"branch" kelso:"summary,free_text" doc:"The branch to commit to (start_branch creates it)." jsonschema:"minLength=1,maxLength=255"`
	Start   string `json:"start_branch,omitempty" kelso:"free_text" doc:"Create branch from this branch first (GitLab refuses an existing branch)." jsonschema:"maxLength=255"`
	Message string `json:"message" kelso:"summary_trim=60,free_text" doc:"The commit message." jsonschema:"minLength=1,maxLength=65536"`
	Replace bool   `json:"replace,omitempty" kelso:"summary" doc:"Replace an existing file (update); without it the file must not exist yet (create)."`
	kit.FileField
}

// FileCommit is the commit GitLab made.
type FileCommit struct {
	ProjectID int64  `json:"project_id"`
	Path      string `json:"path"`
	Branch    string `json:"branch"`
	Commit    string `json:"commit"`
	Title     string `json:"title,omitempty"`
	WebURL    string `json:"web_url,omitempty"`
}

// validRepoPath: plain segments separated by "/".
func validRepoPath(p string) bool {
	if p == "" {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if !kit.PlainSegment(seg) {
			return false
		}
	}
	return true
}

// FilePut commits a file to a branch.
var FilePut = kit.Op[FilePutIn, FileCommit]{
	ID: "gitlab.file.put", Version: 1, Title: "Commit a file",
	Summary: `Commit a file to GitLab project {project}: {path}: "{message|trim:60}"`, Targets: projectTargets,
	Preview: func(ctx kit.Ctx, in FilePutIn) (kit.Preview, error) {
		p := kit.Change("", in.Message)
		what := "Create "
		if in.Replace {
			what = "Replace "
		}
		p.Text = what + strconv.Quote(in.Path) + " in project " + strconv.FormatInt(in.Project, 10) + " on branch " +
			strconv.Quote(in.Branch)
		if in.Start != "" {
			p.Text += " (a new branch from " + strconv.Quote(in.Start) + ")"
		}
		p.Text += stageNote(ctx)
		p.RiskNotes = []string{"A commit everyone who can see the repository sees; it may start pipelines on the branch."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in FilePutIn) (FileCommit, error) {
		if !validRepoPath(in.Path) {
			return FileCommit{}, invalid("path: a repository path of plain segments separated by /")
		}
		action := "create"
		if in.Replace {
			action = "update"
		}
		head := map[string]any{"branch": in.Branch, "commit_message": in.Message}
		if in.Start != "" {
			head["start_branch"] = in.Start
		}
		hb, err := json.Marshal(head)
		if err != nil {
			return FileCommit{}, err
		}
		ab, err := json.Marshal(map[string]string{"action": action, "file_path": in.Path, "encoding": "base64"})
		if err != nil {
			return FileCommit{}, err
		}
		prefix := string(hb[:len(hb)-1]) + `,"actions":[` + string(ab[:len(ab)-1]) + `,"content":"`
		resp, err := kit.Upload(ctx, ctx.Request("POST", "/projects/{project}/repository/commits", in.path()),
			kit.UploadBody{Prefix: []byte(prefix), Suffix: []byte(`"}]}`), ContentType: "application/json",
				Encoding: kit.EncBase64})
		if err != nil {
			return FileCommit{}, err
		}
		var c struct {
			ID     string `json:"id"`
			Title  string `json:"title"`
			WebURL string `json:"web_url"`
		}
		if err := decode(ctx, resp, &c); err != nil {
			return FileCommit{}, err
		}
		return FileCommit{ProjectID: in.Project, Path: in.Path, Branch: in.Branch, Commit: c.ID, Title: c.Title,
			WebURL: c.WebURL}, nil
	},
}
