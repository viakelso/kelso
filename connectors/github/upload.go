package github

// File uploads (docs/design/25-files.md, Uploads): release assets and repository files.
//
//	github.release.asset.upload  a staged file as a new asset of a release
//	github.file.put              a staged file as a repository file's new content, in one commit on a branch
//
// GitHub's REST API has no endpoint that attaches a file to an issue or pull request comment (the web editor's
// upload is not part of the API), so kelso has no upload op for comments: link a release asset or a repository file
// from a comment instead.
//
// Release assets go to GitHub's upload host (POST https://uploads.github.com/repos/{owner}/{name}/releases/{release}/
// assets?name=&label=) with the connection's token (the file host github-uploads, inject: the same service on
// github.com) and the file as the raw body with its type. GitHub refuses a second asset with the same name (422).
//
// Repository files go through the contents API (PUT /repos/{owner}/{name}/contents/{path+}): a JSON body whose
// content is the file in base64, which the broker encodes as it forwards the staged bytes (kit.EncBase64), with the
// commit message, the branch and, to replace a file, the sha of the blob it replaces. GitHub makes one commit.

import (
	"encoding/json"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// ReleaseAssetUploadIn adds a staged file to a release.
type ReleaseAssetUploadIn struct {
	RepoRef
	Release string `json:"release" kelso:"summary,target" doc:"The release's numeric id (github releases list it; not the tag name)." jsonschema:"minLength=1,maxLength=16,pattern=^[1-9][0-9]*$"`
	// AssetName is the asset's name on GitHub; the staged file's name by default.
	AssetName string `json:"asset_name,omitempty" kelso:"free_text" doc:"The asset's file name on GitHub; the staged file's name by default. GitHub replaces characters it doesn't allow." jsonschema:"maxLength=255"`
	Label     string `json:"label,omitempty" kelso:"free_text" doc:"A short description shown instead of the name." jsonschema:"maxLength=255"`
	kit.FileField
}

var releaseTargets = kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo, "release": CanonicalRepoID}

func stageNote(ctx kit.Ctx) string {
	st, err := kit.StageOf(ctx)
	if err != nil {
		return ""
	}
	return ": " + untrusted(st.Name, maxPreviewRef) + " (" + strconv.FormatInt(st.Size, 10) + " bytes, " + st.Type + ")"
}

// ReleaseAssetUpload uploads a release asset.
var ReleaseAssetUpload = kit.Op[ReleaseAssetUploadIn, ReleaseAsset]{
	ID: "github.release.asset.upload", Version: 1, Title: "Upload a release asset",
	Summary: "Upload a file to release {release} of {owner}/{name}",
	Targets: writeTargets(releaseTargets),
	RuleFields: func(in ReleaseAssetUploadIn) map[string][]string {
		return in.writeRuleFields()
	},
	Preview: func(ctx kit.Ctx, in ReleaseAssetUploadIn) (kit.Preview, error) {
		p := kit.Preview{Text: "Add an asset to release " + in.Release + " of " + in.full() + stageNote(ctx)}
		if in.AssetName != "" {
			p.Text += "\nAsset name: " + untrusted(in.AssetName, maxPreviewRef)
		}
		p.RiskNotes = []string{"Everyone who can read the repository can download the asset (on a public repository, anyone)."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in ReleaseAssetUploadIn) (ReleaseAsset, error) {
		if _, err := CanonicalRepoID(ctx, in.Release); err != nil {
			return ReleaseAsset{}, &kit.CallError{Code: problem.InvalidInput, Reason: "release is a release's numeric id"}
		}
		st, err := kit.StageOf(ctx)
		if err != nil {
			return ReleaseAsset{}, err
		}
		name := in.AssetName
		if name == "" {
			name = st.Name
		}
		opts := []kit.RequestOption{in.path(in.Release), kit.Query("name", name)}
		if in.Label != "" {
			opts = append(opts, kit.Query("label", in.Label))
		}
		resp, err := kit.Upload(ctx, request(ctx, "POST", "/repos/{owner}/{name}/releases/{release}/assets", opts...),
			kit.UploadBody{ContentType: st.Type})
		if err != nil {
			return ReleaseAsset{}, classify(err)
		}
		var a ghAsset
		if err := decode(ctx, resp, &a); err != nil {
			return ReleaseAsset{}, err
		}
		out := ReleaseAsset{ID: a.ID, Repo: strings.ToLower(in.full()), Name: a.Name, ContentType: a.ContentType,
			Size: a.Size, State: a.State, CreatedAt: a.CreatedAt, UpdatedAt: a.UpdatedAt}
		if a.Label != nil {
			out.Label = *a.Label
		}
		if a.Uploader != nil {
			out.Uploader = a.Uploader.Login
		}
		return out, nil
	},
}

// FilePutIn writes a staged file to a repository path.
type FilePutIn struct {
	RepoRef
	Path    string `json:"path" kelso:"summary,target,free_text" doc:"The file's path in the repository, with / between directories (no leading /)." jsonschema:"minLength=1,maxLength=1024"`
	Branch  string `json:"branch,omitempty" kelso:"summary,free_text" doc:"The branch to commit to; the repository's default branch by default." jsonschema:"maxLength=255"`
	Message string `json:"message" kelso:"summary_trim=60,free_text" doc:"The commit message." jsonschema:"minLength=1,maxLength=65536"`
	// SHA is the sealed blob sha of the file being replaced; GitHub requires the sha to replace a file and refuses a
	// stale one. The pattern admits a plain sha, which is refused as a conflict that says what to do.
	SHA string `json:"sha,omitempty" doc:"To replace an existing file: the sha github.file.get gave for this repository and path, or the last github.file.put. GitHub's own blob sha is refused. Without it the file must not exist yet." jsonschema:"maxLength=512,pattern=^[A-Za-z0-9._-]+$"`
	kit.FileField
}

// FileCommit is what GitHub committed.
type FileCommit struct {
	Repo   string `json:"repo"`
	Path   string `json:"path"`
	SHA    string `json:"sha" doc:"Names the file's new version to the next github.file.put; sealed, as github.file.get's."`
	Size   int64  `json:"size"`               // its size
	Commit string `json:"commit"`             // the commit's sha
	URL    string `json:"html_url,omitempty"` // the commit on github.com
}

// validRepoPath: segments of plain characters, no empty, "." or ".." segment.
func validRepoPath(p string) bool {
	if p == "" || strings.HasPrefix(p, "/") {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if !kit.PlainSegment(seg) {
			return false
		}
	}
	return true
}

// CanonicalRepoPath checks a repository path target; paths compare exactly (git is case-sensitive).
func CanonicalRepoPath(_ kit.Ctx, v string) (string, error) {
	if !validRepoPath(v) {
		return "", errRepoPath
	}
	return v, nil
}

var filePutTargets = kit.Targets{"owner": CanonicalOwner, "name": CanonicalName, "repo": CanonicalRepo, "path": CanonicalRepoPath}

var errRepoPath = &kit.CallError{Code: problem.InvalidInput, Reason: "path: a repository path of plain segments separated by /"}

// replacedBlob is the blob sha of the file in replaces, from the sealed one the caller gives.
func replacedBlob(ctx kit.Ctx, in FilePutIn) (string, error) {
	sha, ok, err := openBlob(ctx, in.RepoRef, in.Path, in.SHA)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", conflict("sha is not one github.file.get gave for this repository and path, or it is too old; read the file again")
	}
	return sha, nil
}

// FilePut commits a staged file to a repository path.
var FilePut = kit.Op[FilePutIn, FileCommit]{
	ID: "github.file.put", Version: 1, Title: "Commit a file",
	Summary: `Commit a file to {owner}/{name}: {path}: "{message|trim:60}"`,
	Targets: writeTargets(filePutTargets),
	RuleFields: func(in FilePutIn) map[string][]string {
		return in.writeRuleFields()
	},
	Preview: func(ctx kit.Ctx, in FilePutIn) (kit.Preview, error) {
		p := kit.Change("", in.Message)
		what := "Create "
		if in.SHA != "" {
			what = "Replace "
			if _, err := replacedBlob(ctx, in); err != nil {
				return kit.Preview{}, err
			}
		}
		p.Text = what + untrusted(in.Path, maxPreviewRef*4) + " in " + in.full()
		if in.Branch != "" {
			p.Text += " on branch " + untrusted(in.Branch, maxPreviewRef)
		} else {
			p.Text += " on the default branch"
		}
		p.Text += stageNote(ctx)
		p.RiskNotes = []string{"A commit everyone who can read the repository sees; it may start workflows on the branch."}
		return p, nil
	},
	Run: func(ctx kit.Ctx, in FilePutIn) (FileCommit, error) {
		if !validRepoPath(in.Path) {
			return FileCommit{}, errRepoPath
		}
		head := map[string]string{"message": in.Message}
		if in.Branch != "" {
			head["branch"] = in.Branch
		}
		if in.SHA != "" {
			sha, err := replacedBlob(ctx, in)
			if err != nil {
				return FileCommit{}, err
			}
			head["sha"] = sha
		}
		b, err := json.Marshal(head)
		if err != nil {
			return FileCommit{}, err
		}
		prefix := append(b[:len(b)-1:len(b)-1], []byte(`,"content":"`)...)
		resp, err := kit.Upload(ctx, request(ctx, "PUT", "/repos/{owner}/{name}/contents/{path+}",
			kit.Path(in.Owner, in.Name, in.Path)),
			kit.UploadBody{Prefix: prefix, Suffix: []byte(`"}`), ContentType: "application/json", Encoding: kit.EncBase64})
		if err != nil {
			return FileCommit{}, classify(err)
		}
		var got struct {
			Content struct {
				Path string `json:"path"`
				SHA  string `json:"sha"`
				Size int64  `json:"size"`
			} `json:"content"`
			Commit struct {
				SHA     string `json:"sha"`
				HTMLURL string `json:"html_url"`
			} `json:"commit"`
		}
		if err := decode(ctx, resp, &got); err != nil {
			return FileCommit{}, err
		}
		// The file is committed: a sha that can't be sealed is left empty (github.file.get gives it), not a failed call.
		sha := ""
		if objectID(got.Content.SHA) {
			sha, _ = sealBlob(ctx, in.RepoRef, in.Path, got.Content.SHA)
		}
		return FileCommit{Repo: strings.ToLower(in.full()), Path: got.Content.Path, SHA: sha,
			Size: got.Content.Size, Commit: got.Commit.SHA, URL: got.Commit.HTMLURL}, nil
	},
}
