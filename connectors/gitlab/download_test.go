package gitlab_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// File downloads: uploads and repository files against the fake.

const (
	uploadPDF  = widgets + `,"secret":"` + fakes.GitLabUploadSecret + `","filename":"` + fakes.GitLabUploadName + `"`
	uploadText = widgets + `,"secret":"` + fakes.GitLabUploadTextSecret + `","filename":"` + fakes.GitLabUploadTextName + `"`
	uploadOf43 = widgets + `,"secret":"` + fakes.GitLabOtherUploadSecret + `","filename":"` + fakes.GitLabOtherUploadName + `"`
	guide      = widgets + `,"path":"docs/guide.md"`
)

// fileInputs are valid inputs of the file ops (TestTargetsAndBind).
var fileInputs = map[string]string{
	"gitlab.upload.get":      `{` + uploadPDF + `}`,
	"gitlab.upload.download": `{` + uploadPDF + `}`,
	"gitlab.file.get":        `{` + guide + `}`,
	"gitlab.file.download":   `{` + guide + `}`,
	"gitlab.upload.create":   `{` + widgets + `,` + stage + `}`,
	"gitlab.file.put":        `{` + widgets + `,"path":"x.txt","branch":"main","message":"m",` + stage + `}`,
}

// stage is an upload op's file field.
const stage = `"file":{"stage":"stg_aaaaaaaaaaaaaaaaaaaaaaaaaa"}`

// uploadCases are the golden cases of the upload ops, run after the others: they add uploads, notes and
// commits to the fake.
func uploadCases() []conformance.Case {
	return []conformance.Case{
		{Name: "upload_create", Op: "gitlab.upload.create", Input: `{` + widgets + `,` + stage + `}`},
		{Name: "upload_create_issue_comment", Op: "gitlab.upload.create", Input: `{` + widgets + `,"on":"issue","iid":1,"comment":"The log from last night.",` + stage + `}`},
		{Name: "upload_create_mr_image", Op: "gitlab.upload.create", Input: `{` + widgets + `,"on":"merge_request","iid":1,` + stage + `}`,
			Stage: &conformance.StagedFile{Name: "screen.png", Type: "image/png", Content: []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR")}},
		{Name: "upload_create_comment_without_item", Op: "gitlab.upload.create", Input: `{` + widgets + `,"comment":"x",` + stage + `}`, WantError: "invalid_input"},
		{Name: "upload_create_quick_action", Op: "gitlab.upload.create", Input: `{` + widgets + `,"on":"issue","iid":1,"comment":"/close",` + stage + `}`, WantError: "invalid_input"},
		{Name: "upload_create_unknown_issue", Op: "gitlab.upload.create", Input: `{` + widgets + `,"on":"issue","iid":999,` + stage + `}`, WantError: "not_found"},
		{Name: "file_put", Op: "gitlab.file.put", Input: `{` + widgets + `,"path":"docs/reports/nightly.txt","branch":"main","message":"Add the nightly report",` + stage + `}`},
		{Name: "file_put_replace", Op: "gitlab.file.put", Input: `{` + widgets + `,"path":"docs/guide.md","branch":"release/1.0","message":"Update the guide","replace":true,` + stage + `}`},
		{Name: "file_put_new_branch", Op: "gitlab.file.put", Input: `{` + widgets + `,"path":"notes.txt","branch":"reports","start_branch":"main","message":"Start reports",` + stage + `}`},
		{Name: "file_put_exists", Op: "gitlab.file.put", Input: `{` + widgets + `,"path":"README.md","branch":"main","message":"x",` + stage + `}`, WantError: "invalid_input"},
		{Name: "file_put_dots", Op: "gitlab.file.put", Input: `{` + widgets + `,"path":"docs/../x","branch":"main","message":"x",` + stage + `}`, WantError: "invalid_input"},
	}
}

// downloadCases are the golden cases of the file ops for TestConformance. The conformance Ctx runs no file steps,
// so the downloads' cases there are the refusals before one; the file steps are tested here with a FileCtx.
func downloadCases() []conformance.Case {
	return []conformance.Case{
		{Name: "upload_get", Op: "gitlab.upload.get", Input: `{` + uploadPDF + `}`},
		{Name: "upload_get_text", Op: "gitlab.upload.get", Input: `{` + uploadText + `}`},
		{Name: "upload_get_other_project", Op: "gitlab.upload.get", Input: `{` + uploadOf43 + `}`, WantError: "not_found"},
		{Name: "upload_get_bad_secret", Op: "gitlab.upload.get", Input: `{` + widgets + `,"secret":"ABC","filename":"a.txt"}`, WantError: "invalid_input"},
		{Name: "upload_get_dot_name", Op: "gitlab.upload.get", Input: `{` + widgets + `,"secret":"` + fakes.GitLabUploadSecret + `","filename":".."}`, WantError: "target_unresolved"},
		{Name: "upload_download_other_project", Op: "gitlab.upload.download", Input: `{` + uploadOf43 + `,"deliver":"handle"}`, WantError: "not_found"},
		{Name: "file_get", Op: "gitlab.file.get", Input: `{` + guide + `}`},
		{Name: "file_get_ref", Op: "gitlab.file.get", Input: `{` + guide + `,"ref":"` + fakes.GitLabReleaseBranch + `"}`},
		{Name: "file_get_root", Op: "gitlab.file.get", Input: `{` + widgets + `,"path":"README.md"}`},
		{Name: "file_get_third_page", Op: "gitlab.file.get", Input: `{` + widgets + `,"path":"many/f210.txt"}`},
		{Name: "file_get_directory", Op: "gitlab.file.get", Input: `{` + widgets + `,"path":"docs/img"}`, WantError: "not_found"},
		{Name: "file_get_missing", Op: "gitlab.file.get", Input: `{` + widgets + `,"path":"docs/nope.md"}`, WantError: "not_found"},
		{Name: "file_get_tag", Op: "gitlab.file.get", Input: `{` + guide + `,"ref":"` + fakes.GitLabReleaseTag + `"}`},
		{Name: "file_get_sha_ref", Op: "gitlab.file.get", Input: `{` + guide + `,"ref":"` + fakes.GitLabPoolCommit() + `"}`, WantError: "invalid_input"},
		{Name: "file_get_unknown_ref", Op: "gitlab.file.get", Input: `{` + guide + `,"ref":"nope"}`, WantError: "not_found"},
		{Name: "file_get_symlink", Op: "gitlab.file.get", Input: `{` + widgets + `,"path":"docs/latest.md"}`, WantError: "not_found"},
		{Name: "upload_get_object_storage", Op: "gitlab.upload.get", Input: `{` + widgets + `,"secret":"` + fakes.GitLabStorageUploadSecret + `","filename":"` + fakes.GitLabStorageUploadName + `"}`},
		{Name: "file_get_dot_segment", Op: "gitlab.file.get", Input: `{` + widgets + `,"path":"docs/../README.md"}`, WantError: "invalid_input"},
		{Name: "file_download_missing", Op: "gitlab.file.download", Input: `{` + widgets + `,"path":"nope.md","deliver":"handle"}`, WantError: "not_found"},
	}
}

// fileCtx returns a FileCtx for opID on the GitLab.com connection, reaching env with the api token.
func fileCtx(t *testing.T, env *fakes.Env, opID string) (*conformance.FileCtx, kit.AnyOp, manifest.Manifest) {
	t.Helper()
	m := loadManifest(t)
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	var op kit.AnyOp
	for _, o := range gitlab.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if i < 0 || op == nil {
		t.Fatalf("no op %s", opID)
	}
	c := conformance.NewCtx(context.Background(), m, m.Ops[i], connection,
		&conformance.Backend{Client: env.Client(), Credential: fakes.GitLabToken}, testkit.Epoch)
	c.Ops = gitlab.Ops()
	return &conformance.FileCtx{Ctx: c}, op, m
}

// TestDownloadGolden: the metadata step, the file step the op asks for and the metadata it hands over.
func TestDownloadGolden(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct{ name, op, input string }{
		{"upload_pdf_handle", "gitlab.upload.download", `{` + uploadPDF + `,"deliver":"handle"}`},
		{"upload_text_inline", "gitlab.upload.download", `{` + uploadText + `,"deliver":"inline"}`},
		{"file_guide_metadata", "gitlab.file.download", `{` + guide + `}`},
		{"file_guide_release_handle", "gitlab.file.download", `{` + guide + `,"ref":"` + fakes.GitLabReleaseBranch + `","deliver":"handle"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, op, _ := fileCtx(t, env, tc.op)
			desc, err := op.Describe(ctx, json.RawMessage(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			out, err := op.Invoke(ctx, json.RawMessage(tc.input))
			if err != nil {
				t.Fatal(err)
			}
			if len(ctx.Steps) != 1 || len(ctx.Violations) != 0 {
				t.Fatalf("steps %d, violations %v", len(ctx.Steps), ctx.Violations)
			}
			step := ctx.Steps[0]
			testkit.GoldenJSON(t, "download/"+tc.name, map[string]any{
				"targets": desc.Targets, "reads": ctx.Reads, "requests": ctx.Sent,
				"file_step": map[string]any{"method": step.Request.Method, "path": step.Request.PathTemplate,
					"params": step.Request.PathParams, "header": step.Request.Header},
				"meta": step.Meta, "fingerprint": step.Meta.Fingerprint(), "output": out,
			})
		})
	}
}

// TestFileFetchedByBlob: the file step fetches the blob the metadata step found, by its id, from the API host with
// the credential; a push after the decision doesn't change the bytes the step returns.
func TestFileFetchedByBlob(t *testing.T) {
	env := fakes.Start(t)
	ctx, op, m := fileCtx(t, env, "gitlab.file.download")
	if _, err := op.Invoke(ctx, json.RawMessage(`{`+guide+`,"deliver":"handle"}`)); err != nil {
		t.Fatal(err)
	}
	step := ctx.Steps[0]
	if got, want := step.Request.PathParams["sha"], fakes.GitBlobID(fakes.GitLabGuide); got != want || step.Meta.Version != want {
		t.Fatalf("blob %s (version %s), want %s", got, step.Meta.Version, want)
	}
	env.GitLab.PutRepoFile(fakes.GitLabProject, fakes.GitLabDefaultBranch, "docs/guide.md", []byte("# Rewritten\n"))
	body, hops := sendFileStep(t, env, m, ctx.Ctx, step.Request)
	if string(body) != string(fakes.GitLabGuide) || !slices.Equal(hops, []string{fakes.HostGitLab}) {
		t.Errorf("body %q hops %v", body, hops)
	}
}

// TestUploadFetched: an upload's file step is its download route on the API host; the bytes are the upload's.
func TestUploadFetched(t *testing.T) {
	env := fakes.Start(t)
	ctx, op, m := fileCtx(t, env, "gitlab.upload.download")
	if _, err := op.Invoke(ctx, json.RawMessage(`{`+uploadPDF+`,"deliver":"handle"}`)); err != nil {
		t.Fatal(err)
	}
	step := ctx.Steps[0]
	if step.Meta.Type != "application/pdf" || step.Meta.Size != -1 || step.Meta.Name != fakes.GitLabUploadName {
		t.Errorf("meta %+v", step.Meta)
	}
	body, _ := sendFileStep(t, env, m, ctx.Ctx, step.Request)
	if string(body) != string(fakes.GitLabUploadData) {
		t.Errorf("body %q", body)
	}
}

// TestDownloadBindsTheProject: route binding. An upload or a file of another project is refused by GitLab under
// the target project (not_found) in the metadata step, before any file step; a lookup that names another file is
// file_not_in_target.
func TestDownloadBindsTheProject(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct{ op, input string }{
		{"gitlab.upload.download", `{` + uploadOf43 + `,"deliver":"handle"}`},
		{"gitlab.file.download", `{"project":43,"path":"README.md","deliver":"handle"}`},
	} {
		ctx, op, _ := fileCtx(t, env, tc.op)
		_, err := op.Invoke(ctx, json.RawMessage(tc.input))
		if class(err) != kit.ErrNotFound || len(ctx.Steps) != 0 {
			t.Errorf("%s: %v, steps %d", tc.op, err, len(ctx.Steps))
		}
	}
}

// TestFileLookupPages: a file on the third page of its directory is found; the lookup reads at most 5 pages and
// refuses a larger directory instead of guessing.
func TestFileLookupPages(t *testing.T) {
	env := fakes.Start(t)
	for i := fakes.GitLabManyFiles; i < 520; i++ {
		env.GitLab.PutRepoFile(fakes.GitLabProject, fakes.GitLabDefaultBranch, fmt.Sprintf("many/f%03d.txt", i), []byte(strconv.Itoa(i)))
	}
	ctx, op, _ := fileCtx(t, env, "gitlab.file.get")
	out, err := op.Invoke(ctx, json.RawMessage(`{`+widgets+`,"path":"many/f299.txt"}`))
	if err != nil || openedBlob(ctx.Connection(), out.(gitlab.RepoFile)) != fakes.GitBlobID([]byte("299")) || len(ctx.Sent) != 3 {
		t.Fatalf("%+v %v, sent %d", out, err, len(ctx.Sent))
	}
	ctx, op, _ = fileCtx(t, env, "gitlab.file.get")
	_, err = op.Invoke(ctx, json.RawMessage(`{`+widgets+`,"path":"many/f519.txt"}`))
	if class(err) != kit.ErrInvalidInput || len(ctx.Sent) != 5 {
		t.Errorf("past the page limit: %v, sent %d", err, len(ctx.Sent))
	}
}

// TestFilesLint: the files section and the download ops pass the conformance kit's files lint.
func TestFilesLint(t *testing.T) {
	m := loadManifest(t)
	for _, p := range conformance.LintFiles(m) {
		t.Error(p)
	}
	if m.FileMaxHops() != 1 || m.FileMaxBytes() != manifest.DefaultMaxBytes || len(m.Files.Hosts) != 0 {
		t.Errorf("files %+v", m.Files)
	}
	for _, id := range []string{"gitlab.upload.download", "gitlab.file.download"} {
		o := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == id })]
		if !manifest.IsDownload(o) || o.File.Binding != manifest.BindingRoute {
			t.Errorf("%s: %+v", id, o)
		}
	}
}

// sendFileStep sends a file step's first hop as the broker does (under the fence, with the credential). A redirect is
// followed once, without the credential, only to one of fileHosts (the operator's file_hosts; the manifest declares
// none). This follower is the test's own: that the broker never carries the credential past the first hop is
// tested in the broker; here the fake's storage host proves the redirect works without it.
func sendFileStep(t *testing.T, env *fakes.Env, m manifest.Manifest, c *conformance.Ctx, r *kit.Request, fileHosts ...string) ([]byte, []string) {
	t.Helper()
	p, err := kit.Prepare(c.Op, m.Headers, m.Limits, r)
	if err != nil {
		t.Fatal(err)
	}
	base, err := p.BaseURL(m, c.Conn.Config)
	if err != nil {
		t.Fatal(err)
	}
	target := p.URL(base)
	fence, err := conformance.ResolvedFence(m, c.Conn.Config)
	if err != nil || !conformance.InFence(fence["default"], target) {
		t.Fatalf("first hop %s outside the fence", target)
	}
	req, err := http.NewRequestWithContext(t.Context(), p.Method, target, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header = p.Header.Clone()
	req.Header.Set("Authorization", "Bearer "+fakes.GitLabToken)
	client := &http.Client{Transport: env.Transport(), CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	hops := []string{resp.Request.URL.Hostname()}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		u, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		if err != nil || u.Scheme != "https" || u.User != nil || !slices.Contains(fileHosts, u.Hostname()) {
			t.Fatalf("redirect to a host outside file_hosts: %v", err)
		}
		next, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err = client.Do(next); err != nil {
			t.Fatal(err)
		}
		hops = append(hops, u.Hostname())
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("file step answered %d", resp.StatusCode)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body, hops
}

// TestUploadFromObjectStorage: on an instance with direct download from object storage the upload's HEAD answers a
// redirect, which the metadata step takes as found (type unknown, Location never read), and the file step's redirect
// reaches the storage host without the credential when the operator accepted it (file_hosts).
func TestUploadFromObjectStorage(t *testing.T) {
	env := fakes.Start(t)
	in := `{` + widgets + `,"secret":"` + fakes.GitLabStorageUploadSecret + `","filename":"` + fakes.GitLabStorageUploadName + `"`
	ctx, op, m := fileCtx(t, env, "gitlab.upload.download")
	if _, err := op.Invoke(ctx, json.RawMessage(in+`,"deliver":"handle"}`)); err != nil {
		t.Fatal(err)
	}
	step := ctx.Steps[0]
	if step.Meta.Type != "" || step.Meta.Size != -1 || step.Meta.Name != fakes.GitLabStorageUploadName {
		t.Errorf("meta %+v", step.Meta)
	}
	if len(ctx.Sent) != 1 || ctx.Sent[0].Status != http.StatusFound {
		t.Errorf("metadata step %+v", ctx.Sent)
	}
	body, hops := sendFileStep(t, env, m, ctx.Ctx, step.Request, fakes.HostFilesStorage)
	if string(body) != string(fakes.GitLabStorageUploadData) || !slices.Equal(hops, []string{fakes.HostGitLab, fakes.HostFilesStorage}) {
		t.Errorf("body %q hops %v", body, hops)
	}
	for _, h := range env.FileHeaders(fakes.HostFilesStorage) {
		if h.Get("Authorization") != "" || h.Get("Private-Token") != "" {
			t.Error("the storage host received a credential")
		}
	}
	// Another project's upload is still not_found: GitLab redirects only after it found the project's upload.
	ctx, op, _ = fileCtx(t, env, "gitlab.upload.download")
	other := `{"project":43,"secret":"` + fakes.GitLabStorageUploadSecret + `","filename":"` + fakes.GitLabStorageUploadName + `","deliver":"handle"}`
	if _, err := op.Invoke(ctx, json.RawMessage(other)); class(err) != kit.ErrNotFound || len(ctx.Steps) != 0 {
		t.Errorf("other project: %v, steps %d", err, len(ctx.Steps))
	}
}

// TestRefIsABranchOrTag: a ref is resolved through the project's own branches and tags. A commit sha is refused
// before the tree is listed, even one the project's tree would list: the fake's project 42 reads its fork network's
// object pool, as GitLab does, so a commit only project 43 has would otherwise be read and audited as 42's.
func TestRefIsABranchOrTag(t *testing.T) {
	env := fakes.Start(t)
	// The pool is real in the fake: the tree under 42 lists a commit only 43's refs reach.
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://"+fakes.HostGitLab+"/api/v4/projects/42/repository/tree?path=docs&ref="+fakes.GitLabPoolCommit(), nil)
	req.Header.Set("Authorization", "Bearer "+fakes.GitLabToken)
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "pool-only.md") {
		t.Fatalf("pool tree %d %s", resp.StatusCode, body)
	}
	for _, tc := range []struct {
		ref   string
		class kit.ErrorClass
	}{
		{fakes.GitLabPoolCommit(), kit.ErrInvalidInput},
		{fakes.GitLabCommit(fakes.GitLabProject, fakes.GitLabDefaultBranch), kit.ErrInvalidInput},
		{fakes.GitLabPoolCommit()[:8], kit.ErrInvalidInput},
		{"nope", kit.ErrNotFound},
	} {
		ctx, op, _ := fileCtx(t, env, "gitlab.file.download")
		_, err := op.Invoke(ctx, json.RawMessage(`{`+guide+`,"ref":"`+tc.ref+`","deliver":"handle"}`))
		if class(err) != tc.class || len(ctx.Steps) != 0 {
			t.Errorf("ref %s: %v, steps %d", tc.ref, err, len(ctx.Steps))
		}
		for _, r := range ctx.Sent {
			if strings.Contains(r.URL, "/repository/tree") {
				t.Errorf("ref %s: the tree was listed (%s)", tc.ref, r.URL)
			}
		}
	}
	// A tag resolves to its commit, and the tree is listed at that commit.
	ctx, op, _ := fileCtx(t, env, "gitlab.file.get")
	out, err := op.Invoke(ctx, json.RawMessage(`{`+guide+`,"ref":"`+fakes.GitLabReleaseTag+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if rf := out.(gitlab.RepoFile); openedBlob(ctx.Connection(), rf) != fakes.GitBlobID(fakes.GitLabReleaseGuide) ||
		rf.Commit != fakes.GitLabCommit(fakes.GitLabProject, fakes.GitLabReleaseBranch) {
		t.Errorf("tag lookup %+v", rf)
	}
}

// FuzzFileLookup: whatever the tree listing answers, the lookup neither panics nor returns an entry that isn't a
// blob of the asked path with a git object id.
func FuzzFileLookup(f *testing.F) {
	f.Add(`[{"id":"` + strings.Repeat("a", 40) + `","name":"guide.md","type":"blob","path":"docs/guide.md"}]`)
	f.Add(`[{"id":"x","name":"guide.md","type":"blob","path":"docs/guide.md"},{"name":"guide.md","type":"tree","path":"docs/guide.md"}]`)
	f.Add(`{"message":"404 Tree Not Found"}`)
	m := loadManifestF(f)
	f.Fuzz(func(t *testing.T, body string) {
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "gitlab.file.get" })
		c := conformance.NewCtx(context.Background(), m, m.Ops[i], connection, &conformance.Backend{
			Client: &http.Client{Transport: fixedBody(body)}, Credential: fakes.GitLabToken}, testkit.Epoch)
		out, err := gitlab.FileGet.Invoke(c, json.RawMessage(`{`+guide+`}`))
		if err != nil {
			return
		}
		rf := out.(gitlab.RepoFile)
		id := openedBlob(c.Connection(), rf)
		if rf.Path != "docs/guide.md" || rf.Name != "guide.md" || (len(id) != 40 && len(id) != 64) ||
			strings.Trim(id, "0123456789abcdef") != "" {
			t.Fatalf("lookup answered %+v", rf)
		}
	})
}

// openedBlob is GitLab's blob id in a file's sealed blob_id.
func openedBlob(conn kit.Connection, f gitlab.RepoFile) string {
	return conformance.OpenedValue(conn, f.BlobID, "gitlab.blob.id", strconv.FormatInt(f.ProjectID, 10), f.Path)
}

// FuzzUploadRef: the upload canonicalisers accept only what the route can carry as one plain segment.
func FuzzUploadRef(f *testing.F) {
	for _, s := range []string{"a.txt", "..", "a/b", `a\b`, "%2e", "a b.png", "", strings.Repeat("x", 300)} {
		f.Add(fakes.GitLabUploadSecret, s)
	}
	f.Fuzz(func(t *testing.T, secret, name string) {
		if s, err := gitlab.CanonicalSecret(nil, secret); err == nil {
			if len(s) != 32 || strings.Trim(s, "0123456789abcdef") != "" {
				t.Fatalf("secret %q", s)
			}
		}
		if n, err := gitlab.CanonicalFilename(nil, name); err == nil {
			if n != name || !kit.PlainSegment(n) || strings.ContainsAny(n, `/\`) || n == "." || n == ".." {
				t.Fatalf("name %q", n)
			}
		}
	})
}

// fixedBody answers every request with 200 and body.
type fixedBody string

func (b fixedBody) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(string(b))), Request: r}, nil
}

// TestDownloadScopedDataRule: a data rule scoped to a project applies to a downloaded upload's or file's
// text through the call's project target (scope: {project: target.project}): withheld under project 42, kept when
// the rule names project 43.
func TestDownloadScopedDataRule(t *testing.T) {
	env := fakes.Start(t)
	for op, input := range map[string]string{
		"gitlab.upload.download": `{` + uploadText + `,"deliver":"inline"}`,
		"gitlab.file.download":   `{` + guide + `,"deliver":"inline"}`,
	} {
		ctx, o, m := fileCtx(t, env, op)
		res := scopedDownload(t, ctx, o, input)
		if !slices.Equal(res.Target["project"], []string{"42"}) {
			t.Fatalf("%s: targets %v", op, res.Target)
		}
		for value, withheld := range map[string]bool{"42": true, "43": false} {
			if got := screenFile(t, m, op, res, "project", value); strings.Contains(got, "Nightjar") == withheld {
				t.Errorf("%s, rule on project %s: %s", op, value, got)
			}
		}
	}
}

// screenFile runs the real content filter (screen/filter) over a download's output with the op's real field map and
// one data rule that withholds a codename in the partition part=value. The output is what the gateway screens: the
// op's FileResult with the text and the call's canonical targets (kit.FileResult.Target) filled in.
func screenFile(t *testing.T, m manifest.Manifest, opID string, res kit.FileResult, part, value string) string {
	t.Helper()
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	if i < 0 || m.Ops[i].Content == nil {
		t.Fatalf("%s has no field map", opID)
	}
	b, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	c := screen.Connection{ID: "con_test", Label: "work", Connector: m.ID, Mode: "enforce",
		Rules: []screen.DataRule{{Name: "codename", Action: screen.ActionWithhold,
			Match: screen.Match{Scope: map[string]string{part: value},
				Detector: &screen.DetectorMatch{Regex: `Project Nightjar`, Name: "codename"}}}}}
	r := filter.New().Run(t.Context(), c, screen.Op{ID: opID, Version: 1, PrincipalKind: "agent"}, *m.Ops[i].Content, b)
	if !json.Valid(r.Response.JSON) {
		t.Fatalf("filtered output is not JSON: %s", r.Response.JSON)
	}
	return string(r.Response.JSON)
}

// scopedDownload runs a download op through a FileCtx and returns its output as the gateway screens it: the text
// delivered inline and the call's targets from Describe.
func scopedDownload(t *testing.T, ctx *conformance.FileCtx, op kit.AnyOp, input string) kit.FileResult {
	t.Helper()
	desc, err := op.Describe(ctx, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	out, err := op.Invoke(ctx, json.RawMessage(input))
	if err != nil {
		t.Fatal(err)
	}
	res := out.(kit.FileResult)
	res.Content = kit.FileContent{Deliver: kit.DeliverInline, Text: "status of Project Nightjar: on track"}
	res.Target = desc.Targets
	return res
}
