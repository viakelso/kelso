package github_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// File downloads: release assets and repository files against the fake, with GitHub's own mechanisms
// (a 302 from the API to the release asset host; a raw blob fetched by its sha).

func assetIn(id int64) string { return `{` + widgets + `,"asset":"` + strconv.FormatInt(id, 10) + `"` }

const guidePath = widgets + `,"path":"docs/guide.md"`

// downloadCases are the golden cases of the file ops for TestConformance. The conformance Ctx runs no file steps,
// so the downloads' cases there are the refusals before one; the file steps are tested here with a FileCtx.
func downloadCases() []conformance.Case {
	return []conformance.Case{
		{Name: "asset_get", Op: "github.release.asset.get", Input: assetIn(fakes.GitHubAssetTarball) + `}`},
		{Name: "asset_get_labelled", Op: "github.release.asset.get", Input: assetIn(fakes.GitHubAssetNotes) + `}`},
		{Name: "asset_get_other_repo", Op: "github.release.asset.get", Input: assetIn(fakes.GitHubAssetSite) + `}`, WantError: "not_found"},
		{Name: "asset_get_bad_id", Op: "github.release.asset.get", Input: `{` + widgets + `,"asset":"012"}`, WantError: "invalid_input"},
		{Name: "asset_download_other_repo", Op: "github.release.asset.download", Input: assetIn(fakes.GitHubAssetSite) + `,"deliver":"handle"}`, WantError: "not_found"},
		{Name: "asset_download_pending", Op: "github.release.asset.download", Input: assetIn(fakes.GitHubAssetPending) + `,"deliver":"handle"}`, WantError: "not_found"},
		{Name: "file_get", Op: "github.file.get", Input: `{` + guidePath + `}`},
		{Name: "file_get_branch_with_slash", Op: "github.file.get", Input: `{` + guidePath + `,"ref":"` + fakes.GitHubReleaseBranch + `"}`},
		{Name: "file_get_root", Op: "github.file.get", Input: `{` + widgets + `,"path":"README.md"}`},
		{Name: "file_get_deep", Op: "github.file.get", Input: `{` + widgets + `,"path":"` + fakes.GitHubDeepFile + `"}`},
		{Name: "file_get_too_deep", Op: "github.file.get", Input: `{` + widgets + `,"path":"` + fakes.GitHubTooDeepFile + `"}`, WantError: "invalid_input"},
		{Name: "file_get_directory", Op: "github.file.get", Input: `{` + widgets + `,"path":"docs/img"}`, WantError: "not_found"},
		{Name: "file_get_symlink", Op: "github.file.get", Input: `{` + widgets + `,"path":"docs/latest.md"}`, WantError: "not_found"},
		{Name: "file_get_missing", Op: "github.file.get", Input: `{` + widgets + `,"path":"docs/nope.md"}`, WantError: "not_found"},
		{Name: "file_get_unknown_ref", Op: "github.file.get", Input: `{` + guidePath + `,"ref":"nope"}`, WantError: "not_found"},
		{Name: "file_get_annotated_tag", Op: "github.file.get", Input: `{` + guidePath + `,"ref":"` + fakes.GitHubAnnotatedTag + `"}`},
		{Name: "file_get_lightweight_tag", Op: "github.file.get", Input: `{` + guidePath + `,"ref":"` + fakes.GitHubLightweightTag + `"}`},
		{Name: "file_get_sha_ref", Op: "github.file.get", Input: `{` + guidePath + `,"ref":"` + strings.Repeat("ab", 20) + `"}`, WantError: "invalid_input"},
		{Name: "file_get_short_sha_ref", Op: "github.file.get", Input: `{` + guidePath + `,"ref":"abc1234"}`, WantError: "invalid_input"},
		{Name: "file_get_deep_on_branch", Op: "github.file.get", Input: `{` + widgets + `,"path":"` + fakes.GitHubDeepFile + `","ref":"main"}`, WantError: "invalid_input"},
		{Name: "file_get_dot_segment", Op: "github.file.get", Input: `{` + widgets + `,"path":"docs/../README.md"}`, WantError: "invalid_input"},
		{Name: "file_download_missing", Op: "github.file.download", Input: `{` + widgets + `,"path":"nope.md","deliver":"handle"}`, WantError: "not_found"},
	}
}

// fileCtx returns a FileCtx for opID, reaching env with the fixture token.
func fileCtx(t *testing.T, env *fakes.Env, opID string) (*conformance.FileCtx, kit.AnyOp, manifest.Manifest) {
	t.Helper()
	m := loadManifest(t)
	c := fakeCtx(t, env, m, opID, fakes.GitHubToken)
	c.Ops = github.Ops()
	var op kit.AnyOp
	for _, o := range github.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	return &conformance.FileCtx{Ctx: c}, op, m
}

// TestDownloadGolden: the metadata step, the file step each download asks for and the metadata it hands over.
func TestDownloadGolden(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct{ name, op, input string }{
		{"asset_tarball_handle", "github.release.asset.download", assetIn(fakes.GitHubAssetTarball) + `,"deliver":"handle"}`},
		{"asset_notes_inline", "github.release.asset.download", assetIn(fakes.GitHubAssetNotes) + `,"deliver":"inline"}`},
		{"file_guide_metadata", "github.file.download", `{` + guidePath + `}`},
		{"file_guide_release_handle", "github.file.download", `{` + guidePath + `,"ref":"` + fakes.GitHubReleaseBranch + `","deliver":"handle"}`},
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

// TestAssetRedirect: the asset's file step answers 302 to the release asset host, which serves the bytes without
// the credential and refuses a request that carries it; the size the metadata stated is the byte count.
func TestAssetRedirect(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct {
		id   int64
		host string
	}{{fakes.GitHubAssetTarball, fakes.HostGitHubReleaseAssets}, {fakes.GitHubAssetNotes, fakes.HostGitHubObjects}} {
		ctx, op, m := fileCtx(t, env, "github.release.asset.download")
		if _, err := op.Invoke(ctx, json.RawMessage(assetIn(tc.id)+`,"deliver":"handle"}`)); err != nil {
			t.Fatal(err)
		}
		step := ctx.Steps[0]
		body, hops := followFileStep(t, env, m, ctx.Ctx, step.Request)
		if int64(len(body)) != step.Meta.Size || step.Meta.Size <= 0 {
			t.Errorf("asset %d: %d bytes, meta size %d", tc.id, len(body), step.Meta.Size)
		}
		if !slices.Equal(hops, []string{fakes.HostGitHubAPI, tc.host}) {
			t.Errorf("asset %d: hops %v", tc.id, hops)
		}
		for _, h := range env.FileHeaders(tc.host) {
			if h.Get("Authorization") != "" || h.Get("Cookie") != "" {
				t.Errorf("%s received a credential", tc.host)
			}
		}
		hop := firstHop(t, env, m, ctx.Ctx, step.Request)
		loc := hop.Header.Get("Location")
		_ = hop.Body.Close()
		if !strings.Contains(loc, fakes.SignedCanary) {
			t.Fatalf("location %q", loc)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, loc, nil)
		req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
		resp, err := noRedirect(env).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("asset host with a credential: %d", resp.StatusCode)
		}
	}
}

// TestBlobFetchedBySHA: the file step fetches the blob the metadata step found, raw, by its sha, from the API host;
// a push after the decision doesn't change the bytes, and the size is the exact byte count.
func TestBlobFetchedBySHA(t *testing.T) {
	env := fakes.Start(t)
	ctx, op, m := fileCtx(t, env, "github.file.download")
	if _, err := op.Invoke(ctx, json.RawMessage(`{`+guidePath+`,"deliver":"handle"}`)); err != nil {
		t.Fatal(err)
	}
	step := ctx.Steps[0]
	want := fakes.GitBlobID(fakes.GitHubGuide)
	if step.Request.PathParams["sha"] != want || step.Meta.Version != want || step.Meta.Size != int64(len(fakes.GitHubGuide)) {
		t.Fatalf("file step %v, meta %+v", step.Request.PathParams, step.Meta)
	}
	if got := step.Request.Header.Get("Accept"); got != "application/vnd.github.raw+json" {
		t.Errorf("accept %q", got)
	}
	env.GitHub.PutRepoFile(fakes.GitHubOrg, fakes.GitHubRepo, "main", "docs/guide.md", []byte("# Rewritten\n"))
	body, hops := followFileStep(t, env, m, ctx.Ctx, step.Request)
	if string(body) != string(fakes.GitHubGuide) || !slices.Equal(hops, []string{fakes.HostGitHubAPI}) {
		t.Errorf("body %q hops %v", body, hops)
	}
}

// TestDownloadsBindTheRepo: route binding. The same path in a second repository the account reaches
// (kelso-test/site) is fetched under that repository and is that repository's file; an asset id of another
// repository is not found under this one, before any file step.
func TestDownloadsBindTheRepo(t *testing.T) {
	env := fakes.Start(t)
	ctx, op, m := fileCtx(t, env, "github.file.download")
	if _, err := op.Invoke(ctx, json.RawMessage(`{"owner":"kelso-test","name":"site","path":"README.md","deliver":"handle"}`)); err != nil {
		t.Fatal(err)
	}
	step := ctx.Steps[0]
	if p := step.Request.PathParams; p["owner"] != "kelso-test" || p["name"] != "site" || step.Meta.Item.Key != "kelso-test/site" {
		t.Errorf("file step %v, item %+v", p, step.Meta.Item)
	}
	if body, _ := followFileStep(t, env, m, ctx.Ctx, step.Request); string(body) != "# Site\n" {
		t.Errorf("site README %q", body)
	}
	ctx, op, _ = fileCtx(t, env, "github.release.asset.download")
	_, err := op.Invoke(ctx, json.RawMessage(assetIn(fakes.GitHubAssetSite)+`,"deliver":"handle"}`))
	var ke *kit.Error
	if !errorsAs(err, &ke) || ke.Class != kit.ErrNotFound || len(ctx.Steps) != 0 {
		t.Errorf("another repository's asset: %v, steps %d", err, len(ctx.Steps))
	}
}

// TestForkNetworkShaRefused: GitHub resolves a commit sha across the fork network, and the fake does too: widgets'
// commits?sha= answers a commit only the private fork's branch has. The lookup takes only branch and tag names of
// the repository itself, so that sha is refused (invalid_input) before any tree is read, and the fork's branch name is
// not found under widgets.
func TestForkNetworkShaRefused(t *testing.T) {
	env := fakes.Start(t)
	fork := env.GitHub.GitHubCommit(fakes.GitHubOrg, fakes.GitHubForkRepo, fakes.GitHubForkBranch)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
		"https://"+fakes.HostGitHubAPI+"/repos/kelso-test/widgets/commits?per_page=1&sha="+fork, nil)
	req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
	resp, err := env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the fake doesn't model the fork network: %d", resp.StatusCode)
	}
	for _, tc := range []struct {
		ref   string
		class kit.ErrorClass
	}{{fork, kit.ErrInvalidInput}, {fork[:10], kit.ErrInvalidInput}, {fakes.GitHubForkBranch, kit.ErrNotFound}} {
		ctx, op, _ := fileCtx(t, env, "github.file.download")
		_, err := op.Invoke(ctx, json.RawMessage(`{`+guidePath+`,"ref":"`+tc.ref+`","deliver":"handle"}`))
		var ke *kit.Error
		var ce *kit.CallError
		refused := errorsAs(err, &ke) && ke.Class == tc.class ||
			tc.class == kit.ErrInvalidInput && errorsAs(err, &ce) && ce.Code == problem.InvalidInput // a refusal before sending
		if !refused || len(ctx.Steps) != 0 {
			t.Errorf("ref %s: %v, steps %d", tc.ref, err, len(ctx.Steps))
		}
		for _, r := range ctx.Sent {
			if strings.Contains(r.URL, "/git/trees/") || strings.Contains(r.URL, "/commits") {
				t.Errorf("ref %s: sent %s", tc.ref, r.URL)
			}
		}
	}
	// Tags of the repository itself resolve: the annotated one is peeled to release/1.0's commit.
	ctx, op, _ := fileCtx(t, env, "github.file.get")
	out, err := op.Invoke(ctx, json.RawMessage(`{`+guidePath+`,"ref":"`+fakes.GitHubAnnotatedTag+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	if rf := out.(github.RepoFile); openedSHA(ctx.Connection(), rf) != fakes.GitBlobID(fakes.GitHubReleaseGuide) ||
		rf.Commit != env.GitHub.GitHubCommit(fakes.GitHubOrg, fakes.GitHubRepo, fakes.GitHubReleaseBranch) {
		t.Errorf("annotated tag %+v", rf)
	}
}

// TestFilesLint: the files section and the download ops pass the conformance kit's files lint.
func TestFilesLint(t *testing.T) {
	m := loadManifest(t)
	for _, p := range conformance.LintFiles(m) {
		t.Error(p)
	}
	if m.FileMaxHops() != 1 || m.FileMaxBytes() != manifest.DefaultMaxBytes {
		t.Errorf("max hops %d, max bytes %d", m.FileMaxHops(), m.FileMaxBytes())
	}
	for _, id := range []string{"github.release.asset.download", "github.file.download"} {
		o := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == id })]
		if !manifest.IsDownload(o) || o.File.Binding != manifest.BindingRoute {
			t.Errorf("%s: %+v", id, o)
		}
	}
	var hosts []string
	for _, h := range m.Files.Hosts {
		hosts = append(hosts, h.Host)
		if h.Cred != manifest.CredNone && h.ID != "github-uploads" { // the upload host takes the token
			t.Errorf("%s: cred %s", h.Host, h.Cred)
		}
	}
	if !slices.Equal(hosts, []string{fakes.HostGitHubReleaseAssets, fakes.HostGitHubObjects, fakes.HostGitHubUploads}) {
		t.Errorf("files hosts %v", hosts)
	}
}

func noRedirect(env *fakes.Env) *http.Client {
	return &http.Client{Transport: env.Transport(), CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// firstHop sends a file step's first request as the broker does: under the fence, with the credential.
func firstHop(t *testing.T, env *fakes.Env, m manifest.Manifest, c *conformance.Ctx, r *kit.Request) *http.Response {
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
	req.Header.Set("Authorization", "Bearer "+fakes.GitHubToken)
	resp, err := noRedirect(env).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// followFileStep runs a file step as 25 Following redirects says, for this manifest: redirects followed only to a
// declared files host (https, no userinfo), at most files.max_hops of them, never with the credential once a hop
// left the fence. It returns the body and the host of every hop. This follower is the test's own, so "the asset host
// received no credential" holds by construction; the broker's own following is tested in the broker. What
// this file shows is the service side: the asset host refuses a credentialed request (TestAssetRedirect).
func followFileStep(t *testing.T, env *fakes.Env, m manifest.Manifest, c *conformance.Ctx, r *kit.Request) ([]byte, []string) {
	t.Helper()
	resp := firstHop(t, env, m, c, r)
	hops := []string{resp.Request.URL.Hostname()}
	for redirects := 0; resp.StatusCode >= 300 && resp.StatusCode < 400; redirects++ {
		_ = resp.Body.Close()
		if redirects >= m.FileMaxHops() {
			t.Fatalf("more than %d redirects", m.FileMaxHops())
		}
		u, err := resp.Request.URL.Parse(resp.Header.Get("Location"))
		if err != nil || u.Scheme != "https" || u.User != nil || !onFileHost(m, u) {
			t.Fatalf("redirect refused: %v %v", u, err)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err = noRedirect(env).Do(req); err != nil {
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

// onFileHost reports whether u lies under a cred: none files host of m.
func onFileHost(m manifest.Manifest, u *url.URL) bool {
	if m.Files == nil {
		return false
	}
	for _, h := range m.Files.Hosts {
		base, ok := conformance.FileHostBase(m, h.ID)
		if ok && h.Cred == manifest.CredNone && strings.HasPrefix(u.String(), base) {
			return true
		}
	}
	return false
}

// FuzzFileLookup: whatever the commit and tree reads answer, the lookup neither panics nor returns anything but a
// regular file's blob of the asked path, with a git object id and a size.
func FuzzFileLookup(f *testing.F) {
	sha := strings.Repeat("a", 40)
	f.Add(`[{"sha":"`+sha+`","commit":{"tree":{"sha":"`+sha+`"}}}]`, `{"tree":[{"path":"docs","type":"tree","mode":"040000","sha":"`+sha+`"},{"path":"guide.md","type":"blob","mode":"100644","sha":"`+sha+`","size":3}]}`)
	f.Add(`[]`, `{}`)
	f.Add(`[{"sha":"x"}]`, `{"tree":[{"path":"guide.md","type":"blob","mode":"120000","sha":"`+sha+`","size":-1}],"truncated":true}`)
	m := loadManifest(f)
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "github.file.get" })
	f.Fuzz(func(t *testing.T, commits, tree string) {
		c := conformance.NewCtx(context.Background(), m, m.Ops[i], kit.Connection{ID: "con_fuzz", Label: "work", Connector: "github"},
			&conformance.Backend{Client: &http.Client{Transport: twoBodies{commits, tree}}, Credential: fakes.GitHubToken}, testkit.Epoch)
		out, err := github.FileGet.Invoke(c, json.RawMessage(`{`+guidePath+`}`))
		if err != nil {
			return
		}
		rf := out.(github.RepoFile)
		sha := openedSHA(c.Connection(), rf)
		if rf.Path != "docs/guide.md" || rf.Name != "guide.md" || rf.Size < 0 || len(sha) != 40 && len(sha) != 64 ||
			strings.Trim(sha, "0123456789abcdef") != "" || rf.Repo != "kelso-test/widgets" {
			t.Fatalf("lookup answered %+v", rf)
		}
	})
}

// openedSHA is GitHub's blob sha in a file's sealed sha.
func openedSHA(conn kit.Connection, f github.RepoFile) string {
	return conformance.OpenedValue(conn, f.SHA, "github.blob.sha", f.Repo, f.Path)
}

// twoBodies answers the commit list with the first body and every tree with the second.
type twoBodies [2]string

func (b twoBodies) RoundTrip(r *http.Request) (*http.Response, error) {
	body := b[1]
	if strings.HasSuffix(r.URL.Path, "/commits") {
		body = b[0]
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// TestDownloadScopedDataRule: a data rule scoped to a repository applies to a downloaded asset's or
// file's text through the call's repo target (scope: {repo: target.repo}): withheld under kelso-test/widgets, kept
// when the rule names kelso-test/site.
func TestDownloadScopedDataRule(t *testing.T) {
	env := fakes.Start(t)
	for op, input := range map[string]string{
		"github.release.asset.download": assetIn(fakes.GitHubAssetNotes) + `,"deliver":"inline"}`,
		"github.file.download":          `{` + guidePath + `,"deliver":"inline"}`,
	} {
		ctx, o, m := fileCtx(t, env, op)
		res := scopedDownload(t, ctx, o, input)
		if !slices.Equal(res.Target["repo"], []string{"kelso-test/widgets"}) {
			t.Fatalf("%s: targets %v", op, res.Target)
		}
		for value, withheld := range map[string]bool{"kelso-test/widgets": true, "kelso-test/site": false} {
			if got := screenFile(t, m, op, res, "repo", value); strings.Contains(got, "Nightjar") == withheld {
				t.Errorf("%s, rule on repo %s: %s", op, value, got)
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
