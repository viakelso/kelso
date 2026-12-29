package jira_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/atlassian/jira"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// File downloads: atlassian.jira.attachment.list and atlassian.jira.attachment.download against the fake, with the
// service's own mechanism (a 303 from the site to Atlassian's media host).

// fileCtx returns a FileCtx for opID on conn, reaching env with the deployment's credential.
func fileCtx(t *testing.T, env *fakes.Env, conn kit.Connection, opID string) (*conformance.FileCtx, kit.AnyOp, manifest.Manifest) {
	t.Helper()
	m := loadManifest(t)
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	var op kit.AnyOp
	for _, o := range jira.Ops() {
		if o.Definition().ID == opID {
			op = o
		}
	}
	if i < 0 || op == nil {
		t.Fatalf("no op %s", opID)
	}
	b := &conformance.Backend{Client: env.Client(), Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}
	if conn.Config["host"] == fakes.HostJiraServer {
		b = &conformance.Backend{Client: env.Client(), Credential: fakes.JiraServerToken, Variant: "server_pat"}
	}
	c := conformance.NewCtx(context.Background(), m, m.Ops[i], conn, b, testkit.Epoch)
	c.Ops = jira.Ops()
	return &conformance.FileCtx{Ctx: c}, op, m
}

func attInput(issueID, attID, deliver string) string {
	in := `{` + kel + `,"issue":"` + issueID + `","attachment":"` + attID + `"`
	if deliver != "" {
		in += `,"deliver":"` + deliver + `"`
	}
	return in + `}`
}

// TestAttachmentDownloadGolden: the metadata step (atlassian.jira.attachment.list as a declared op read), the binding and the
// file step the op asks for, with the metadata it hands over, for each deliver mode.
func TestAttachmentDownloadGolden(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct{ name, att, deliver string }{
		{"text_metadata", fakes.JiraAttachmentText, ""},
		{"text_inline", fakes.JiraAttachmentText, kit.DeliverInline},
		{"pdf_handle", fakes.JiraAttachmentPDF, kit.DeliverHandle},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, op, _ := fileCtx(t, env, cloudConn, "atlassian.jira.attachment.download")
			in := json.RawMessage(attInput(fakes.JiraIssuePlain, tc.att, tc.deliver))
			desc, err := op.Describe(ctx, in)
			if err != nil {
				t.Fatal(err)
			}
			out, err := op.Invoke(ctx, in)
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
			if b, _ := json.Marshal(out); conformance.FindSignedURL(b) {
				t.Error("a signed URL reached the output")
			}
		})
	}
}

// TestAttachmentBinding: an attachment listed on another issue (of another project) is refused with
// file_not_in_target naming "issue", before any file step; an issue outside the project is not_found.
func TestAttachmentBinding(t *testing.T) {
	env := fakes.Start(t)
	for _, att := range []string{fakes.JiraAttachmentOps, fakes.JiraAttachmentHidden, "39999"} {
		ctx, op, _ := fileCtx(t, env, cloudConn, "atlassian.jira.attachment.download")
		conformance.CheckBinding(t, op, ctx, []byte(attInput(fakes.JiraIssuePlain, att, kit.DeliverHandle)), "issue")
	}
	ctx, op, _ := fileCtx(t, env, cloudConn, "atlassian.jira.attachment.download")
	_, err := op.Invoke(ctx, json.RawMessage(`{"project":"`+fakes.JiraProjectOps+`","issue":"`+fakes.JiraIssuePlain+
		`","attachment":"`+fakes.JiraAttachmentText+`","deliver":"handle"}`))
	if class(err) != "not_found" || len(ctx.Steps) != 0 {
		t.Errorf("issue of another project: %v, steps %d", err, len(ctx.Steps))
	}
}

// TestAttachmentDataCenter: a Data Center connection is refused with upload_unsupported before any request.
func TestAttachmentDataCenter(t *testing.T) {
	env := fakes.Start(t)
	ctx, op, _ := fileCtx(t, env, serverConn, "atlassian.jira.attachment.download")
	_, err := op.Invoke(ctx, json.RawMessage(attInput(fakes.JiraIssuePlain, fakes.JiraAttachmentText, kit.DeliverHandle)))
	if class(err) != "upload_unsupported" || len(ctx.Sent) != 0 || len(ctx.Steps) != 0 {
		t.Errorf("data center: %v, sent %d, steps %d", err, len(ctx.Sent), len(ctx.Steps))
	}
	// The attachment list works on both deployments.
	out, _, err := dcCall(t, env, "atlassian.jira.attachment.list", `{`+issue+`}`)
	if err != nil || len(out.(jira.Attachments).Items) != 2 {
		t.Errorf("data center list: %v %+v", err, out)
	}
}

// TestAttachmentMediaRedirect is the service's mechanism end to end against the fake: the file step's first hop
// goes to the site with the credential, Jira answers 303 to the media host, and the second hop carries no
// credential; the bytes are the attachment's and their length equals the metadata's exact size.
func TestAttachmentMediaRedirect(t *testing.T) {
	env := fakes.Start(t)
	ctx, op, m := fileCtx(t, env, cloudConn, "atlassian.jira.attachment.download")
	if _, err := op.Invoke(ctx, json.RawMessage(attInput(fakes.JiraIssuePlain, fakes.JiraAttachmentPDF, kit.DeliverHandle))); err != nil {
		t.Fatal(err)
	}
	step := ctx.Steps[0]
	body, hops := followFileStep(t, env, m, ctx.Ctx, step.Request)
	if want := "%PDF-1.7\n% fake report\n%%EOF\n"; string(body) != want || int64(len(body)) != step.Meta.Size {
		t.Fatalf("body %q (meta size %d)", body, step.Meta.Size)
	}
	if !slices.Equal(hops, []string{fakes.HostAtlassianCloud, fakes.HostAtlassianMedia}) {
		t.Errorf("hops %v", hops)
	}
	for _, h := range env.FileHeaders(fakes.HostAtlassianMedia) {
		if h.Get("Authorization") != "" || h.Get("Cookie") != "" {
			t.Error("the media host received a credential")
		}
	}
	// A broker that kept the site's credential on the redirect is refused by the media host.
	hop := firstHop(t, env, m, ctx.Ctx, step.Request)
	loc := hop.Header.Get("Location")
	_ = hop.Body.Close()
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, loc, nil)
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(fakes.JiraCloudCredential)))
	resp, err := noRedirect(env).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("media host with a credential: %d", resp.StatusCode)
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
	req.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(fakes.JiraCloudCredential)))
	resp, err := noRedirect(env).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// followFileStep runs a file step as 25 Following redirects says, for this manifest: redirects followed only to a
// declared files host (https, no userinfo), at most files.max_hops of them, never with the credential once a hop
// left the fence. It returns the body and the host of every hop. This follower is the test's own, so "the media host
// received no credential" holds by construction; the broker's own following is tested in the broker. What
// this file shows is the service side: the media host refuses a credentialed request (TestAttachmentMediaRedirect).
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
		if err != nil || u.Scheme != "https" || u.User != nil {
			t.Fatalf("redirect refused: %v", err)
		}
		if !onFileHost(m, u) {
			t.Fatalf("redirect to an undeclared host %s", u.Host)
		}
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, u.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		if a := resp.Request.Header.Get("Accept"); a != "" {
			req.Header.Set("Accept", a)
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

// onFileHost reports whether u lies under a cred: none files host of m (the only kind this manifest declares).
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

// TestAttachmentFilesLint: the files section and the download op pass the conformance kit's files lint (fence
// coverage of the files hosts and of the file route's first hop) and the manifest's own lint.
func TestAttachmentFilesLint(t *testing.T) {
	m := loadManifest(t)
	for _, p := range conformance.LintFiles(m) {
		t.Error(p)
	}
	o := m.Ops[slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "atlassian.jira.attachment.download" })]
	if !manifest.IsDownload(o) || o.File.Binding != manifest.BindingMetadata || !slices.Equal(o.Reads, []string{"atlassian.jira.attachment.list"}) {
		t.Errorf("download op %+v", o)
	}
	if m.FileMaxHops() != 2 || m.FileMaxBytes() != manifest.DefaultMaxBytes {
		t.Errorf("max hops %d, max bytes %d", m.FileMaxHops(), m.FileMaxBytes())
	}
}

// FuzzAttachmentList: whatever Jira answers for the issue, the list op neither panics nor returns an attachment
// whose id isn't a canonical Jira id or a negative size.
func FuzzAttachmentList(f *testing.F) {
	f.Add(`{"id":"10101","key":"KEL-1","fields":{"project":{"id":"10000"},"attachment":[{"id":"30001","filename":"a","size":3,"mimeType":"text/plain"}]}}`)
	f.Add(`{"id":"10101","fields":{"project":{"id":"10000"},"attachment":[{"id":30002,"filename":"","size":-1},{"id":"0030001"},{"id":null}]}}`)
	f.Add(`{"id":"10101","fields":{"project":{"id":"10000"},"attachment":"x"}}`)
	f.Fuzz(func(t *testing.T, body string) {
		m := loadManifest(t)
		i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == "atlassian.jira.attachment.list" })
		c := conformance.NewCtx(context.Background(), m, m.Ops[i], cloudConn, &conformance.Backend{
			Client: &http.Client{Transport: fixedBody(body)}, Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
		out, err := jira.AttachmentList.Invoke(c, json.RawMessage(`{`+issue+`}`))
		if err != nil {
			return
		}
		for _, a := range out.(jira.Attachments).Items {
			if a.ID == "" || a.ID[0] == '0' || strings.Trim(a.ID, "0123456789") != "" {
				t.Fatalf("attachment id %q", a.ID)
			}
			if a.Size != nil && *a.Size < 0 {
				t.Fatalf("size %d", *a.Size)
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

// TestDownloadScopedDataRule: a data rule scoped to a project applies to an attachment's text through
// the call's project target (scope: {project: target.project}): withheld under the attachment's project, kept when
// the rule names another project.
func TestDownloadScopedDataRule(t *testing.T) {
	env := fakes.Start(t)
	ctx, op, m := fileCtx(t, env, cloudConn, "atlassian.jira.attachment.download")
	res := scopedDownload(t, ctx, op, attInput(fakes.JiraIssuePlain, fakes.JiraAttachmentText, kit.DeliverInline))
	project := res.Target["project"]
	if len(project) != 1 {
		t.Fatalf("targets %v", res.Target)
	}
	for value, withheld := range map[string]bool{project[0]: true, "99999": false} {
		if got := screenFile(t, m, "atlassian.jira.attachment.download", res, "project", value); strings.Contains(got, "Nightjar") == withheld {
			t.Errorf("rule on project %s: %s", value, got)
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
