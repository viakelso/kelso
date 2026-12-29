package linear

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// Uploaded files. The conformance suite (conformance_test.go) runs the metadata step and the refusals before
// any file step with a plain Ctx; these tests run linear.upload.download with the conformance kit's FileCtx, which
// records the file step (kit.Download) as the gateway's file runtime receives it, against the Linear fake.

func uploadsManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	raw, err := manifests.Get("linear", 1)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw.JSON))
	dec.DisallowUnknownFields()
	var m manifest.Manifest
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

type uploadWorld struct {
	env                     *fakes.Env
	m                       manifest.Manifest
	inDesc, inComment, inAt string // upload URLs referenced from ENG-1
	onOther                 string // an upload referenced from ENG-2 only
}

func newUploadWorld(t *testing.T) *uploadWorld {
	env := fakes.Start(t)
	l := env.Linear
	w := &uploadWorld{env: env, m: uploadsManifest(t)}
	w.inDesc = l.PutUpload(fakes.LinearUpload{Name: "trace%20log.txt", Type: "text/plain", Data: []byte("trace\n")})
	w.inComment = l.PutUpload(fakes.LinearUpload{Name: "screenshot.png", Type: "image/png", Data: []byte("\x89PNG\r\n")})
	w.inAt = l.PutUpload(fakes.LinearUpload{Name: "spec.pdf", Type: "application/pdf", Data: []byte("%PDF-1.7\n")})
	w.onOther = l.PutUpload(fakes.LinearUpload{Name: "other.txt", Type: "text/plain", Data: []byte("other\n")})
	l.AppendDescription("ENG-1", "\n\nLog: [trace log.txt]("+w.inDesc+")")
	l.AddComment("ENG-1", fakes.LinearBob, "Here: "+w.inComment+".")
	l.AddAttachment("ENG-1", w.inAt, fakes.LinearAlice)
	l.AppendDescription("ENG-2", "\n"+w.onOther)
	return w
}

func (w *uploadWorld) ctx(t *testing.T, op string) *conformance.FileCtx {
	t.Helper()
	for _, o := range w.m.Ops {
		if o.ID == op {
			c := conformance.NewCtx(t.Context(), w.m, o, kit.Connection{ID: "con_linear", Connector: "linear", Label: "work"},
				&conformance.Backend{Client: w.env.Client(), Credential: fakes.LinearToken, Variant: "oauth_app"}, testkit.Epoch)
			c.Ops = Ops()
			return &conformance.FileCtx{Ctx: c}
		}
	}
	t.Fatalf("no op %s", op)
	return nil
}

func (w *uploadWorld) download(t *testing.T, issue, u string) (*conformance.FileCtx, kit.FileResult, error) {
	t.Helper()
	c := w.ctx(t, "linear.upload.download")
	in, _ := json.Marshal(map[string]string{"issue": issue, "url": u, "deliver": "handle"})
	out, err := UploadDownload.Invoke(c, in)
	for _, v := range c.Violations {
		t.Errorf("violation: %s", v)
	}
	if err != nil {
		return c, kit.FileResult{}, err
	}
	return c, out.(kit.FileResult), nil
}

// firstHop is the URL of a file step's first request: the file host's base and the route's filled path.
func (w *uploadWorld) firstHop(t *testing.T, step conformance.FileStep) string {
	t.Helper()
	var route manifest.Route
	for _, o := range w.m.Ops {
		if o.ID == "linear.upload.download" {
			route, _ = manifest.FileRoute(o)
		}
	}
	base, ok := conformance.FileHostBase(w.m, route.Host)
	if route.Host != "linear-uploads" || !ok {
		t.Fatalf("route %+v", route)
	}
	p := step.Request.PathParams
	path := "/" + url.PathEscape(p["org"]) + "/" + url.PathEscape(p["file"]) + "/" + escapeName(strings.Split(p["name"], "/"))
	if !conformance.MatchFileTemplate(route.Path, path) {
		t.Fatalf("%s does not match %s", path, route.Path)
	}
	return strings.TrimSuffix(base, "/") + path
}

// TestUploadsListed: linear.issue.uploads lists the uploads of the description, the attachments and the comments,
// each with its author and a download reference, and nothing of another issue.
func TestUploadsListed(t *testing.T) {
	w := newUploadWorld(t)
	c := w.ctx(t, "linear.issue.uploads")
	out, err := IssueUploads.Invoke(c, []byte(`{"issue":"ENG-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	ups := out.(Uploads)
	got := map[string]Upload{}
	for _, u := range ups.Uploads {
		got[u.URL] = u
	}
	is, _ := w.env.Linear.Issue("ENG-1")
	for u, want := range map[string]Upload{
		w.inDesc:    {Name: "trace log.txt", Source: "description", Author: is.Creator},
		w.inComment: {Name: "screenshot.png", Source: "comment", Author: fakes.LinearBob},
		w.inAt:      {Name: "spec.pdf", Source: "attachment", Author: fakes.LinearAlice},
	} {
		g, ok := got[u]
		if !ok || g.Name != want.Name || g.Source != want.Source || g.Author != want.Author || g.Download == nil ||
			g.Download.Op != "linear.upload.download" || g.Download.Args["url"] != u {
			t.Errorf("%s: %+v", u, g)
		}
	}
	if len(ups.Uploads) != 3 || ups.Team != "ENG" || ups.Issue != "ENG-1" {
		t.Fatalf("uploads = %+v", ups)
	}
}

// TestUploadFirstHopOnUploadsHost: the file step's first hop is the upload URL on uploads.linear.app, the inject
// host; the fake serves it with the connection's credential and refuses it without. The metadata step is one
// declared read of linear.issue.uploads; Linear gives no size or type.
func TestUploadFirstHopOnUploadsHost(t *testing.T) {
	w := newUploadWorld(t)
	for _, u := range []string{w.inDesc, w.inComment, w.inAt} {
		c, out, err := w.download(t, "ENG-1", u)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		if len(c.Reads) != 1 || c.Reads[0] != "linear.issue.uploads POST /graphql" || len(c.Steps) != 1 {
			t.Fatalf("reads %v, steps %d", c.Reads, len(c.Steps))
		}
		hop := w.firstHop(t, c.Steps[0])
		if hop != u {
			t.Fatalf("first hop %s, want %s", hop, u)
		}
		meta := c.Steps[0].Meta
		if meta.Size != -1 || meta.Type != "" || meta.Version != "" || meta.Item == nil || meta.Item.Key != "ENG-1" ||
			meta.Item.Type != "linear.issue" || out.File.Size != nil {
			t.Fatalf("meta %+v, output %+v", meta, out.File)
		}
	}
	h := w.m.Files.Hosts[0]
	if h.ID != "linear-uploads" || h.Host != fakes.HostLinearUploads || h.Cred != manifest.CredInject || w.m.FileMaxHops() != 0 {
		t.Fatalf("files = %+v", w.m.Files)
	}

	get := func(auth string) (int, string) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, w.inDesc, nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := w.env.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if st, body := get("Bearer " + fakes.LinearToken); st != 200 || body != "trace\n" {
		t.Fatalf("with the token: %d %q", st, body)
	}
	if st, body := get(fakes.LinearAPIKey); st != 200 || body != "trace\n" {
		t.Fatalf("with the API key: %d %q", st, body)
	}
	if st, _ := get(""); st != http.StatusUnauthorized {
		t.Fatalf("without a credential: %d", st)
	}
}

// TestUploadNotOnIssue: a URL the issue doesn't reference (another issue's, or one nowhere) is file_not_in_target
// naming issue, before any file step; a URL on another host, or not an upload path, is invalid input.
func TestUploadNotOnIssue(t *testing.T) {
	w := newUploadWorld(t)
	for _, u := range []string{w.onOther, strings.Replace(w.inDesc, "8009", "8008", 1)} {
		in, _ := json.Marshal(map[string]string{"issue": "ENG-1", "url": u, "deliver": "inline"})
		conformance.CheckBinding(t, UploadDownload, w.ctx(t, "linear.upload.download"), in, "issue")
	}
	if _, _, err := w.download(t, "ENG-2", w.onOther); err != nil {
		t.Fatalf("the other issue's own upload: %v", err)
	}
	for _, u := range []string{
		strings.Replace(w.inDesc, "uploads.linear.app", "uploads.linear.app.evil.example", 1),
		strings.Replace(w.inDesc, "https://", "http://", 1),
		strings.Replace(w.inDesc, "https://", "https://x:y@", 1),
		"https://uploads.linear.app/" + fakes.LinearOrgID + "/..%2F..%2Fgraphql/x",
		"https://uploads.linear.app/" + fakes.LinearOrgID,
	} {
		c, _, err := w.download(t, "ENG-1", u)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != "invalid_input" || len(c.Steps) != 0 || len(c.Sent) != 0 {
			t.Errorf("%s: %v, steps %d, sent %d", u, err, len(c.Steps), len(c.Sent))
		}
	}
}

// TestNoSignedURLsAndNoExpiryHeader: the connector never sends public-file-urls-expire-in, so Linear never
// signs its file URLs into bearer links; and a signed URL that an issue's text holds anyway (someone pasted one)
// reaches no output, record or file step: its query is dropped.
func TestNoSignedURLsAndNoExpiryHeader(t *testing.T) {
	w := newUploadWorld(t)
	p, _ := parseUpload(w.inComment)
	signed := conformance.SignedURLCanary(fakes.HostLinearUploads, "/"+p.key())
	w.env.Linear.AddComment("ENG-1", fakes.LinearOutsider, "signed: "+signed)

	lc := w.ctx(t, "linear.issue.uploads")
	out, err := IssueUploads.Invoke(lc, []byte(`{"issue":"ENG-1"}`))
	if err != nil {
		t.Fatal(err)
	}
	c, res, err := w.download(t, "ENG-1", signed)
	if err != nil {
		t.Fatal(err)
	}
	ob, _ := json.Marshal(out)
	rb, _ := json.Marshal(res)
	sb, _ := json.Marshal(append(lc.Sent, c.Sent...))
	stb, _ := json.Marshal(c.Steps)
	if conformance.FindSignedURL(ob, rb, sb, stb) {
		t.Fatal("a signed URL reached an output, a record or the file step")
	}
	for _, s := range append(lc.Sent, c.Sent...) {
		for k := range s.Header {
			if strings.EqualFold(k, "public-file-urls-expire-in") {
				t.Fatal("public-file-urls-expire-in was sent")
			}
		}
	}
	for _, st := range c.Steps {
		if st.Request.Header.Get("public-file-urls-expire-in") != "" || len(st.Request.Header) != 0 {
			t.Fatalf("file step headers %v", st.Request.Header)
		}
	}
	for _, r := range w.env.Requests(fakes.HostLinear) {
		if r.Header.Get("Public-File-Urls-Expire-In") != "" {
			t.Fatal("the fake received public-file-urls-expire-in")
		}
	}
	for _, o := range w.m.Ops {
		if o.ID == "linear.upload.download" && len(c.Steps) == 1 {
			if _, err := kit.Prepare(o, w.m.Headers, w.m.Limits, kit.NewRequest("GET", "/{org}/{file}/{name+}",
				kit.PathParam("org", p.Org), kit.PathParam("file", p.File), kit.PathParam("name", "a.png"),
				kit.Header("public-file-urls-expire-in", "3600"))); err == nil {
				t.Fatal("the manifest lets a request carry public-file-urls-expire-in")
			}
		}
	}
}

// TestParseUpload pins upload URL parsing.
func TestParseUpload(t *testing.T) {
	org, file := fakes.LinearOrgID, "00000000-0000-4000-8009-000000000001"
	base := "https://uploads.linear.app/" + org + "/" + file
	for _, c := range []struct {
		url  string
		name []string
	}{
		{base + "/a.png", []string{"a.png"}},
		{base + "/a%20b.png?signature=x#f", []string{"a b.png"}},
		{base + "/" + file, []string{file}},
		{base + "/dir/a.png", []string{"dir", "a.png"}},
		{base + "/a%2Fb", nil},
		{base + "/..", nil},
		{base + "/%2E%2E", nil},
		{base + "/a%5Cb", nil},
		{base + "/a%2541", nil},
		{base + "//a", nil},
		{base, nil},
		{"https://uploads.linear.app/0000000A-0000-4000-8001-000000000001/" + file + "/a", nil},
		{"https://UPLOADS.linear.app/" + org + "/" + file + "/a", nil},
		{"https://uploads.linear.app:443/" + org + "/" + file + "/a", nil},
		{"https://u@uploads.linear.app/" + org + "/" + file + "/a", nil},
		{"http://uploads.linear.app/" + org + "/" + file + "/a", nil},
		{"https://api.linear.app/" + org + "/" + file + "/a", nil},
	} {
		p, ok := parseUpload(c.url)
		if ok != (c.name != nil) || ok && (p.Org != org || p.File != file || strings.Join(p.Name, "/") != strings.Join(c.name, "/")) {
			t.Errorf("%s: %+v %v", c.url, p, ok)
		}
	}
}

// FuzzParseUpload: parsing never panics, and whatever it accepts builds a path the file route matches.
func FuzzParseUpload(f *testing.F) {
	f.Add("https://uploads.linear.app/00000000-0000-4000-8001-000000000001/00000000-0000-4000-8009-000000000001/a.png")
	f.Add("https://uploads.linear.app/00000000-0000-4000-8001-000000000001/00000000-0000-4000-8009-000000000001/%2e%2e")
	f.Add("Log: [x](https://uploads.linear.app/a/b/c) https://uploads.linear.app/x")
	f.Fuzz(func(t *testing.T, raw string) {
		if p, ok := parseUpload(raw); ok {
			path := "/" + p.Org + "/" + p.File + "/" + escapeName(p.Name)
			if !conformance.MatchFileTemplate("/{org}/{file}/{name+}", path) {
				t.Fatalf("accepted %q builds %s", raw, path)
			}
		}
		c := &uploadsCollector{issue: "ENG-1", seen: map[string]bool{}}
		c.text(raw, "description", "")
		for _, u := range c.out {
			if _, ok := parseUpload(u.URL); !ok || u.Name == "" || strings.ContainsAny(u.Name, "\x00\r\n") {
				t.Fatalf("listed %+v", u)
			}
		}
	})
}

// TestUploadWithheldMetadata: linear.upload.download reads its metadata through kit.ReadOp, so a metadata read the
// gateway refuses (withheld_by_filter by a data rule on the issue's text) stops the download with that very error,
// before any file step or request.
func TestUploadWithheldMetadata(t *testing.T) {
	w := newUploadWorld(t)
	refused := &refusingReads{FileCtx: w.ctx(t, "linear.upload.download")}
	in, _ := json.Marshal(map[string]string{"issue": "ENG-1", "url": w.inDesc, "deliver": "handle"})
	_, err := UploadDownload.Invoke(refused, in)
	if ce := (*kit.CallError)(nil); !errors.As(err, &ce) || ce != errWithheld || len(refused.Steps) != 0 || len(refused.Sent) != 0 {
		t.Fatalf("refused metadata read: %v, steps %d, sent %d", err, len(refused.Steps), len(refused.Sent))
	}
}

// errWithheld is the refusal refusingReads returns; the op must return it unchanged.
var errWithheld = &kit.CallError{Code: "withheld_by_filter", Reason: "withheld by a content filter"}

// refusingReads is a FileCtx whose gateway refuses every declared read.
type refusingReads struct{ *conformance.FileCtx }

func (r *refusingReads) ReadOp(string, json.RawMessage) (json.RawMessage, error) {
	return nil, errWithheld
}

// TestTeamScopedRuleReachesDownload: the gateway fills kit.FileResult.Target from the
// descriptor, and linear.upload.download's field map scopes the file's name and text by target.team, so a data rule
// scoped to the team withholds them; a rule for another team, a result without the target, or the field map
// without the scope leave them alone. The result is screened by the real content filter with the real field map.
func TestTeamScopedRuleReachesDownload(t *testing.T) {
	w := newUploadWorld(t)
	_, res, err := w.download(t, "ENG-1", w.inDesc)
	if err != nil {
		t.Fatal(err)
	}
	res.Content = kit.FileContent{Deliver: kit.DeliverInline, Text: "trace: request 7 failed"}
	fm := w.op(t).Content
	if fm.Scope["team"] != "target.team" {
		t.Fatalf("scope = %v", fm.Scope)
	}
	screened := func(scope string, target map[string][]string) kit.FileResult {
		t.Helper()
		r := res
		r.Target = target
		doc, _ := json.Marshal(r)
		conn := screen.Connection{ID: "con_linear", Label: "work", Connector: "linear", Mode: "enforce",
			Rules: append(filter.DefaultRules(), screen.DataRule{Name: "scoped",
				Match: screen.Match{Scope: map[string]string{"team": scope}}, Action: screen.ActionWithhold})}
		out := filter.New().Run(t.Context(), conn, screen.Op{ID: "linear.upload.download", Version: 1, PrincipalKind: "agent"}, *fm, doc)
		var got kit.FileResult
		if err := json.Unmarshal(out.Response.JSON, &got); err != nil {
			t.Fatalf("screened %s: %v", out.Response.JSON, err)
		}
		return got
	}
	in := map[string][]string{"team": {"ENG"}, "issue": {"ENG-1"}}
	if got := screened("ENG", in); got.Content.Text == res.Content.Text || got.File.Name == res.File.Name {
		t.Errorf("a rule scoped to the call's team did not reach the file: %+v", got)
	}
	for name, tc := range map[string]struct {
		scope  string
		target map[string][]string
	}{
		"another team": {"OPS", in},
		"no target":    {"ENG", nil},
	} {
		if got := screened(tc.scope, tc.target); got.Content.Text != res.Content.Text || got.File.Name != res.File.Name {
			t.Errorf("%s: the rule changed the file: %+v", name, got)
		}
	}
	unscoped := *fm
	unscoped.Scope = nil
	fm = &unscoped
	if got := screened("ENG", in); got.Content.Text != res.Content.Text {
		t.Errorf("an unscoped field map applied the team rule: %+v", got)
	}
}

func (w *uploadWorld) op(t *testing.T) manifest.Op {
	t.Helper()
	for _, o := range w.m.Ops {
		if o.ID == "linear.upload.download" {
			return o
		}
	}
	t.Fatal("no linear.upload.download")
	return manifest.Op{}
}

// TestUploadsTruncated: past the comments one query reads (the first 100), linear.issue.uploads can't say how many
// uploads there are: truncated names uploads with null; within them nothing is named.
func TestUploadsTruncated(t *testing.T) {
	w := newUploadWorld(t)
	read := func() Uploads {
		t.Helper()
		out, err := IssueUploads.Invoke(w.ctx(t, "linear.issue.uploads"), []byte(`{"issue":"ENG-1"}`))
		if err != nil {
			t.Fatal(err)
		}
		return out.(Uploads)
	}
	if ups := read(); ups.Truncated != nil {
		t.Fatalf("three uploads: truncated %v", ups.Truncated)
	}
	for range 100 {
		w.env.Linear.AddComment("ENG-1", fakes.LinearBob, "more")
	}
	if n, ok := read().Truncated["uploads"]; !ok || n != nil {
		t.Errorf("101 comments: truncated uploads %v, %v; want null", n, ok)
	}
}
