package slack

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

// File downloads. The conformance suite (slack_test.go) runs the metadata step and the refusals before any
// file step with a plain Ctx; these tests run slack.file.download with the conformance kit's FileCtx, which records
// the file step (kit.Download) the way the gateway's file runtime receives it, against the Slack fake.

func fileManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	raw, err := manifests.Get(ID, Major)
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

type fileWorld struct {
	env *fakes.Env
	m   manifest.Manifest
	b   *conformance.Backend
}

func newFileWorld(t *testing.T, token string) *fileWorld {
	env := fakes.Start(t)
	return &fileWorld{env: env, m: fileManifest(t),
		b: &conformance.Backend{Client: env.Client(), Credential: token, Variant: "token"}}
}

func (w *fileWorld) ctx(t *testing.T, op string) *conformance.FileCtx {
	t.Helper()
	for _, o := range w.m.Ops {
		if o.ID == op {
			c := conformance.NewCtx(t.Context(), w.m, o, kit.Connection{ID: "con_slack", Connector: ID, Label: "work"},
				w.b, testkit.Epoch)
			c.Ops = Connector().Ops
			return &conformance.FileCtx{Ctx: c}
		}
	}
	t.Fatalf("no op %s", op)
	return nil
}

func (w *fileWorld) download(t *testing.T, channel, file string) (*conformance.FileCtx, kit.FileResult, error) {
	t.Helper()
	c := w.ctx(t, "slack.file.download")
	out, err := FileDownload.Invoke(c, []byte(`{"channel":"`+channel+`","file":"`+file+`","deliver":"handle"}`))
	for _, v := range c.Violations {
		t.Errorf("violation: %s", v)
	}
	if err != nil {
		return c, kit.FileResult{}, err
	}
	return c, out.(kit.FileResult), nil
}

// firstHop is the URL of a file step's first request: the file host's base and the route's filled path.
func firstHop(t *testing.T, m manifest.Manifest, step conformance.FileStep) string {
	t.Helper()
	route, ok := manifest.FileRoute(opOf(t, m, "slack.file.download"))
	if !ok || route.Host != "slack-files" {
		t.Fatalf("file route %+v", route)
	}
	base, ok := conformance.FileHostBase(m, route.Host)
	if !ok {
		t.Fatal("no base for slack-files")
	}
	name := strings.Split(step.Request.PathParams["name"], "/")
	for i := range name {
		name[i] = url.PathEscape(name[i])
	}
	path := "/files-pri/" + url.PathEscape(step.Request.PathParams["file_ref"]) + "/download/" + strings.Join(name, "/")
	if !conformance.MatchFileTemplate(route.Path, path) {
		t.Fatalf("path %s does not match %s", path, route.Path)
	}
	return strings.TrimSuffix(base, "/") + path
}

func opOf(t *testing.T, m manifest.Manifest, id string) manifest.Op {
	t.Helper()
	for _, o := range m.Ops {
		if o.ID == id {
			return o
		}
	}
	t.Fatalf("no op %s", id)
	return manifest.Op{}
}

// TestDownloadFirstHopOnFilesHost: the file step's first hop is url_private_download on files.slack.com, the
// inject host, and the fake serves the bytes there to the connection's token only (Slack answers anything else with
// a sign-in page). The metadata step is one declared read of slack.file.info.
func TestDownloadFirstHopOnFilesHost(t *testing.T) {
	w := newFileWorld(t, fakes.SlackUserToken)
	c, out, err := w.download(t, fakes.SlackGeneral, fakes.SlackFileReport)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Reads) != 1 || c.Reads[0] != "slack.file.info GET /files.info" {
		t.Fatalf("reads = %v", c.Reads)
	}
	if len(c.Steps) != 1 {
		t.Fatalf("steps = %d", len(c.Steps))
	}
	step := c.Steps[0]
	hop := firstHop(t, w.m, step)
	want := "https://" + fakes.HostSlackFiles + "/files-pri/" + fakes.SlackTeamID + "-" + fakes.SlackFileReport + "/download/report.txt"
	if hop != want {
		t.Fatalf("first hop %s, want %s", hop, want)
	}
	meta := step.Meta
	if meta.Name != "report.txt" || meta.Size != int64(len(fakes.SlackFileReportText)) || meta.Type != "text/plain" ||
		meta.Author != fakes.SlackUserID || meta.Version != "1768469400" ||
		meta.Item == nil || *meta.Item != (kit.FileItem{Type: "slack.file", ID: fakes.SlackFileReport}) {
		t.Fatalf("meta = %+v", meta)
	}
	if out.File.Name != "report.txt" || out.File.Size == nil || *out.File.Size != meta.Size {
		t.Fatalf("output = %+v", out)
	}
	h := w.m.Files.Hosts[0]
	if h.ID != "slack-files" || h.Host != fakes.HostSlackFiles || h.Cred != manifest.CredInject {
		t.Fatalf("files host = %+v", h)
	}

	// The mechanism, as the broker would send it: the token on the first hop gets the bytes; none gets HTML.
	get := func(token string) (int, string, string) {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, hop, nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := w.env.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, resp.Header.Get("Content-Type"), string(b)
	}
	if st, ct, body := get(fakes.SlackUserToken); st != 200 || ct != "text/plain" || body != fakes.SlackFileReportText {
		t.Fatalf("with the token: %d %s %q", st, ct, body)
	}
	if _, ct, body := get(""); !strings.HasPrefix(ct, "text/html") || body == fakes.SlackFileReportText {
		t.Fatalf("without the token: %s %q", ct, body)
	}
}

// TestDownloadRefusals: an external file is file_external, a file of another channel file_not_in_target naming
// channel, and a hostile url_private_download (another host, an encoded slash, a dot segment, another file's ref)
// file_external, each before any file step.
func TestDownloadRefusals(t *testing.T) {
	w := newFileWorld(t, fakes.SlackUserToken)
	if c, _, err := w.download(t, fakes.SlackGeneral, fakes.SlackFileExternal); !isCode(err, "file_external") || len(c.Steps) != 0 {
		t.Errorf("external: %v, steps %d", err, len(c.Steps))
	}
	conformance.CheckBinding(t, FileDownload, w.ctx(t, "slack.file.download"),
		[]byte(`{"channel":"`+fakes.SlackGeneral+`","file":"`+fakes.SlackFileBudget+`","deliver":"inline"}`), "channel")

	hostile := []fakes.SlackFile{
		{ID: "F0HOSTILE1", URLHost: "files.slack.com.evil.example"},
		{ID: "F0HOSTILE2", URLName: "a%2F..%2Fapi"},
		{ID: "F0HOSTILE3", URLName: ".."},
		{ID: "F0HOSTILE4", URLName: "x%5Cy"},
	}
	for _, f := range hostile {
		f.Name, f.Mimetype, f.User, f.Created, f.Channels, f.Data = "a.txt", "text/plain", fakes.SlackUserID, 1768469400,
			[]string{fakes.SlackGeneral}, []byte("x")
		w.env.Slack.PutFile(f)
		if c, _, err := w.download(t, fakes.SlackGeneral, f.ID); !isCode(err, "file_external") || len(c.Steps) != 0 {
			t.Errorf("%s: %v, steps %d", f.ID, err, len(c.Steps))
		}
	}
}

func isCode(err error, code string) bool {
	var ce *kit.CallError
	return errors.As(err, &ce) && string(ce.Code) == code
}

// TestDownloadPath pins url_private_download parsing.
func TestDownloadPath(t *testing.T) {
	const id = "F0KELSORPT"
	for _, c := range []struct {
		url, ref, name string
		ok             bool
	}{
		{"https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/report.txt", "T0KELSO01-F0KELSORPT", "report.txt", true},
		{"https://files.slack.com/files-pri/E0KELSO01-F0KELSORPT/download/a%20b%28c%29.pdf", "E0KELSO01-F0KELSORPT", "a b(c).pdf", true},
		{"https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/report.txt?origin_team=T0", "T0KELSO01-F0KELSORPT", "report.txt", true},
		{"https://files.slack.com/files-pri/T0KELSO01-F0OTHERFIL/download/report.txt", "", "", false},
		{"http://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/report.txt", "", "", false},
		{"https://user:pw@files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/report.txt", "", "", false},
		{"https://files.slack.com:8443/files-pri/T0KELSO01-F0KELSORPT/download/report.txt", "", "", false},
		{"https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/a/b.txt", "", "", false},
		{"https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/%2E%2E", "", "", false},
		{"https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/a%25b", "T0KELSO01-F0KELSORPT", "a%b", true},
		{"https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/a%2541", "", "", false},
		{"https://files.slack.com/files-tmb/T0KELSO01-F0KELSORPT/download/report.txt", "", "", false},
		{"https://FILES.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/report.txt", "", "", false},
		{"https://docs.example.net/d/design.doc", "", "", false},
		{"", "", "", false},
	} {
		ref, name, ok := downloadPath(c.url, id)
		if ok != c.ok || ref != c.ref || name != c.name {
			t.Errorf("%s: %q %q %v, want %q %q %v", c.url, ref, name, ok, c.ref, c.name, c.ok)
		}
	}
}

// FuzzDownloadPath: parsing never panics, and whatever it accepts is a path the file route matches, on its file
// host, for the file asked for.
func FuzzDownloadPath(f *testing.F) {
	f.Add("https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/report.txt")
	f.Add("https://files.slack.com/files-pri/T0KELSO01-F0KELSORPT/download/%2e%2e")
	f.Add("https://files.slack.com/files-pri/T0-F0KELSORPT/download/x%00y")
	f.Fuzz(func(t *testing.T, raw string) {
		ref, name, ok := downloadPath(raw, "F0KELSORPT")
		if !ok {
			return
		}
		if !strings.HasSuffix(ref, "-F0KELSORPT") || !kit.PlainSegment(name) {
			t.Fatalf("accepted %q: %q %q", raw, ref, name)
		}
		p := "/files-pri/" + url.PathEscape(ref) + "/download/" + url.PathEscape(name)
		if !conformance.MatchFileTemplate("/files-pri/{file_ref}/download/{name+}", p) {
			t.Fatalf("accepted %q builds %s", raw, p)
		}
	})
}

// TestProjectFiles: a message's files become references to slack.file.download in its channel; deleted, hidden and
// malformed ones are left out, and an external file gets no download reference.
func TestProjectFiles(t *testing.T) {
	var cut kit.Truncated
	got := projectFiles("C0KELSOGEN", []slackMessageFile{
		{ID: "F0KELSORPT", Name: "report.txt"},
		{ID: "F0KELSOEXT", Name: "design.doc", IsExternal: true},
		{ID: "F0KELSODEL", Mode: "tombstone"},
		{ID: "F0KELSOHID", Mode: "hidden_by_limit"},
		{ID: "https://files.slack.com/x", Name: "x"},
	}, &cut)
	b, _ := json.Marshal(got)
	want := `[{"id":"F0KELSORPT","name":"report.txt","download":{"op":"slack.file.download","args":{"channel":"C0KELSOGEN","file":"F0KELSORPT"}}},{"id":"F0KELSOEXT","name":"design.doc"}]`
	if string(b) != want {
		t.Fatalf("files = %s", b)
	}
	if n, ok := cut["files"]; !ok || n == nil || *n != 4 { // the hidden one and the one without an id; the deleted isn't counted
		t.Fatalf("cut = %v", cut)
	}
	if projectFiles("C0KELSOGEN", nil, &cut) != nil {
		t.Fatal("no files projects a field")
	}
}

// TestDownloadWithheldMetadata: slack.file.download reads its metadata through kit.ReadOp, so a metadata read the
// gateway refuses (withheld_by_filter by a data rule on the file's name or title) stops the download with that
// very error, before any file step or request.
func TestDownloadWithheldMetadata(t *testing.T) {
	w := newFileWorld(t, fakes.SlackUserToken)
	refused := &refusingReads{FileCtx: w.ctx(t, "slack.file.download")}
	_, err := FileDownload.Invoke(refused,
		[]byte(`{"channel":"`+fakes.SlackGeneral+`","file":"`+fakes.SlackFileReport+`","deliver":"handle"}`))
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

// TestSizeOf: a size Slack doesn't state is unknown (-1), never an exact 0.
func TestSizeOf(t *testing.T) {
	n, z, neg := int64(42), int64(0), int64(-5)
	for _, tt := range []struct {
		in   *int64
		want int64
	}{{nil, -1}, {&n, 42}, {&z, 0}, {&neg, -1}} {
		if got := sizeOf(tt.in); got != tt.want {
			t.Errorf("sizeOf(%v) = %d, want %d", tt.in, got, tt.want)
		}
	}
}

// TestChannelScopedRuleReachesDownload: the gateway fills kit.FileResult.Target from
// the descriptor, and slack.file.download's field map scopes the file's name and text by target.channel, so a data
// rule scoped to the conversation withholds them; a rule for another conversation, or a result without the
// target, leaves them alone. The result is screened by the real content filter with the real field map.
func TestChannelScopedRuleReachesDownload(t *testing.T) {
	w := newFileWorld(t, fakes.SlackUserToken)
	_, res, err := w.download(t, fakes.SlackGeneral, fakes.SlackFileReport)
	if err != nil {
		t.Fatal(err)
	}
	res.Content = kit.FileContent{Deliver: kit.DeliverInline, Text: fakes.SlackFileReportText}
	fm := opOf(t, w.m, "slack.file.download").Content
	if fm.Scope["channel"] != "target.channel" {
		t.Fatalf("scope = %v", fm.Scope)
	}
	screened := func(scope string, target map[string][]string) kit.FileResult {
		t.Helper()
		r := res
		r.Target = target
		doc, _ := json.Marshal(r)
		conn := screen.Connection{ID: "con_slack", Label: "work", Connector: ID, Mode: "enforce",
			Rules: append(filter.DefaultRules(), screen.DataRule{Name: "scoped",
				Match: screen.Match{Scope: map[string]string{"channel": scope}}, Action: screen.ActionWithhold})}
		out := filter.New().Run(t.Context(), conn, screen.Op{ID: "slack.file.download", Version: 1, PrincipalKind: "agent"}, *fm, doc)
		var got kit.FileResult
		if err := json.Unmarshal(out.Response.JSON, &got); err != nil {
			t.Fatalf("screened %s: %v", out.Response.JSON, err)
		}
		return got
	}
	in := map[string][]string{"channel": {fakes.SlackGeneral}}
	if got := screened(fakes.SlackGeneral, in); got.Content.Text == res.Content.Text || got.File.Name == res.File.Name {
		t.Errorf("a rule scoped to the call's channel did not reach the file: %+v", got)
	}
	for name, tc := range map[string]struct {
		scope  string
		target map[string][]string
	}{
		"another channel": {fakes.SlackFinance, in},
		"no target":       {fakes.SlackGeneral, nil},
	} {
		if got := screened(tc.scope, tc.target); got.Content.Text != res.Content.Text || got.File.Name != res.File.Name {
			t.Errorf("%s: the rule changed the file: %+v", name, got)
		}
	}
	// Without the scope in the field map the same rule misses: the target scope is what carries it.
	unscoped := *fm
	unscoped.Scope = nil
	fm = &unscoped
	if got := screened(fakes.SlackGeneral, in); got.Content.Text != res.Content.Text {
		t.Errorf("an unscoped field map applied the channel rule: %+v", got)
	}
}
