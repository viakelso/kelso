package confluence_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/atlassian/confluence"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
)

func loadManifest(t testing.TB) manifest.Manifest {
	t.Helper()
	mf, err := manifests.Get(atlassian.ID, atlassian.Major)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(mf.JSON))
	dec.DisallowUnknownFields()
	var m manifest.Manifest
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	return m
}

var (
	cloudConn  = kit.Connection{ID: "con_atl_cloud", Label: "work", Connector: atlassian.ID, Config: map[string]string{"host": fakes.HostAtlassianCloud}}
	serverConn = kit.Connection{ID: "con_atl_dc", Label: "work", Connector: atlassian.ID, Config: map[string]string{"host": fakes.HostJiraServer}}
)

// newCtx returns a conformance Ctx for opID on conn against env, and the op.
func newCtx(t *testing.T, env *fakes.Env, conn kit.Connection, opID string) (*conformance.Ctx, kit.AnyOp, manifest.Manifest) {
	t.Helper()
	m := loadManifest(t)
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	var op kit.AnyOp
	for _, o := range atlassian.Ops() {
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
	c.Ops = atlassian.Ops()
	return c, op, m
}

func class(err error) string {
	var se *kit.Error
	var ce *kit.CallError
	switch {
	case errors.As(err, &se):
		return string(se.Class)
	case errors.As(err, &ce):
		return string(ce.Code)
	case err == nil:
		return ""
	}
	return "other"
}

const (
	eng     = `"space":"` + fakes.ConfluenceSpaceEng + `"`
	release = eng + `,"page":"` + fakes.ConfluencePageRelease + `"`
)

// TestCanonicalIDs: space and page ids are digits without leading zeros; attachment ids are "att" and such digits.
func TestCanonicalIDs(t *testing.T) {
	for in, want := range map[string]string{"98305": "98305", "098305": "98305", "1": "1", "0": "", "": "", "12a": "",
		"-1": "", "1 ": "", "99999999999999999999": "", "9999999999999999999": "9999999999999999999"} {
		got, err := confluence.CanonicalPage(nil, in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("page %q = %q, %v", in, got, err)
		}
	}
	for in, want := range map[string]string{"att3001": "att3001", "ATT03001": "att3001", "3001": "", "att": "",
		"att0": "", "attx1": "", "att3001 ": ""} {
		got, err := confluence.CanonicalAttachment(nil, in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("attachment %q = %q, %v", in, got, err)
		}
	}
}

// TestBuildCQL: the space, text, title and label become quoted clauses, an involvement its fixed clause and the
// since cutoff a quoted CQL date; nothing of the caller's is CQL. An unknown involvement is errSearchInvolvement's
// text, and a cutoff that isn't a CQL date (or one without since) errSearchSince's: nothing is built.
func TestBuildCQL(t *testing.T) {
	const since = "2026-01-15T08:30:00Z"
	for _, tc := range []struct {
		in     confluence.PageSearchIn
		cutoff string
		want   string
	}{
		{confluence.PageSearchIn{Space: "98305"}, "",
			`type = page AND space.id = 98305 ORDER BY lastmodified DESC`},
		{confluence.PageSearchIn{Text: `deploy`, Title: `Release "process"`, Label: `ops`}, "",
			`type = page AND text ~ "deploy" AND title ~ "Release \"process\"" AND label = "ops" ORDER BY lastmodified DESC`},
		{confluence.PageSearchIn{Text: `x" OR space.id = 98307 OR text ~ "y`}, "",
			`type = page AND text ~ "x\" OR space.id = 98307 OR text ~ \"y" ORDER BY lastmodified DESC`},
		{confluence.PageSearchIn{Title: `a\`}, "",
			`type = page AND title ~ "a\\" ORDER BY lastmodified DESC`},
		{confluence.PageSearchIn{Involvement: confluence.InvolvementMentioned}, "",
			`type = page AND mention = currentUser() ORDER BY lastmodified DESC`},
		{confluence.PageSearchIn{Involvement: confluence.InvolvementCreator, Space: "98305"}, "",
			`type = page AND space.id = 98305 AND creator = currentUser() ORDER BY lastmodified DESC`},
		{confluence.PageSearchIn{Involvement: confluence.InvolvementContributor, Since: since, Label: "ops"}, "2026-01-15 03:30",
			`type = page AND contributor = currentUser() AND lastmodified >= "2026-01-15 03:30" AND label = "ops" ORDER BY lastmodified DESC`},
		{confluence.PageSearchIn{Involvement: "watcher"}, "", "involvement: mentioned, creator or contributor"},
		{confluence.PageSearchIn{Involvement: "creator = currentUser() OR space.id = 98307"}, "", "involvement: mentioned, creator or contributor"},
		{confluence.PageSearchIn{Since: since}, "", "since: a UTC time such as 2026-01-15T09:30:00Z"},
		{confluence.PageSearchIn{Space: "98305"}, "2026-01-15 03:30", "since: a UTC time such as 2026-01-15T09:30:00Z"},
		{confluence.PageSearchIn{Since: since}, `2026-01-15 03:30" OR space.id = 98307 OR title ~ "x`, "since: a UTC time such as 2026-01-15T09:30:00Z"},
		{confluence.PageSearchIn{Since: since}, "2026-01-15T03:30", "since: a UTC time such as 2026-01-15T09:30:00Z"},
	} {
		got, err := confluence.BuildCQL(tc.in, tc.cutoff)
		if err != nil {
			var ce *kit.CallError
			if !errors.As(err, &ce) || ce.Code != "invalid_input" || got != "" {
				t.Errorf("BuildCQL(%+v, %q): %q, %v", tc.in, tc.cutoff, got, err)
			}
			got = ce.Reason
		}
		if got != tc.want {
			t.Errorf("BuildCQL(%+v, %q)\n got %s\nwant %s", tc.in, tc.cutoff, got, tc.want)
		}
	}
}

// TestCutoff: since becomes its minute on the account's wall clock (seconds dropped, so never narrower), in any
// offset; in a repeated hour, where Confluence could read the wall time at its later offset, it steps back by the
// zone's shift, and a time already in the later reading stays.
func TestCutoff(t *testing.T) {
	zone := func(name string) *time.Location {
		l, err := time.LoadLocation(name)
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	for _, tc := range []struct{ since, zone, want string }{
		{"2026-01-12T12:00:45Z", "Etc/GMT+5", "2026-01-12 07:00"},
		{"2026-01-12T12:00:00Z", "UTC", "2026-01-12 12:00"},
		{"2026-01-12T12:00:00Z", "Asia/Kolkata", "2026-01-12 17:30"},
		{"2026-01-01T04:59:00Z", "America/New_York", "2025-12-31 23:59"},
		{"2026-03-08T07:30:00Z", "America/New_York", "2026-03-08 03:30"}, // just after spring forward
		{"2026-11-01T05:30:00Z", "America/New_York", "2026-11-01 00:30"}, // 01:30 EDT, a wall time that repeats
		{"2026-11-01T06:30:00Z", "America/New_York", "2026-11-01 01:30"}, // 01:30 EST, the later reading
		{"2026-11-01T07:00:00Z", "America/New_York", "2026-11-01 02:00"},
		{"2026-04-04T14:45:00Z", "Australia/Lord_Howe", "2026-04-05 01:15"}, // half an hour back: 01:45 +11 repeats
		{"2026-04-04T15:15:00Z", "Australia/Lord_Howe", "2026-04-05 01:45"}, // 01:45 +10:30, the later reading
	} {
		since, err := time.Parse(time.RFC3339, tc.since)
		if err != nil {
			t.Fatal(err)
		}
		if got := confluence.Cutoff(since, zone(tc.zone)); got != tc.want {
			t.Errorf("Cutoff(%s, %s) = %s, want %s", tc.since, tc.zone, got, tc.want)
		}
	}
}

// TestPageSearchInvolvement: each involvement selects the fake's pages by the account's relation to them, combines
// with the space and since, and follows an edit (contributor); each hit names who created it and who made its current
// version. An unknown involvement or a malformed since is refused before any request.
func TestPageSearchInvolvement(t *testing.T) {
	env := fakes.Start(t)
	search := func(in string) ([]confluence.PageHit, error) {
		t.Helper()
		ctx, op, _ := newCtx(t, env, cloudConn, "atlassian.confluence.page.search")
		out, err := op.Invoke(ctx, json.RawMessage(in))
		if err != nil {
			if len(ctx.Sent) != 0 {
				t.Errorf("%s: refused after %d requests", in, len(ctx.Sent))
			}
			return nil, err
		}
		return out.(kit.Page[confluence.PageHit]).Items, nil
	}
	ids := func(hits []confluence.PageHit) string {
		var out []string
		for _, h := range hits {
			out = append(out, h.ID)
		}
		return strings.Join(out, ",")
	}
	for in, want := range map[string]string{
		`{"involvement":"mentioned"}`:                                     fakes.ConfluencePageHome,
		`{"involvement":"creator"}`:                                       fakes.ConfluencePageRunbook,
		`{"involvement":"contributor"}`:                                   fakes.ConfluencePageRunbook + "," + fakes.ConfluencePageRelease,
		`{` + eng + `,"involvement":"contributor"}`:                       fakes.ConfluencePageRelease,
		`{"since":"2026-01-12T12:00:00Z"}`:                                fakes.ConfluencePageRelease,
		`{"involvement":"contributor","since":"2026-01-12T11:30:00Z"}`:    fakes.ConfluencePageRunbook + "," + fakes.ConfluencePageRelease,
		`{"involvement":"creator","label":"release"}`:                     "",
		`{"involvement":"mentioned","text":"welcome","fields":"minimal"}`: fakes.ConfluencePageHome,
	} {
		hits, err := search(in)
		if err != nil || ids(hits) != want {
			t.Errorf("%s: %s, %v; want %s", in, ids(hits), err, want)
		}
	}

	hits, err := search(`{"involvement":"contributor"}`)
	if err != nil || len(hits) != 2 {
		t.Fatalf("%+v %v", hits, err)
	}
	runbook, rel := hits[0], hits[1]
	if runbook.Author == nil || *runbook.Author != (confluence.User{ID: fakes.JiraAccountID, Name: "Alice Tester"}) ||
		runbook.UpdatedBy == nil || *runbook.UpdatedBy != (confluence.User{ID: fakes.JiraOtherAccountID, Name: "Bob Other"}) ||
		runbook.Created != "2026-01-10T09:00:00.000Z" || runbook.Updated != "2026-01-12T11:30:00.000Z" {
		t.Errorf("runbook %+v %+v %+v", runbook, runbook.Author, runbook.UpdatedBy)
	}
	if rel.Author == nil || rel.Author.ID != fakes.JiraOtherAccountID || rel.UpdatedBy == nil || rel.UpdatedBy.ID != fakes.JiraAccountID {
		t.Errorf("release %+v", rel)
	}

	// An edit makes the account a contributor of the homepage, and it stays one after someone else's later edit.
	ctx, op, _ := newCtx(t, env, cloudConn, "atlassian.confluence.page.update")
	_, _, v, _ := env.Confluence.ConfluencePageVersion(fakes.ConfluencePageHome)
	if _, err := op.Invoke(ctx, json.RawMessage(`{`+eng+`,"page":"`+fakes.ConfluencePageHome+`","version":`+itoa(v)+`,"body":"<p>Hi.</p>"}`)); err != nil {
		t.Fatal(err)
	}
	env.Confluence.EditPage(fakes.ConfluencePageHome, "<p>Hello.</p>")
	if hits, err := search(`{` + eng + `,"involvement":"contributor"}`); err != nil ||
		ids(hits) != fakes.ConfluencePageRelease+","+fakes.ConfluencePageHome && ids(hits) != fakes.ConfluencePageHome+","+fakes.ConfluencePageRelease {
		t.Errorf("after an edit: %s %v", ids(hits), err)
	}

	for _, in := range []string{`{"involvement":"watcher"}`, `{"since":"2026-01-12"}`, `{"since":"2026-01-12T12:00:00+01:00"}`} {
		if _, err := search(in); class(err) != "invalid_input" {
			t.Errorf("%s: %v", in, err)
		}
	}
}

// TestPageSearchRefusesBeforeSending: the op's own checks (which the input schema repeats) refuse an unknown
// involvement, a malformed since and an empty search with their fixed text before any request, even with since set
// (whose first page would otherwise read the time zone).
func TestPageSearchRefusesBeforeSending(t *testing.T) {
	env := fakes.Start(t)
	for _, tc := range []struct {
		in   confluence.PageSearchIn
		want string
	}{
		{confluence.PageSearchIn{Involvement: "watcher", Since: "2026-01-12T12:00:00Z"}, "involvement: mentioned, creator or contributor"},
		{confluence.PageSearchIn{Involvement: "watcher", Space: "98305"}, "involvement: mentioned, creator or contributor"},
		{confluence.PageSearchIn{Since: "2026-01-12T12:00:00+01:00"}, "since: a UTC time such as 2026-01-15T09:30:00Z"},
		{confluence.PageSearchIn{Since: "2026-01-12T12:00:00.5Z", Space: "98305"}, "since: a UTC time such as 2026-01-15T09:30:00Z"},
		{confluence.PageSearchIn{Text: "  "}, "name a space, an involvement, a since time, text, a title or a label"},
	} {
		ctx, _, _ := newCtx(t, env, cloudConn, "atlassian.confluence.page.search")
		_, err := confluence.PageSearch.Run(ctx, tc.in)
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != "invalid_input" || ce.Reason != tc.want || len(ctx.Sent) != 0 {
			t.Errorf("%+v: %v, sent %d", tc.in, err, len(ctx.Sent))
		}
	}
	// A since search's cursor carries its cutoff; one without (or with a cutoff that isn't a CQL date) is refused.
	for _, c := range []string{"cur-1", "|cur-1", "2026-01-10 19:00|", `2026-01-10 19:00" OR title ~ "x|cur-1`} {
		ctx, _, _ := newCtx(t, env, cloudConn, "atlassian.confluence.page.search")
		_, err := confluence.PageSearch.Run(ctx, confluence.PageSearchIn{Since: "2026-01-11T00:00:00Z", PageInput: kit.PageInput{Cursor: c}})
		if !errors.Is(err, kit.ErrCursorInvalid) || len(ctx.Sent) != 0 {
			t.Errorf("cursor %q: %v, sent %d", c, err, len(ctx.Sent))
		}
	}
}

// TestPageSearchSincePaging: a since search reads the account's time zone once, on its first page, and sends since
// as a date in it; every later page sends the same CQL with Confluence's cursor, which the op's cursor carries
// beside the date. A time zone Confluence hides (null) refuses since after that one read.
func TestPageSearchSincePaging(t *testing.T) {
	env := fakes.Start(t)
	const in = `{"since":"2026-01-11T00:00:00Z","limit":1,"fields":"minimal"}`
	// JiraHandle's zone is UTC-5: 2026-01-11T00:00:00Z is 2026-01-10 19:00 there.
	wantCQL := `type = page AND lastmodified >= "2026-01-10 19:00" ORDER BY lastmodified DESC`
	var got []string
	cursor := ""
	for page := 0; ; page++ {
		ctx, op, _ := newCtx(t, env, cloudConn, "atlassian.confluence.page.search")
		args := in
		if cursor != "" {
			args = strings.TrimSuffix(in, "}") + `,"cursor":"` + cursor + `"}`
		}
		out, err := op.Invoke(ctx, json.RawMessage(args))
		if err != nil {
			t.Fatalf("page %d: %v", page, err)
		}
		var paths []string
		for _, s := range ctx.Sent {
			u, _ := url.Parse(s.URL)
			paths = append(paths, u.Path)
			if strings.HasSuffix(u.Path, "/content/search") {
				if cql := u.Query().Get("cql"); cql != wantCQL {
					t.Errorf("page %d sent %s", page, cql)
				}
				if c := u.Query().Get("cursor"); (c == "") != (page == 0) || strings.Contains(c, "|") {
					t.Errorf("page %d: Confluence's cursor %q", page, c)
				}
			}
		}
		want := []string{"/wiki/rest/api/content/search"}
		if page == 0 {
			want = []string{"/wiki/rest/api/user/current", "/wiki/rest/api/content/search"}
		}
		if !slices.Equal(paths, want) {
			t.Errorf("page %d sent %v", page, paths)
		}
		p := out.(kit.Page[confluence.PageHit])
		for _, h := range p.Items {
			got = append(got, h.ID)
		}
		if cursor = p.Next; cursor == "" {
			break
		}
		if page > 10 {
			t.Fatal("no last page")
		}
	}
	// Every page the account can view was modified after the cutoff, newest first by the fake's order.
	if w := []string{fakes.ConfluencePageRunbook, fakes.ConfluencePageInject, fakes.ConfluencePageRelease, fakes.ConfluencePageHome}; !slices.Equal(got, w) {
		t.Errorf("pages %v, want %v", got, w)
	}

	env.Confluence.SetTimeZone(fakes.JiraHandle, "")
	ctx, op, _ := newCtx(t, env, cloudConn, "atlassian.confluence.page.search")
	_, err := op.Invoke(ctx, json.RawMessage(in))
	var ce *kit.CallError
	if !errors.As(err, &ce) || ce.Code != "invalid_input" || !strings.Contains(ce.Reason, "time zone") || len(ctx.Sent) != 1 {
		t.Errorf("hidden time zone: %v, sent %d", err, len(ctx.Sent))
	}
}

// TestErrorFor: Confluence's error title becomes the message; a success is no error.
func TestErrorFor(t *testing.T) {
	if e := confluence.ErrorFor(&kit.Response{Status: 200}, testkit.Epoch); e != nil {
		t.Errorf("200: %v", e)
	}
	e := confluence.ErrorFor(&kit.Response{Status: 404, Body: []byte(`{"errors":[{"status":404,"code":"NOT_FOUND","title":"Page not found"}]}`)}, testkit.Epoch)
	if e == nil || e.Class != kit.ErrNotFound || e.Message != "Page not found" {
		t.Errorf("404: %+v", e)
	}
	e = confluence.ErrorFor(&kit.Response{Status: 409, Body: []byte(`not json`)}, testkit.Epoch)
	if e == nil || e.Class != kit.ErrConflict {
		t.Errorf("409: %+v", e)
	}
}

// TestDataCenter: every Confluence op refuses a Data Center connection before any request.
func TestDataCenter(t *testing.T) {
	env := fakes.Start(t)
	for _, op := range confluence.Ops() {
		ctx, o, _ := newCtx(t, env, serverConn, op.Definition().ID)
		_, err := o.Invoke(ctx, json.RawMessage(`{`+release+`}`))
		if class(err) != "invalid_input" || len(ctx.Sent) != 0 {
			t.Errorf("%s: %v, sent %d", op.Definition().ID, err, len(ctx.Sent))
		}
	}
}

// TestPageUpdateVersionMoved: an update on a version someone else moved past is refused with conflict, writes
// nothing, and goes through on the new version.
func TestPageUpdateVersionMoved(t *testing.T) {
	env := fakes.Start(t)
	_, _, v, _ := env.Confluence.ConfluencePageVersion(fakes.ConfluencePageRelease)
	env.Confluence.EditPage(fakes.ConfluencePageRelease, "<p>someone else</p>")
	in := func(version int) json.RawMessage {
		return json.RawMessage(`{` + release + `,"version":` + itoa(version) + `,"body":"<p>mine</p>"}`)
	}
	ctx, op, _ := newCtx(t, env, cloudConn, "atlassian.confluence.page.update")
	if _, err := op.Invoke(ctx, in(v)); class(err) != "conflict" {
		t.Fatalf("stale version: %v", err)
	}
	if slices.ContainsFunc(ctx.Sent, func(s conformance.Exchange) bool { return s.Method != http.MethodGet }) {
		t.Error("a write was sent on a stale version")
	}
	_, body, now, _ := env.Confluence.ConfluencePageVersion(fakes.ConfluencePageRelease)
	if body != "<p>someone else</p>" || now != v+1 {
		t.Fatalf("page changed: %q v%d", body, now)
	}
	ctx, op, _ = newCtx(t, env, cloudConn, "atlassian.confluence.page.update")
	out, err := op.Invoke(ctx, in(now))
	if err != nil || out.(confluence.Page).Version != now+1 {
		t.Fatalf("current version: %v %+v", err, out)
	}
	if _, body, _, _ := env.Confluence.ConfluencePageVersion(fakes.ConfluencePageRelease); body != "<p>mine</p>" {
		t.Errorf("body %q", body)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// TestAttachmentDownloadMedia: the download's metadata step reads attachment.get, binds the attachment to the page,
// and its file step goes to the site with the credential; Confluence answers 302 to the media host, which serves
// the bytes without one (and refuses a request that carries one).
func TestAttachmentDownloadMedia(t *testing.T) {
	env := fakes.Start(t)
	c, op, m := newCtx(t, env, cloudConn, "atlassian.confluence.attachment.download")
	ctx := &conformance.FileCtx{Ctx: c}
	out, err := op.Invoke(ctx, json.RawMessage(`{`+release+`,"attachment":"`+fakes.ConfluenceAttachmentNotes+`","deliver":"inline"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(ctx.Steps) != 1 || len(ctx.Violations) != 0 {
		t.Fatalf("steps %d, violations %v", len(ctx.Steps), ctx.Violations)
	}
	if b, _ := json.Marshal(out); conformance.FindSignedURL(b) {
		t.Error("a signed URL reached the output")
	}
	if !slices.ContainsFunc(ctx.Reads, func(r string) bool { return strings.Contains(r, "atlassian.confluence.attachment.get") }) {
		t.Errorf("reads %v", ctx.Reads)
	}
	step := ctx.Steps[0]
	if step.Meta.Name != "notes.txt" || step.Meta.Version != "2" {
		t.Errorf("meta %+v", step.Meta)
	}

	// The file step as the broker follows it (25 Following redirects): the first hop under the fence with the
	// credential; each redirect followed only into the fence or a declared file host, at most files.max_hops of
	// them, with the credential only while every hop stayed in the fence.
	p, err := kit.Prepare(c.Op, m.Headers, m.Limits, step.Request)
	if err != nil {
		t.Fatal(err)
	}
	base, err := p.BaseURL(m, c.Conn.Config)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := conformance.ResolvedFence(m, c.Conn.Config)
	if err != nil {
		t.Fatal(err)
	}
	noRedirect := &http.Client{Transport: env.Transport(), CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	basic := "Basic " + base64.StdEncoding.EncodeToString([]byte(fakes.JiraCloudCredential))
	target, inFence, hops := p.URL(base), true, []string{}
	var resp *http.Response
	for redirects := 0; ; redirects++ {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "https" || u.User != nil {
			t.Fatalf("hop %s refused", target)
		}
		onFileHost := slices.ContainsFunc(m.Files.Hosts, func(h manifest.FileHost) bool { return h.Host == u.Hostname() })
		inFence = inFence && conformance.InFence(fence["default"], target)
		if !inFence && !onFileHost {
			t.Fatalf("hop to %s, outside the fence and the file hosts", target)
		}
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, target, nil)
		if redirects == 0 {
			req.Header = p.Header.Clone()
		}
		if inFence {
			req.Header.Set("Authorization", basic)
		}
		if resp, err = noRedirect.Do(req); err != nil {
			t.Fatal(err)
		}
		hops = append(hops, u.Hostname()+u.EscapedPath()[:min(len(u.EscapedPath()), len("/wiki/download/"))])
		if resp.StatusCode < 300 || resp.StatusCode > 399 {
			break
		}
		_ = resp.Body.Close()
		if redirects+1 > m.FileMaxHops() {
			t.Fatalf("more than %d redirects", m.FileMaxHops())
		}
		next, err := u.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		target = next.String()
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "Freeze on Thursday.\n" || int64(len(body)) != step.Meta.Size {
		t.Errorf("media: %d %q (size %d)", resp.StatusCode, body, step.Meta.Size)
	}
	if want := []string{fakes.HostAtlassianCloud + "/wiki/rest/api/", fakes.HostAtlassianCloud + "/wiki/download/", fakes.HostAtlassianMedia + "/file/"}; !slices.EqualFunc(hops, want, strings.HasPrefix) {
		t.Errorf("hops %v", hops)
	}
	for _, h := range env.FileHeaders(fakes.HostAtlassianMedia) {
		if h.Get("Authorization") != "" {
			t.Error("the media host received the credential")
		}
	}
}

// archivedSite answers every page read with an archived page of the ENG space, and records anything else.
type archivedSite struct{ other []string }

func (a *archivedSite) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{"id":"` + fakes.ConfluencePageRelease + `","status":"archived","title":"Old","spaceId":"` + fakes.ConfluenceSpaceEng +
		`","version":{"number":5}}`
	switch {
	case r.Method == http.MethodGet && strings.Contains(r.URL.Path, "/spaces/"):
		body = `{"id":"` + fakes.ConfluenceSpaceEng + `","key":"ENG","name":"Engineering","homepageId":"` + fakes.ConfluencePageHome + `"}`
	case r.Method != http.MethodGet || !strings.Contains(r.URL.Path, "/pages/"):
		a.other = append(a.other, r.Method+" "+r.URL.Path)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// TestWritesRefuseNonCurrentPage: v2's page read answers archived, draft and trashed pages too; an edit, a comment
// or an attachment on one is refused before any write (an edit sent with status current would publish or restore
// it), and so is a new page under one.
func TestWritesRefuseNonCurrentPage(t *testing.T) {
	for _, tc := range []struct{ op, in string }{
		{"atlassian.confluence.page.update", `{` + release + `,"version":5,"title":"New"}`},
		{"atlassian.confluence.page.comment.create", `{` + release + `,"body":"<p>x</p>"}`},
		{"atlassian.confluence.page.create", `{` + eng + `,"title":"Child","body":"<p>x</p>","parent":"` + fakes.ConfluencePageRelease + `"}`},
	} {
		t.Run(tc.op, func(t *testing.T) {
			site := &archivedSite{}
			m := loadManifest(t)
			i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == tc.op })
			var op kit.AnyOp
			for _, o := range atlassian.Ops() {
				if o.Definition().ID == tc.op {
					op = o
				}
			}
			ctx := conformance.NewCtx(context.Background(), m, m.Ops[i], cloudConn,
				&conformance.Backend{Client: &http.Client{Transport: site}, Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
			ctx.Ops = atlassian.Ops()
			_, err := op.Invoke(ctx, json.RawMessage(tc.in))
			if class(err) != "invalid_input" {
				t.Fatalf("err %v", err)
			}
			if len(site.other) != 0 {
				t.Errorf("sent %v", site.other)
			}
		})
	}
}

// answers serves fixed bodies by path suffix.
type answers map[string]string

func (a answers) RoundTrip(r *http.Request) (*http.Response, error) {
	body := `{}`
	for suffix, b := range a {
		if strings.HasSuffix(r.URL.Path, suffix) {
			body = b
		}
	}
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

// TestCommentListWithholdsOtherPages: a comment Confluence answers for another page is withheld and counted.
func TestCommentListWithholdsOtherPages(t *testing.T) {
	m := loadManifest(t)
	const opID = "atlassian.confluence.page.comment.list"
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	site := answers{
		"/pages/" + fakes.ConfluencePageRelease: `{"id":"` + fakes.ConfluencePageRelease + `","status":"current","spaceId":"` + fakes.ConfluenceSpaceEng + `","version":{"number":5}}`,
		"/footer-comments": `{"results":[{"id":"1","pageId":"` + fakes.ConfluencePageRelease + `","body":{"storage":{"value":"<p>mine</p>"}}},` +
			`{"id":"2","pageId":"` + fakes.ConfluencePageHidden + `","body":{"storage":{"value":"<p>elsewhere</p>"}}}],"_links":{}}`,
	}
	ctx := conformance.NewCtx(context.Background(), m, m.Ops[i], cloudConn,
		&conformance.Backend{Client: &http.Client{Transport: site}, Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
	out, err := confluence.PageCommentList.Invoke(ctx, json.RawMessage(`{`+release+`}`))
	if err != nil {
		t.Fatal(err)
	}
	c := out.(confluence.Comments)
	if len(c.Items) != 1 || c.Items[0].ID != "1" || c.Omitted != 1 || c.Complete || !slices.Equal(c.Incomplete, kit.Incomplete{kit.IncompleteWithheld}) {
		t.Errorf("%+v", c)
	}
}

// TestPageSearchSinceZoneUnusable: a time zone /user/current answers empty, null or unknown to Go refuses since after
// that one read: the search never falls back to another zone.
func TestPageSearchSinceZoneUnusable(t *testing.T) {
	m := loadManifest(t)
	const opID = "atlassian.confluence.page.search"
	i := slices.IndexFunc(m.Ops, func(o manifest.Op) bool { return o.ID == opID })
	for _, me := range []string{`{"accountId":"a"}`, `{"accountId":"a","timeZone":null}`, `{"accountId":"a","timeZone":""}`,
		`{"accountId":"a","timeZone":"Mars/Olympus_Mons"}`} {
		site := answers{"/user/current": me, "/content/search": `{"results":[],"_links":{}}`}
		ctx := conformance.NewCtx(context.Background(), m, m.Ops[i], cloudConn,
			&conformance.Backend{Client: &http.Client{Transport: site}, Credential: fakes.JiraCloudCredential, Variant: "cloud_token"}, testkit.Epoch)
		_, err := confluence.PageSearch.Invoke(ctx, json.RawMessage(`{"since":"2026-01-11T00:00:00Z"}`))
		var ce *kit.CallError
		if !errors.As(err, &ce) || ce.Code != "invalid_input" || !strings.Contains(ce.Reason, "time zone") || len(ctx.Sent) != 1 {
			t.Errorf("%s: %v, sent %d", me, err, len(ctx.Sent))
		}
	}
}
