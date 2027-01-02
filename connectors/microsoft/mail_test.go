package microsoft_test

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/microsoft"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// TestCatalogSnapshot keeps the committed snapshot of the op contracts; a breaking change fails even while goldens are
// being updated.
func TestCatalogSnapshot(t *testing.T) {
	next := conformance.Snapshots(microsoft.Connector(), loadManifest(t))
	if b, err := os.ReadFile(filepath.Join("testdata", "catalog.golden")); err == nil {
		var prev []conformance.Snapshot
		if err := json.Unmarshal(b, &prev); err != nil {
			t.Fatal(err)
		}
		for _, why := range conformance.CompareSnapshots(prev, next) {
			t.Error("breaking change: " + why)
		}
	}
	testkit.GoldenJSON(t, "catalog", next)
}

func TestSettings(t *testing.T) {
	conformance.CountSettings(t, microsoft.ID, microsoft.Major, loadManifest(t), nil,
		map[string]int{"max_items": 100, "max_body_chars": 200000, "max_recipients": 100})
}

type world struct {
	*testing.T
	env    *fakes.Env
	m      manifest.Manifest
	config map[string]string
}

func newWorld(t *testing.T) *world {
	return &world{T: t, env: fakes.Start(t), m: loadManifest(t)}
}

func (w *world) ctx(op string) *conformance.Ctx {
	w.Helper()
	for _, o := range w.m.Ops {
		if o.ID == op {
			c := conformance.NewCtx(w.Context(), w.m, o, kit.Connection{ID: "con_mail", Connector: microsoft.ID, Label: "work", Config: w.config},
				&conformance.Backend{Client: w.env.Client(), Credential: fakes.MicrosoftToken}, testkit.Epoch)
			c.Ops = microsoft.Connector().Ops
			return c
		}
	}
	w.Fatal("no op " + op)
	return nil
}

func invoke[T any](w *world, op kit.AnyOp, input string) (T, error) {
	w.Helper()
	var v T
	out, err := op.Invoke(w.ctx(op.Definition().ID), json.RawMessage(input))
	if err == nil {
		v = out.(T)
	}
	return v, err
}

type page = kit.Page[microsoft.MessageSummary]

// Ids that change when mail is moved would make an agent's or an approval's id point nowhere.
func TestIDsOutliveAMove(t *testing.T) {
	w := newWorld(t)
	list, err := invoke[page](w, microsoft.MessageList, `{}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range list.Items {
		if strings.Contains(m.ID, "moving") {
			t.Errorf("%s changes when the message moves", m.ID)
		}
	}
	for _, r := range w.env.Requests(fakes.HostMicrosoftGraph) {
		if r.Header.Get("Prefer") != `IdType="ImmutableId"` {
			t.Errorf("%s %s without the header for lasting ids", r.Method, r.Path)
		}
	}
}

// A list goes on through the cursor until its end, without losing or repeating a message, and max_items bounds a page.
func TestListPagesToTheEnd(t *testing.T) {
	w := newWorld(t)
	w.config = map[string]string{"max_items": "30"}
	w.env.Microsoft.PutMany(65)
	seen, cursor, pages := map[string]bool{}, "", 0
	for {
		in, _ := json.Marshal(map[string]any{"limit": 100, "cursor": cursor})
		if cursor == "" {
			in = []byte(`{"limit":100}`)
		}
		p, err := invoke[page](w, microsoft.MessageList, string(in))
		if err != nil {
			t.Fatal(err)
		}
		if pages++; len(p.Items) > 30 || pages > 5 {
			t.Fatalf("page %d has %d messages", pages, len(p.Items))
		}
		for _, m := range p.Items {
			if seen[m.ID] {
				t.Errorf("%s twice", m.ID)
			}
			seen[m.ID] = true
		}
		if cursor = p.Next; cursor == "" {
			if !p.Complete {
				t.Error("the last page doesn't say that it is the last")
			}
			break
		}
	}
	if len(seen) != 68 {
		t.Errorf("%d messages, want 68", len(seen))
	}
}

// canned answers every request with body.
type canned struct {
	body string
	got  []*http.Request
}

func (c *canned) RoundTrip(r *http.Request) (*http.Response, error) {
	c.got = append(c.got, r)
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(c.body)), Request: r}, nil
}

func cannedCtx(t *testing.T, op string, c *canned) *conformance.Ctx {
	w := &world{T: t, env: fakes.Start(t), m: loadManifest(t)}
	ctx := w.ctx(op)
	ctx.Backend = &conformance.Backend{Client: &http.Client{Transport: c}, Credential: fakes.MicrosoftToken}
	return ctx
}

// The next page's address comes from the service. Only its query is used, and none from elsewhere.
func TestNextPageStaysWhereItWas(t *testing.T) {
	next := func(link string) (*canned, error) {
		c := &canned{body: `{"value":[],"@odata.nextLink":` + string(mustJSON(t, link)) + `}`}
		ctx := cannedCtx(t, "microsoft.message.list", c)
		out, err := microsoft.MessageList.Invoke(ctx, json.RawMessage(`{"folder":"archive"}`))
		if err != nil {
			return c, err
		}
		_, err = microsoft.MessageList.Invoke(ctx, mustJSON(t, map[string]string{"folder": "archive", "cursor": out.(page).Next}))
		return c, err
	}
	c, err := next("https://graph.microsoft.com/v1.0/users/somebody/mailFolders('inbox')/messages?$top=5&$skip=5")
	if err != nil {
		t.Fatal(err)
	}
	if u := c.got[1].URL; u.Path != "/v1.0/me/mailFolders/archive/messages" || u.Query().Get("$skip") != "5" {
		t.Errorf("the second page is asked for at %s", u)
	}
	for _, link := range []string{"https://graph.example.com/v1.0/me/messages?$skip=5", "http://graph.microsoft.com/v1.0/me/messages?$skip=5", "https://graph.microsoft.com/v1.0/me/messages", "::"} {
		if c, err := next(link); err == nil || len(c.got) != 1 {
			t.Errorf("%s: %v after %d requests", link, err, len(c.got))
		}
	}
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Microsoft gives no more than 1,000 results of a search and then no next page. The answer must not pass for all of them.
func TestSearchSaysWhereMicrosoftStops(t *testing.T) {
	w := newWorld(t)
	w.env.Microsoft.PutMany(1000)
	w.config = map[string]string{"max_items": "1000"}
	p, err := invoke[page](w, microsoft.MessageSearch, `{"q":"Report","limit":1000}`)
	if err != nil {
		t.Fatal(err)
	}
	if p.Complete || p.Next != "" || !p.Incomplete.Has(kit.IncompleteServiceCap) {
		t.Errorf("complete %v, next %q, incomplete %v", p.Complete, p.Next, p.Incomplete)
	}
	if p, err = invoke[page](w, microsoft.MessageList, `{"limit":1000}`); err != nil || p.Incomplete.Has(kit.IncompleteServiceCap) {
		t.Errorf("a list has no such limit: %v %v", p.Incomplete, err)
	}
}

// An id from an answer goes into a path later. One that isn't an id is left out, and the page says that something is.
func TestUnusableIDsAreLeftOut(t *testing.T) {
	c := &canned{body: `{"value":[{"id":"../../users/x","conversationId":"c"},{"id":"ok","conversationId":"c' or 'a"},{"id":"good","conversationId":"c"}]}`}
	out, err := microsoft.MessageList.Invoke(cannedCtx(t, "microsoft.message.list", c), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if p := out.(page); len(p.Items) != 1 || p.Items[0].ID != "good" || p.Omitted != 2 || p.Complete {
		t.Errorf("%+v", p)
	}
}

// Microsoft's words for what went wrong, as classes a caller can act on.
func TestErrors(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   string
		class  kit.ErrorClass
		says   string
	}{
		{401, "InvalidAuthenticationToken", kit.ErrAuthInvalid, ""},
		{403, "ErrorAccessDenied", kit.ErrSourceForbidden, ""},
		{404, "ErrorItemNotFound", kit.ErrNotFound, ""},
		{400, "ErrorInvalidIdMalformed", kit.ErrNotFound, ""},
		{400, "InefficientFilter", kit.ErrInvalidInput, ""},
		{404, "MailboxNotEnabledForRESTAPI", kit.ErrConflict, "no access to a mailbox"},
		{503, "serviceNotAvailable", kit.ErrTransient, ""},
	} {
		w := newWorld(t)
		w.env.Inject(fakes.HostMicrosoftGraph, fakes.Fault{Status: tc.status, Body: `{"error":{"code":"` + tc.code + `","message":"m"}}`})
		_, err := invoke[page](w, microsoft.MessageList, `{}`)
		var e *kit.Error
		if !errors.As(err, &e) || e.Class != tc.class || !strings.Contains(e.Message, tc.says) {
			t.Errorf("%d %s: %v, want %s", tc.status, tc.code, err, tc.class)
		}
	}
	w := newWorld(t)
	w.env.Inject(fakes.HostMicrosoftGraph, fakes.Fault{Status: 429, Header: &http.Header{"Retry-After": {"17"}}, Body: `{"error":{"code":"ApplicationThrottled","message":"m"}}`})
	_, err := invoke[page](w, microsoft.MessageList, `{}`)
	if e := (*kit.Error)(nil); !errors.As(err, &e) || e.Class != kit.ErrRateLimited || e.RetryAfter != 17 {
		t.Errorf("throttled: %v", err)
	}
}

// screened is op's output as an agent gets it under the manifest's own lock for a new connection.
func screened(w *world, op string, out any) string {
	w.Helper()
	var content manifest.ContentMap
	for _, o := range w.m.Ops {
		if o.ID == op {
			content = *o.Content
		}
	}
	conn := screen.Connection{ID: "con_mail", Connector: microsoft.ID, Mode: "enforce", Partition: map[string]string{"mailbox": fakes.MicrosoftUserID}}
	for _, l := range w.m.Defaults.Locks {
		conn.Locks = append(conn.Locks, screen.Lock{Scope: l.Scope, NeverPass: l.NeverPass})
	}
	r := filter.New().Run(w.Context(), conn, screen.Op{ID: op, Version: 1, PrincipalKind: "agent"}, content, mustJSON(w.T, out))
	return string(r.Response.JSON)
}

// On a new connection a sign-in code doesn't reach an agent by any of the reads; ordinary mail does.
func TestSignInMailIsWithheld(t *testing.T) {
	w := newWorld(t)
	for _, tc := range []struct {
		op    kit.AnyOp
		input string
	}{{microsoft.MessageList, `{}`}, {microsoft.MessageSearch, `{"q":"code"}`}, {microsoft.ThreadGet, `{"thread_id":"cnv_code="}`}, {microsoft.MessageGet, `{"id":"msg_code"}`}} {
		id := tc.op.Definition().ID
		out, err := tc.op.Invoke(w.ctx(id), json.RawMessage(tc.input))
		if err != nil {
			t.Fatal(err)
		}
		if raw := string(mustJSON(t, out)); !strings.Contains(raw, "123456") {
			t.Fatalf("%s: the test has no code in it: %s", id, raw)
		}
		if got := screened(w, id, out); strings.Contains(got, "123456") || !strings.Contains(got, "auth-mail") {
			t.Errorf("%s: %s", id, got)
		}
	}
	out, err := invoke[microsoft.Message](w, microsoft.MessageGet, `{"id":"msg_lunch"}`)
	if err != nil {
		t.Fatal(err)
	}
	if got := screened(w, microsoft.MessageGet.ID, out); !strings.Contains(got, "Noon at the usual place") {
		t.Errorf("ordinary mail is withheld: %s", got)
	}
}

// The download reads the message, then fetches the file that the message lists, in the connection's own mailbox.
func TestAttachmentDownload(t *testing.T) {
	w := newWorld(t)
	c := &conformance.FileCtx{Ctx: w.ctx(microsoft.AttachmentDownload.ID)}
	out, err := microsoft.AttachmentDownload.Invoke(c, json.RawMessage(`{"id":"msg_invoice","attachment_id":"att_pdf=","deliver":"handle"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Violations) != 0 || len(c.Steps) != 1 {
		t.Fatalf("violations %v, %d file steps", c.Violations, len(c.Steps))
	}
	step, file := c.Steps[0], out.(kit.FileResult).File
	// Microsoft's size counts more than the file, so an exact size here would fail every download.
	if m := step.Meta; m.Size != -1 || m.Name != "invoice-1042.pdf" || m.Type != "application/pdf" || m.Author != "ann@example.com" || file.Name != m.Name {
		t.Errorf("%+v, %+v", m, file)
	}
	p := strings.NewReplacer("{message}", url.PathEscape(step.Request.PathParams["message"]), "{attachment_id}", url.PathEscape(step.Request.PathParams["attachment_id"])).Replace(step.Request.PathTemplate)
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://"+fakes.HostMicrosoftGraph+"/v1.0/me"+p, nil)
	req.Header.Set("Authorization", "Bearer "+fakes.MicrosoftToken)
	req.Header.Set("Prefer", w.m.Headers.Fixed["Prefer"])
	resp, err := w.env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var answer struct {
		Bytes string `json:"contentBytes"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	if b, err := base64.StdEncoding.DecodeString(answer.Bytes); err != nil || !strings.HasPrefix(string(b), "%PDF-1.7") {
		t.Errorf("%q %v", b, err)
	}
}
