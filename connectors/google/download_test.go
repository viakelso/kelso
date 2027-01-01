package google

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// Mail attachments. The conformance suite (google_test.go) runs the refusals before the file step with a
// plain Ctx; these tests run google.mail.attachment.download with the conformance kit's FileCtx, which records the
// file step (kit.Download) as the gateway's file runtime receives it, against the Gmail fake.

const attMessage = "m30attachments"

var attPDF = []byte("%PDF-1.7\n% quarterly\n")

func attManifest(t testing.TB) manifest.Manifest {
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

type attWorld struct {
	env *fakes.Env
	m   manifest.Manifest
}

func newAttWorld(t *testing.T, atts ...fakes.GmailAttachment) *attWorld {
	env := fakes.Start(t)
	if atts == nil {
		atts = []fakes.GmailAttachment{
			{PartID: "1", Filename: "report.pdf", MimeType: "application/pdf", Data: attPDF},
			{PartID: "2", Filename: "=?UTF-8?B?bm90ZXMudHh0?=", MimeType: "Text/Plain; charset=utf-8", Data: []byte("notes\n")},
		}
	}
	env.Gmail.PutMessage(fakes.GmailMessage{ID: attMessage, From: "Bob Colleague <bob@example.com>",
		To: fakes.GmailAddress, Subject: "Q1 files", Date: "Thu, 15 Jan 2026 09:00:00 +0000", Labels: []string{"INBOX"},
		Body: "See attached.", Attachments: atts})
	return &attWorld{env: env, m: attManifest(t)}
}

func (w *attWorld) ctx(t *testing.T) *conformance.FileCtx {
	t.Helper()
	for _, o := range w.m.Ops {
		if o.ID == "google.mail.attachment.download" {
			c := conformance.NewCtx(t.Context(), w.m, o, kit.Connection{ID: "con_mail", Connector: ID, Label: "work-mail"},
				&conformance.Backend{Client: w.env.Client(), Credential: fakes.GoogleToken}, testkit.Epoch)
			c.Ops = Connector().Ops
			return &conformance.FileCtx{Ctx: c}
		}
	}
	t.Fatal("no download op")
	return nil
}

func (w *attWorld) download(t *testing.T, c kit.Ctx, part string) (kit.FileResult, error) {
	t.Helper()
	out, err := AttachmentDownload.Invoke(c, []byte(`{"id":"`+attMessage+`","part_id":"`+part+`","deliver":"handle"}`))
	if err != nil {
		return kit.FileResult{}, err
	}
	return out.(kit.FileResult), nil
}

// fetch sends a file step as the broker would (the route filled on the API host, with the token) and decodes the
// json_base64 answer at the manifest's pointer.
func (w *attWorld) fetch(t *testing.T, step conformance.FileStep) (decoded []byte, encodedLen int) {
	t.Helper()
	p := step.Request.PathParams
	u := "https://" + fakes.HostGmail + "/gmail/v1/users/me/messages/" + p["message"] + "/attachments/" + p["attachment_id"]
	req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, u, nil)
	req.Header.Set("Authorization", "Bearer "+fakes.GoogleToken)
	resp, err := w.env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("file step: %d", resp.StatusCode)
	}
	var out struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	b, err := base64.URLEncoding.DecodeString(out.Data)
	if err != nil {
		t.Fatal(err)
	}
	return b, len(body)
}

// TestAttachmentDownload: the metadata step is one declared read of google.message.get; the file step is
// users.messages.attachments.get on the API host with this read's attachment id; the metadata gives the exact
// decoded size, the declared type, the sender as author and the message as item.
func TestAttachmentDownload(t *testing.T) {
	w := newAttWorld(t)
	c := w.ctx(t)
	out, err := w.download(t, c, "2")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Reads) != 1 || c.Reads[0] != "google.message.get GET /users/me/messages/{id}" || len(c.Violations) != 0 {
		t.Fatalf("reads %v, violations %v", c.Reads, c.Violations)
	}
	if len(c.Steps) != 1 {
		t.Fatalf("steps = %d", len(c.Steps))
	}
	step := c.Steps[0]
	if step.Request.PathTemplate != routeAttachment || step.Request.PathParams["message"] != attMessage ||
		!validAttachmentID(step.Request.PathParams["attachment_id"]) {
		t.Fatalf("file step %+v", step.Request)
	}
	meta := step.Meta
	if meta.Name != "notes.txt" || meta.Size != 6 || meta.Type != "text/plain" || meta.Author != "bob@example.com" ||
		meta.Item == nil || *meta.Item != (kit.FileItem{Type: "google.mail.message", ID: attMessage}) {
		t.Fatalf("meta = %+v", meta)
	}
	if out.File.Name != "notes.txt" || out.File.Author != "bob@example.com" {
		t.Fatalf("output %+v", out)
	}
	if got, _ := w.fetch(t, step); string(got) != "notes\n" {
		t.Fatalf("bytes %q", got)
	}

	// Gmail may hand out another attachment id on every read: the part id names the attachment, and each read's
	// id fetches it.
	c2 := w.ctx(t)
	if _, err := w.download(t, c2, "2"); err != nil {
		t.Fatal(err)
	}
	if c2.Steps[0].Request.PathParams["attachment_id"] == step.Request.PathParams["attachment_id"] {
		t.Fatal("the fake did not rotate attachment ids")
	}
	if got, _ := w.fetch(t, c2.Steps[0]); string(got) != "notes\n" {
		t.Fatalf("second read's bytes %q", got)
	}

	r, ok := manifest.FileRoute(opOf(t, w.m, "google.mail.attachment.download"))
	if !ok || r.Host != "" || r.Path != routeAttachment || w.m.FileMaxHops() != 0 {
		t.Fatalf("file route %+v, max hops %d", r, w.m.FileMaxHops())
	}
	if o := opOf(t, w.m, "google.mail.attachment.download"); o.Transfer == nil || o.Transfer.Download != "json_base64" ||
		o.Transfer.Pointer != "/data" {
		t.Fatalf("transfer %+v", o.Transfer)
	}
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

// TestAttachment25MiB: a 25 MiB attachment is within the manifest's cap, decoded; its JSON answer is within the
// encoded cap the broker derives from it (ceil(maxb/3)*4 + 4096, the grant's xfer).
func TestAttachment25MiB(t *testing.T) {
	big := bytes.Repeat([]byte{0xA5, 0x00, 0x5A}, 25<<20/3+1)[:25<<20]
	w := newAttWorld(t, fakes.GmailAttachment{PartID: "1", Filename: "scan.png", MimeType: "image/png", Data: big})
	c := w.ctx(t)
	if _, err := w.download(t, c, "1"); err != nil {
		t.Fatal(err)
	}
	maxb := int64(w.m.FileMaxBytes())
	if meta := c.Steps[0].Meta; meta.Size != 25<<20 || meta.Size > maxb {
		t.Fatalf("size %d, cap %d", meta.Size, maxb)
	}
	got, encoded := w.fetch(t, c.Steps[0])
	if !bytes.Equal(got, big) {
		t.Fatal("decoded bytes differ")
	}
	if limit := (maxb+2)/3*4 + 4096; int64(encoded) > limit {
		t.Fatalf("encoded answer %d bytes over the derived cap %d", encoded, limit)
	}
}

// TestAttachmentRefusals: an unknown part is not_found and an attachment stored inside the message has no separate
// file step, both before any file step; a metadata read the gateway refuses (it refuses an auth_mail
// message with withheld_by_filter) stops the download with that very error.
func TestAttachmentRefusals(t *testing.T) {
	w := newAttWorld(t)
	c := w.ctx(t)
	if _, err := w.download(t, c, "9"); err == nil || len(c.Steps) != 0 {
		t.Fatalf("unknown part: %v, steps %d", err, len(c.Steps))
	}

	refused := &refusingReads{FileCtx: w.ctx(t)}
	_, err := w.download(t, refused, "1")
	if ce := (*kit.CallError)(nil); !errors.As(err, &ce) || ce != errWithheld || len(refused.Steps) != 0 || len(refused.Sent) != 0 {
		t.Fatalf("refused metadata read: %v, steps %d, sent %d", err, len(refused.Steps), len(refused.Sent))
	}

	inline, _ := attachmentsOf("m1", &gmailPart{MimeType: "multipart/mixed", Parts: []gmailPart{
		{PartID: "1", MimeType: "text/csv", Filename: "a.csv", Body: gmailBody{Size: 3, Data: "YSxi"}},
	}})
	if len(inline) != 1 || inline[0].Download != nil || inline[0].AttachmentID != "" {
		t.Fatalf("inline attachment = %+v", inline)
	}
}

// refusingReads is a FileCtx whose gateway refuses the metadata read, as it refuses an auth_mail message.
type refusingReads struct{ *conformance.FileCtx }

func (r *refusingReads) ReadOp(string, json.RawMessage) (json.RawMessage, error) {
	return nil, errWithheld
}

// errWithheld is the refusal refusingReads returns; the op must return it unchanged (kit.ReadOp's error as is).
var errWithheld = &kit.CallError{Code: problem.WithheldByFilter, Reason: "withheld by a content filter"}

// TestMessageGetListsAttachments: google.message.get projects attachments with a download reference, the
// attachment id only in the full view.
func TestMessageGetListsAttachments(t *testing.T) {
	w := newAttWorld(t)
	o := opOf(t, w.m, "google.message.get")
	for _, view := range []string{"standard", "full"} {
		c := conformance.NewCtx(t.Context(), w.m, o, kit.Connection{ID: "con_mail", Connector: ID},
			&conformance.Backend{Client: w.env.Client(), Credential: fakes.GoogleToken}, testkit.Epoch)
		out, err := MessageGet.Invoke(c, []byte(`{"id":"`+attMessage+`","fields":"`+view+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(out)
		var m struct {
			Attachments []map[string]any `json:"attachments"`
		}
		_ = json.Unmarshal(b, &m)
		if len(m.Attachments) != 2 || m.Attachments[0]["part_id"] != "1" || m.Attachments[0]["name"] != "report.pdf" ||
			m.Attachments[0]["download"] == nil {
			t.Fatalf("%s: attachments %v", view, m.Attachments)
		}
		if _, has := m.Attachments[0]["attachment_id"]; has != (view == "full") {
			t.Fatalf("%s: attachment_id shown %v", view, has)
		}
	}
}

// FuzzAttachmentsOf: any payload the service sends lists attachments without panicking, each with a valid part id,
// and a download reference only with an attachment id that may go into a path.
func FuzzAttachmentsOf(f *testing.F) {
	f.Add(`{"mimeType":"multipart/mixed","parts":[{"partId":"1","filename":"a.pdf","mimeType":"application/pdf","body":{"size":3,"attachmentId":"ANGj"}}]}`)
	f.Add(`{"partId":"../1","filename":"x","body":{"attachmentId":"a/b"}}`)
	f.Add(`{"parts":[{"parts":[{"parts":[{"partId":"1.1.1","filename":"=?UTF-8?B?Zm9v?=","body":{"size":-5,"attachmentId":"x"}}]}]}]}`)
	f.Fuzz(func(t *testing.T, raw string) {
		var p gmailPart
		if json.Unmarshal([]byte(raw), &p) != nil {
			return
		}
		atts, _ := attachmentsOf("m1", &p)
		for _, a := range atts {
			if !partIDPattern.MatchString(a.PartID) || a.Size == nil || *a.Size < 0 || strings.ContainsAny(a.Name, "\r\n") {
				t.Fatalf("attachment %+v", a)
			}
			if (a.Download != nil) != (a.AttachmentID != "") || a.AttachmentID != "" && !validAttachmentID(a.AttachmentID) {
				t.Fatalf("download %+v", a)
			}
		}
	})
}

// approvalOf is what an approval of a download op signs about its file step, as the gateway's file runtime builds it
// (25 Approvals): bind holds the op's bind fields that are path parameters of the file step (a resolved one never is
// bound), and the descriptor hash covers the call's input, so a bound input field (part_id) is signed there.
type approvalOf struct {
	bind  map[string]string
	input string
}

func approval(op manifest.Op, input string, step conformance.FileStep) approvalOf {
	a := approvalOf{bind: map[string]string{}, input: input}
	for _, b := range op.Bind {
		if v, ok := step.Request.PathParams[b]; ok {
			a.bind[b] = v
		}
	}
	return a
}

func (a approvalOf) equal(b approvalOf) bool {
	if a.input != b.input || len(a.bind) != len(b.bind) {
		return false
	}
	for k, v := range a.bind {
		if b.bind[k] != v {
			return false
		}
	}
	return true
}

// TestApprovalSurvivesRotation: an approval binds the message and the part id, not Gmail's attachment id,
// which the op resolves afresh on each run. Describe and Run read the message separately and get different
// attachment ids, yet Run's file step matches Describe's approval and fetches the approved bytes; another part of
// the same message doesn't match it.
func TestApprovalSurvivesRotation(t *testing.T) {
	w := newAttWorld(t)
	op := opOf(t, w.m, "google.mail.attachment.download")
	if !slices.Equal(op.Bind, []string{"message", "part_id"}) || !slices.Equal(op.Resolve, []string{"attachment_id"}) {
		t.Fatalf("bind %v, resolve %v", op.Bind, op.Resolve)
	}
	in := func(part string) string {
		return `{"id":"` + attMessage + `","part_id":"` + part + `","deliver":"handle"}`
	}
	run := func(part string) (approvalOf, conformance.FileStep) {
		c := w.ctx(t)
		if _, err := AttachmentDownload.Invoke(c, []byte(in(part))); err != nil || len(c.Steps) != 1 {
			t.Fatalf("part %s: %v, steps %d", part, err, len(c.Steps))
		}
		return approval(op, in(part), c.Steps[0]), c.Steps[0]
	}

	approved, described := run("1") // Describe: the approval statement is built from this pass
	if _, ok := approved.bind["attachment_id"]; ok || approved.bind["message"] != attMessage {
		t.Fatalf("approval binds %v", approved.bind)
	}
	got, ran := run("1") // Run, after Gmail rotated the attachment id
	if ran.Request.PathParams["attachment_id"] == described.Request.PathParams["attachment_id"] {
		t.Fatal("the fake did not rotate attachment ids")
	}
	if !got.equal(approved) {
		t.Fatalf("Run's file step %v does not match the approval %v", got, approved)
	}
	if b, _ := w.fetch(t, ran); !bytes.Equal(b, attPDF) {
		t.Fatalf("approved download's bytes %q", b)
	}
	if other, _ := run("2"); other.equal(approved) {
		t.Fatal("the approval for part 1 matches part 2")
	}
}

// TestLongNameAndAuthor: a sender's over-long attachment name is cut to kit.MaxFileNameBytes on a rune
// boundary, keeping its extension, and an address over kit.MaxFileFieldBytes is left out as author, so the
// attachment still downloads (kit.ErrFileMeta would be an internal error).
func TestLongNameAndAuthor(t *testing.T) {
	w := newAttWorld(t)
	long := strings.Repeat("ä", 700) + ".pdf"
	w.env.Gmail.PutMessage(fakes.GmailMessage{ID: "m31longname", From: strings.Repeat("x", 300) + "@example.com",
		To: fakes.GmailAddress, Subject: "long", Date: "Thu, 15 Jan 2026 09:00:00 +0000", Labels: []string{"INBOX"},
		Body: "x", Attachments: []fakes.GmailAttachment{{PartID: "1", Filename: long, MimeType: "application/pdf", Data: attPDF}}})
	c := w.ctx(t)
	if _, err := AttachmentDownload.Invoke(c, []byte(`{"id":"m31longname","part_id":"1","deliver":"handle"}`)); err != nil {
		t.Fatal(err)
	}
	meta := c.Steps[0].Meta
	if len(meta.Name) > kit.MaxFileNameBytes || !strings.HasSuffix(meta.Name, ".pdf") || !strings.HasPrefix(meta.Name, "ää") ||
		meta.Author != "" || meta.Validate() != nil {
		t.Fatalf("meta = %d bytes %q…, author %q", len(meta.Name), meta.Name[:8], meta.Author)
	}
}

func TestFitName(t *testing.T) {
	for _, tt := range []struct{ in, want string }{
		{"", "attachment"},
		{"a.pdf", "a.pdf"},
		{"a\x00b", "a�b"},
		{"a\xffb", "a�b"},
		{strings.Repeat("a", kit.MaxFileNameBytes), strings.Repeat("a", kit.MaxFileNameBytes)},
		{strings.Repeat("a", 2000) + ".tar.gz", strings.Repeat("a", kit.MaxFileNameBytes-3) + ".gz"},
		{strings.Repeat("a", 2000) + "." + strings.Repeat("b", 40), strings.Repeat("a", kit.MaxFileNameBytes)},
		{strings.Repeat("€", 400), strings.Repeat("€", kit.MaxFileNameBytes/3)},
	} {
		if got := fitName(tt.in, "attachment"); got != tt.want {
			t.Errorf("fitName(%.20q…) = %.20q… (%d bytes), want %d bytes", tt.in, got, len(got), len(tt.want))
		}
	}
	for _, s := range []string{"", "bob@example.com"} {
		if fitField(s) != s {
			t.Errorf("fitField(%q) changed it", s)
		}
	}
	for _, s := range []string{strings.Repeat("x", kit.MaxFileFieldBytes+1), "a\nb", "a\xffb"} {
		if fitField(s) != "" {
			t.Errorf("fitField(%.20q) kept it", s)
		}
	}
}

// FuzzFitName: whatever the service sends, the fitted name and author pass kit.FileMeta.Validate.
func FuzzFitName(f *testing.F) {
	f.Add("report.pdf", "bob@example.com")
	f.Add(strings.Repeat("ä", 700)+".pdf", strings.Repeat("x", 300))
	f.Add("\x00\xff", "a\tb")
	f.Fuzz(func(t *testing.T, name, author string) {
		m := kit.FileMeta{Name: fitName(name, "attachment"), Size: -1, Author: fitField(author)}
		if err := m.Validate(); err != nil {
			t.Fatalf("name %q author %q: %v", name, author, err)
		}
	})
}

// TestMailboxScopedRuleReachesDownload: an attachment download has no target
// partition of its own (its targets hold the part id), so its field map declares no scope, and data rules reach it
// through the connection's mailbox partition, as they reach google.message.get: a rule scoped to the mailbox
// withholds the file's name and text, one for another mailbox leaves them alone.
func TestMailboxScopedRuleReachesDownload(t *testing.T) {
	w := newAttWorld(t)
	out, err := w.download(t, w.ctx(t), "2")
	if err != nil {
		t.Fatal(err)
	}
	out.Content = kit.FileContent{Deliver: kit.DeliverInline, Text: "notes\n"}
	out.Target = map[string][]string{"part_id": {"2"}}
	op := opOf(t, w.m, "google.mail.attachment.download")
	if len(op.Content.Scope) != 0 {
		t.Fatalf("scope = %v", op.Content.Scope)
	}
	doc, _ := json.Marshal(out)
	screened := func(mailbox string) kit.FileResult {
		t.Helper()
		conn := screen.Connection{ID: "con_mail", Label: "work-mail", Connector: ID, Mode: "enforce",
			Partition: map[string]string{"mailbox": strings.ToLower(fakes.GmailAddress)},
			Rules: append(filter.DefaultRules(), screen.DataRule{Name: "scoped",
				Match: screen.Match{Scope: map[string]string{"mailbox": mailbox}}, Action: screen.ActionWithhold})}
		r := filter.New().Run(t.Context(), conn, screen.Op{ID: op.ID, Version: 1, PrincipalKind: "agent"}, *op.Content, doc)
		var got kit.FileResult
		if err := json.Unmarshal(r.Response.JSON, &got); err != nil {
			t.Fatalf("screened %s: %v", r.Response.JSON, err)
		}
		return got
	}
	if got := screened(strings.ToLower(fakes.GmailAddress)); got.Content.Text == out.Content.Text || got.File.Name == out.File.Name {
		t.Errorf("a rule scoped to the mailbox did not reach the file: %+v", got)
	}
	if got := screened("someone@example.org"); got.Content.Text != out.Content.Text || got.File.Name != out.File.Name {
		t.Errorf("a rule for another mailbox changed the file: %+v", got)
	}
}

// google.draft.get lists a draft's attachments with handles; a handle (the draft's message and the part)
// downloads the attachment as any message's does.
func TestDraftAttachmentDownload(t *testing.T) {
	w := newAttWorld(t)
	_, version := w.env.Gmail.PutDraft("To: ann@example.com\r\nSubject: Files\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nsee attached\r\n" +
		"--b\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"q.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(attPDF) + "\r\n--b--\r\n")
	c := w.ctx(t)
	out, err := AttachmentDownload.Invoke(c, []byte(`{"id":"`+version+`","part_id":"1","deliver":"handle"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Steps) != 1 || out.(kit.FileResult).File.Name != "q.pdf" {
		t.Fatalf("steps %d, output %+v", len(c.Steps), out)
	}
	if got, _ := w.fetch(t, c.Steps[0]); !bytes.Equal(got, attPDF) {
		t.Fatalf("bytes %q", got)
	}
}

// readInputsCtx records the input of every declared op read (kit.ReadOp) of a download and runs it as FileCtx does.
type readInputsCtx struct {
	*conformance.FileCtx
	inputs []json.RawMessage
}

func (c *readInputsCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	c.inputs = append(c.inputs, input)
	return c.FileCtx.ReadOp(readOp, input)
}

// The metadata read that the gateway screens before an attachment is fetched asks for the body a read of the
// message may return (the connection's max_body_chars), not the read's default cut: a sign-in code past it would
// pass the screening unseen.
func TestAttachmentScreeningReadWholeBody(t *testing.T) {
	w := newAttWorld(t)
	c := &readInputsCtx{FileCtx: w.ctx(t)}
	c.Conn.Config = map[string]string{"max_body_chars": "300000"}
	if _, err := w.download(t, c, "2"); err != nil {
		t.Fatal(err)
	}
	var in MessageGetIn
	if len(c.inputs) != 1 || json.Unmarshal(c.inputs[0], &in) != nil || in.MaxBodyChars != 300000 || in.Fields != kit.FieldsFull {
		t.Fatalf("metadata reads %s", c.inputs)
	}
}
