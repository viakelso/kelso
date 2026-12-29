package mail_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
)

// fileCtx is a fakeCtx that runs mail file steps: its staged files, an upload assembled as the broker sends it
// (the prefix, each file base64 in MIME lines after its gap, the suffix), and a part download recorded.
type fileCtx struct {
	*fakeCtx
	stages    []kit.StageInfo
	data      map[string][]byte
	uploads   []string // the verbs uploaded
	downloads []kit.MailArgs
	metas     []kit.FileMeta
}

func (c *fileCtx) Stages() ([]kit.StageInfo, error) { return c.stages, nil }
func (c *fileCtx) Upload(*kit.Request, kit.UploadBody) (*kit.Response, error) {
	c.t.Fatal("a mail op sent an HTTP upload")
	return nil, nil
}

func mimeBase64(b []byte) []byte {
	enc := base64.StdEncoding.EncodeToString(b)
	var out []string
	for len(enc) > 76 {
		out = append(out, enc[:76])
		enc = enc[76:]
	}
	return []byte(strings.Join(append(out, enc), "\r\n"))
}

func (c *fileCtx) MailUpload(req *kit.MailRequest, body kit.UploadBody) (*kit.MailResult, error) {
	if _, err := kit.PrepareMailUpload(c.op, c.m.Limits, req, body); err != nil {
		c.t.Errorf("%s: upload of %s refused: %v", c.op.ID, req.Verb, err)
		return nil, err
	}
	if c.verbs[req.Verb] {
		c.t.Errorf("%s: sends %s twice", c.op.ID, req.Verb)
	}
	if c.verbs == nil {
		c.verbs = map[string]bool{}
	}
	c.verbs[req.Verb] = true
	c.uploads = append(c.uploads, req.Verb)
	msg := bytes.Clone(body.Prefix)
	for _, f := range body.Files {
		msg = append(append(msg, f.Gap...), mimeBase64(c.data[f.Stage])...)
	}
	msg = append(msg, body.Suffix...)
	if req.Verb == kit.VerbSubmit {
		if rule, ok := kit.CheckSubmitBody(body.Prefix, req.Args.From, kit.MailSenders(c.conn.Config)); !ok {
			return nil, &kit.CallError{Code: "invalid_input", Reason: "broker: " + rule}
		}
	}
	return c.box.exec(req.Verb, req.Args, msg)
}

func (c *fileCtx) MailDownload(req *kit.MailRequest, meta kit.FileMeta) (*kit.Delivery, error) {
	if req.Verb != kit.VerbFetchPart {
		c.t.Errorf("download verb %s", req.Verb)
	}
	c.downloads = append(c.downloads, req.Args)
	c.metas = append(c.metas, meta)
	return &kit.Delivery{Result: kit.FileResult{File: kit.FileInfo{Name: meta.Name}}}, nil
}

func (c *fileCtx) ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error) {
	return c.fakeCtx.ReadOp(readOp, input)
}

func (e *env) files(opID string, files map[string][]byte, names ...string) *fileCtx {
	c := &fileCtx{fakeCtx: e.ctx(opID), data: map[string][]byte{}}
	for i, n := range names {
		id := "stg_" + strings.Repeat(string(rune('a'+i)), 26)
		h := sha256.Sum256(files[n])
		c.stages = append(c.stages, kit.StageInfo{ID: id, Name: n, Size: int64(len(files[n])), Type: "application/pdf",
			SHA256: hex.EncodeToString(h[:])})
		c.data[id] = files[n]
	}
	return c
}

func (e *env) ref(folder string, uid uint32) string {
	return fmt.Sprintf("%s/%d/%d", folder, e.box.folders[folder].uidValidity, uid)
}

func (e *env) invoke(c kit.Ctx, opID string, input any, out any) error {
	e.t.Helper()
	in, _ := json.Marshal(input)
	res, err := opByID(opID).Invoke(c, in)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(res)
	return json.Unmarshal(b, out)
}

// parts reads a multipart/mixed message into its parts' headers and decoded bodies.
func parts(t *testing.T, raw []byte) []struct {
	h    map[string][]string
	body []byte
} {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	mt, params, err := mime.ParseMediaType(m.Header.Get("Content-Type"))
	if err != nil || mt != "multipart/mixed" {
		t.Fatalf("content type %q", m.Header.Get("Content-Type"))
	}
	var out []struct {
		h    map[string][]string
		body []byte
	}
	r := multipart.NewReader(m.Body, params["boundary"])
	for {
		p, err := r.NextRawPart()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		if p.Header.Get("Content-Transfer-Encoding") == "base64" {
			if b, err = base64.StdEncoding.DecodeString(strings.ReplaceAll(string(b), "\r\n", "")); err != nil {
				t.Fatal(err)
			}
		}
		out = append(out, struct {
			h    map[string][]string
			body []byte
		}{p.Header, b})
	}
}

func TestAttachSend(t *testing.T) {
	e := newEnv(t)
	e.conn.Config["smtp_host"] = "smtp.example.com"
	e.box.addFolder("Sent")
	e.box.roles["Sent"] = `\Sent`
	pdf := bytes.Repeat([]byte("%PDF-1.7 \x00\xff binary "), 400)
	files := map[string][]byte{`../"q4" report.pdf`: pdf, "b.pdf": []byte("small")}
	c := e.files(mailc.MessageAttachSend.ID, files, `../"q4" report.pdf`, "b.pdf")
	var out mailc.Sent
	in := map[string]any{"to": []string{"bob@example.org"}, "bcc": []string{"carol@example.org"}, "subject": "Q4", "body": "See the files.",
		"files": []map[string]string{{"stage": "stg_" + strings.Repeat("a", 26)}, {"stage": "stg_" + strings.Repeat("b", 26)}}}
	if err := e.invoke(c, mailc.MessageAttachSend.ID, in, &out); err != nil {
		t.Fatal(err)
	}
	if len(e.box.submitted) != 1 || out.Recipients != 2 || !out.Saved {
		t.Fatalf("sent %+v, submitted %d", out, len(e.box.submitted))
	}
	sub := e.box.submitted[0].data
	if bytes.Contains(sub, []byte("carol@example.org")) {
		t.Error("Bcc in the submitted bytes")
	}
	ps := parts(t, sub)
	if len(ps) != 3 || string(ps[0].body) != "See the files.\r\n" && string(ps[0].body) != "See the files." {
		t.Fatalf("parts %d, text %q", len(ps), ps[0].body)
	}
	if !bytes.Equal(ps[1].body, pdf) || string(ps[2].body) != "small" {
		t.Error("the files differ from the staged bytes")
	}
	// The name is the client's, made safe for a header: no path, quoted.
	if d := ps[1].h["Content-Disposition"][0]; d != `attachment; filename="\"q4\" report.pdf"` {
		t.Errorf("disposition %q", d)
	}
	if strings.Join(c.uploads, ",") != kit.VerbSubmit+","+kit.VerbAppend {
		t.Errorf("uploads %v", c.uploads)
	}
	// The sent copy carries the Bcc field and the same files.
	saved := e.box.find("Sent", 1)
	if saved == nil || !bytes.Contains(saved.raw, []byte("carol@example.org")) {
		t.Fatal("the sent copy lacks the Bcc field")
	}
	if ps := parts(t, saved.raw); len(ps) != 3 || !bytes.Equal(ps[1].body, pdf) {
		t.Error("the sent copy's files differ")
	}
	// No staged file: refused before anything is sent.
	c = e.files(mailc.MessageAttachSend.ID, nil)
	if err := e.invoke(c, mailc.MessageAttachSend.ID, in, &out); err == nil {
		t.Error("sent without staged files")
	}
}

func TestAttachDraft(t *testing.T) {
	e := newEnv(t)
	e.box.addFolder("Drafts")
	e.box.roles["Drafts"] = `\Drafts`
	c := e.files(mailc.DraftAttachCreate.ID, map[string][]byte{"a.pdf": []byte("draft file")}, "a.pdf")
	var d mailc.SavedDraft
	in := map[string]any{"to": []string{"bob@example.org"}, "subject": "Draft", "body": "x", "files": []map[string]string{{"stage": "stg_" + strings.Repeat("a", 26)}}}
	if err := e.invoke(c, mailc.DraftAttachCreate.ID, in, &d); err != nil {
		t.Fatal(err)
	}
	m := e.box.find("Drafts", 1)
	if d.ID == "" || m == nil || !slices.Contains(m.flags, `\Draft`) {
		t.Fatalf("draft %+v", d)
	}
	if ps := parts(t, m.raw); len(ps) != 2 || string(ps[1].body) != "draft file" {
		t.Fatal("the draft's file differs")
	}
}

func TestAttachmentDownload(t *testing.T) {
	e := newEnv(t)
	uid := e.box.deliver("INBOX", "From: Alice <alice@example.org>\nTo: me@example.com\nSubject: Files\n"+
		"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nhi\n"+
		"--b\nContent-Type: application/pdf; name=\"r.pdf\"\nContent-Disposition: attachment; filename=\"r.pdf\"\n"+
		"Content-Transfer-Encoding: base64\n\nAAECAw==\n--b--\n")
	var msg mailc.Message
	e.must(mailc.MessageGet.ID, map[string]any{"id": e.ref("INBOX", uid)}, &msg)
	if len(msg.Attachments) != 1 || msg.Attachments[0].Download == nil || msg.Attachments[0].Download.Op != mailc.AttachmentDownloadID {
		t.Fatalf("attachments %+v (message %+v)", msg.Attachments, msg)
	}
	ref := msg.Attachments[0].Download
	c := e.files(mailc.AttachmentDownloadID, nil)
	var res kit.FileResult
	in := map[string]any{"deliver": "handle"}
	for k, v := range ref.Args {
		in[k] = v
	}
	if err := e.invoke(c, mailc.AttachmentDownloadID, in, &res); err != nil {
		t.Fatal(err)
	}
	if len(c.downloads) != 1 || c.downloads[0].Part != "2" || len(c.downloads[0].UIDs) != 1 || c.downloads[0].UIDs[0] != uid {
		t.Fatalf("downloads %+v", c.downloads)
	}
	if mt := c.metas[0]; mt.Name != "r.pdf" || mt.Item == nil || mt.Item.ID != msg.ID {
		t.Errorf("meta %+v", mt)
	}
	// The decoded size is unknown, but the encoded size bounds it (base64: 3 bytes for 4 characters), so a small
	// part can stay inline (mail 1.6.0).
	att := msg.Attachments[0]
	if mt := c.metas[0]; att.Encoding != "base64" || mt.Size != -1 || mt.SizeAtMost != att.Size/4*3+att.Size%4 ||
		mt.SizeAtMost < 4 || mt.SizeAtMost >= att.Size {
		t.Errorf("size bound %d for %d encoded bytes (%q)", mt.SizeAtMost, att.Size, att.Encoding)
	}
	// A part the message doesn't list as an attachment is not downloaded.
	in["part"] = "1"
	if err := e.invoke(c, mailc.AttachmentDownloadID, in, &res); err == nil || len(c.downloads) != 1 {
		t.Errorf("text part downloaded: %v", err)
	}
}

// TestAttachmentSizeBound: the bound a download gives for a part's decoded size is never below what its transfer
// encoding can decode to, and an encoding outside the standard ones is not listed (the bound is then the encoded
// size, as the broker passes such a part as it is).
func TestAttachmentSizeBound(t *testing.T) {
	e := newEnv(t)
	file := bytes.Repeat([]byte{0xff, 0x00, '=', 'x'}, 300)
	qp := strings.Repeat("=FF=00=3Dx", 300)
	b64 := base64.StdEncoding.EncodeToString(file)
	var wrapped strings.Builder
	for len(b64) > 76 {
		wrapped.WriteString(b64[:76] + "\n")
		b64 = b64[76:]
	}
	wrapped.WriteString(b64 + "\n")
	part := func(name, enc, body string) string {
		return "--b\nContent-Type: application/octet-stream; name=\"" + name + "\"\nContent-Disposition: attachment\n" +
			"Content-Transfer-Encoding: " + enc + "\n\n" + body + "\n"
	}
	uid := e.box.deliver("INBOX", "From: a@example.org\nSubject: s\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n"+
		part("a.bin", "base64", wrapped.String())+part("b.bin", "quoted-printable", qp)+part("c.bin", "x-uuencode", "begin\n")+"--b--\n")
	var msg mailc.Message
	e.must(mailc.MessageGet.ID, map[string]any{"id": e.ref("INBOX", uid)}, &msg)
	if len(msg.Attachments) != 3 {
		t.Fatalf("attachments %+v", msg.Attachments)
	}
	c := e.files(mailc.AttachmentDownloadID, nil)
	for i, want := range []struct {
		enc     string
		decoded int64
	}{{"base64", int64(len(file))}, {"quoted-printable", int64(len(file))}, {"", 0}} {
		a := msg.Attachments[i]
		var res kit.FileResult
		if err := e.invoke(c, mailc.AttachmentDownloadID, map[string]any{"id": msg.ID, "part": a.Part, "deliver": "inline"}, &res); err != nil {
			t.Fatal(err)
		}
		mt := c.metas[i]
		if a.Encoding != want.enc || mt.SizeAtMost < want.decoded || mt.SizeAtMost > a.Size {
			t.Errorf("part %s (%q, %d encoded): bound %d, decoded %d", a.Part, a.Encoding, a.Size, mt.SizeAtMost, want.decoded)
		}
	}
}

func TestForward(t *testing.T) {
	e := newEnv(t)
	e.conn.Config["smtp_host"] = "smtp.example.com"
	uid := e.box.deliver("INBOX", "From: Alice <alice@example.org>\nTo: me@example.com\nBcc: secret@example.org\nSubject: Contract\nMessage-ID: <c@example.org>\n"+
		"MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b\n\n--b\nContent-Type: text/plain\n\nsigned\n"+
		"--b\nContent-Type: application/pdf\nContent-Transfer-Encoding: base64\n\nAAECAw==\n--b--\n")
	orig := bytes.Replace(e.box.find("INBOX", uid).raw, []byte("Bcc: secret@example.org\r\n"), nil, 1)
	var out mailc.Sent
	e.must(mailc.MessageForward.ID, map[string]any{"id": e.ref("INBOX", uid),
		"to": []string{"lawyer@example.net"}, "body": "FYI"}, &out)
	if len(e.box.submitted) != 1 {
		t.Fatal("not submitted")
	}
	sub := e.box.submitted[0].data
	ps := parts(t, sub)
	if len(ps) != 2 || !strings.HasPrefix(ps[1].h["Content-Type"][0], "message/rfc822") || !bytes.Equal(ps[1].body, orig) {
		t.Fatalf("forwarded parts %d: %q", len(ps), sub)
	}
	if bytes.Contains(sub, []byte("secret@example.org")) {
		t.Error("the forwarded message's Bcc went out")
	}
	if h, _ := mail.ReadMessage(bytes.NewReader(sub)); h == nil || !strings.HasPrefix(h.Header.Get("Subject"), "Fwd: Contract") {
		t.Errorf("subject")
	}
}

// A forwarded message's Bcc and Resent-Bcc fields are removed whatever its line ends: CRLF, LF, a bare CR (a server
// may store a message with old Mac line ends as it got it) or a mix; its body keeps a line that only looks like one.
func TestForwardStripsBccAnyLineEnd(t *testing.T) {
	for _, eol := range []string{"\r\n", "\n", "\r", "mixed"} {
		e := newEnv(t)
		e.conn.Config["smtp_host"] = "smtp.example.com"
		end := func(i int) string {
			if eol == "mixed" {
				return []string{"\r\n", "\r", "\n"}[i%3]
			}
			return eol
		}
		raw := "From: Alice <alice@example.org>" + end(0) + "Bcc: secret@example.org," + end(1) + " hidden@example.org" +
			end(2) + "To: me@example.com" + end(3) + "resent-bcc : other@example.org" + end(4) + "Subject: Contract" +
			end(5) + end(6) + "Bcc: kept in the body" + end(7)
		f := e.box.folders["INBOX"]
		f.msgs = append(f.msgs, &fakeMsg{uid: 9, raw: []byte(raw)})
		var out mailc.Sent
		e.must(mailc.MessageForward.ID, map[string]any{"id": e.ref("INBOX", 9), "to": []string{"lawyer@example.net"}}, &out)
		sub := e.box.submitted[0].data
		ps := parts(t, sub)
		fwd := ps[1].body // decoded
		for _, s := range []string{"secret@", "hidden@", "other@"} {
			if bytes.Contains(fwd, []byte(s)) {
				t.Errorf("%q: the forwarded message's blind recipient %s went out: %q", eol, s, fwd)
			}
		}
		// In the mix, Subject follows resent-bcc after a bare CR: to a reader that ends lines only at LF it is part of
		// that field's value, and goes with it.
		if (eol != "mixed" && !bytes.Contains(fwd, []byte("Subject: Contract"))) || !bytes.Contains(fwd, []byte("Bcc: kept in the body")) {
			t.Errorf("%q: forwarded %q", eol, fwd)
		}
	}
}

// Removing a field keeps every other byte, line ends included, and finds the field after any line end.
func TestStripFieldLineEnds(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"A: 1\r\nBcc: x\r\n y\r\nB: 2\r\n\r\nBcc: body\r\n", "A: 1\r\nB: 2\r\n\r\nBcc: body\r\n"},
		{"A: 1\nBcc: x\n\ty\nB: 2\n\nBcc: body\n", "A: 1\nB: 2\n\nBcc: body\n"},
		{"A: 1\rBcc: x\r y\rB: 2\r\rBcc: body\r", "A: 1\rB: 2\r\rBcc: body\r"},
		{"A: 1\rBcc: x\r\nB: 2\n\r\nBcc: body", "A: 1\r\nB: 2\n\r\nBcc: body"}, // the LF line A: 1… still ends
		{"A: 1\r\rBcc: body\r", "A: 1\r\rBcc: body\r"},
		// A blank line to a reader of any line end, a Bcc field to an LF reader: it goes.
		{"Subject: x\r\r\nBcc: s\r\n y\r\n\r\nbody", "Subject: x\r\r\n\r\nbody"},
		{"Subject: x\r\r\nBcc: s\rTo: t\r\nC: 3\r\n\r\nbody", "Subject: x\r\r\nC: 3\r\n\r\nbody"},
		{"Bcc: x", ""},
	} {
		if got := string(mailc.StripField([]byte(c.in), "Bcc")); got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
	}
}

// A long name the part header writes as RFC 2231 (not ASCII) is shortened, its extension kept, so no header line
// of the message passes RFC 5322's 998 characters.
func TestAttachLongNameFitsLine(t *testing.T) {
	e := newEnv(t)
	e.conn.Config["smtp_host"] = "smtp.example.com"
	name := strings.Repeat("報告", 120) + ".pdf"
	c := e.files(mailc.MessageAttachSend.ID, map[string][]byte{name: []byte("x")}, name)
	in := map[string]any{"to": []string{"bob@example.org"}, "subject": "Q4", "body": "See the file.",
		"files": []map[string]string{{"stage": "stg_" + strings.Repeat("a", 26)}}}
	var out mailc.Sent
	if err := e.invoke(c, mailc.MessageAttachSend.ID, in, &out); err != nil {
		t.Fatal(err)
	}
	sub := e.box.submitted[0].data
	for line := range bytes.SplitSeq(sub, []byte("\r\n")) {
		if len(line) > 998 {
			t.Fatalf("a line of %d characters: %.80s…", len(line), line)
		}
	}
	ps := parts(t, sub)
	_, params, err := mime.ParseMediaType(ps[1].h["Content-Disposition"][0])
	if err != nil || !strings.HasSuffix(params["filename"], ".pdf") || !strings.HasPrefix(params["filename"], "報告報告") {
		t.Fatalf("filename %q: %v", params["filename"], err)
	}
}
