package google

import (
	"strings"
	"testing"
)

// parseRawMessage reads a raw message as Gmail's format full shows it: part ids, media types, file names, and
// content decoded from base64 and quoted-printable; the body and attachments read as from format full.
func TestParseRawMessage(t *testing.T) {
	raw := "To: ann@example.com\r\nSubject: =?UTF-8?Q?Gr=C3=BC=C3=9Fe?=\r\nMIME-Version: 1.0\r\n" +
		"Content-Type: multipart/mixed; boundary=outer\r\n\r\n" +
		"--outer\r\nContent-Type: multipart/alternative; boundary=inner\r\n\r\n" +
		"--inner\r\nContent-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nGr=C3=BC=C3=9Fe=\r\n aus Berlin\r\n" +
		"--inner\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<p>hi</p>\r\n--inner--\r\n" +
		"--outer\r\nContent-Type: application/pdf; name=\"a.pdf\"\r\nContent-Disposition: attachment; filename=\"a.pdf\"\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\nJVBERi0x\r\n--outer--\r\n"
	p, err := parseRawMessage([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if p.MimeType != "multipart/mixed" || len(p.Parts) != 2 || p.Parts[0].Parts[1].PartID != "0.1" || p.headerValue("Subject") != "Grüße" {
		t.Fatalf("tree %+v", p)
	}
	if got := bodyText(p).Text; got != "Grüße aus Berlin" {
		t.Errorf("body %q", got)
	}
	att, _ := attachmentsOf("m1", p)
	if len(att) != 1 || att[0].Name != "a.pdf" || *att[0].Size != 6 || att[0].PartID != "1" {
		t.Errorf("attachments %+v", att)
	}
	if plainDraft(p) {
		t.Error("a multipart message is a plain draft")
	}
	plain, err := parseRawMessage([]byte("To: ann@example.com\r\nSubject: x\r\n\r\nhello\r\n"))
	if err != nil || !plainDraft(plain) || bodyText(plain).Text != "hello" {
		t.Fatalf("plain: %+v %v", plain, err)
	}
}

// A hostile message is refused, never a panic: parts nested past maxPartDepth, more than maxRawParts parts, a
// multipart without a boundary.
func TestParseRawMessageBounds(t *testing.T) {
	var deep strings.Builder
	for i := range maxPartDepth + 2 {
		deep.WriteString("Content-Type: multipart/mixed; boundary=b" + strings.Repeat("x", i) + "\r\n\r\n--b" + strings.Repeat("x", i) + "\r\n")
	}
	many := "Content-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\n\r\nx\r\n", maxRawParts+1) + "--b--\r\n"
	for name, raw := range map[string]string{
		"deep": deep.String(), "many": many, "no boundary": "Content-Type: multipart/mixed\r\n\r\nx\r\n", "empty": "",
		// White space before the colon (RFC 5322 obsolete syntax): Gmail may send to it as Bcc, textproto files it
		// under "Bcc ", so the recipient check wouldn't see it.
		"bcc before colon": "To: a@example.com\r\nBcc : e@evil.example\r\n\r\nhi\r\n",
		"to before colon":  "To\t: e@evil.example\r\n\r\nhi\r\n",
	} {
		if _, err := parseRawMessage([]byte(raw)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

func FuzzParseRawMessage(f *testing.F) {
	f.Add([]byte("To: a@b.c\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--\r\n"))
	f.Fuzz(func(_ *testing.T, raw []byte) {
		if p, err := parseRawMessage(raw); err == nil {
			_ = bodyText(p)
			_, _ = attachmentsOf("m", p)
		}
	})
}
