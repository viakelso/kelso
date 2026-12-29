package google

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"io"
	"mime"
	"mime/multipart"
	"net/mail"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/kit"
)

// mimeBase64 is the broker's base64_mime encoding: 76-character lines joined by CRLF.
func mimeBase64(b []byte) string {
	s := base64.StdEncoding.EncodeToString(b)
	var out []string
	for len(s) > 76 {
		out = append(out, s[:76])
		s = s[76:]
	}
	return strings.Join(append(out, s), "\r\n")
}

// TestAttachmentEnvelopeParses checks that the envelope with the encoded file is a well-formed multipart/related
// upload whose message carries the text and the file intact.
func TestAttachmentEnvelopeParses(t *testing.T) {
	file := make([]byte, 100_003)
	_, _ = rand.Read(file)
	img := []byte("\x89PNG small")
	st := kit.StageInfo{ID: "stg_a", Name: "scan; \"x\".pdf", Type: "application/pdf", Size: int64(len(file))}
	st2 := kit.StageInfo{ID: "stg_b", Name: "photo.png", Type: "image/png", Size: int64(len(img))}
	files := []kit.StageInfo{st, st2}
	d, err := toDraft(connCtx{}, MessageSendIn{To: []string{"Ann <ann@example.com>"}, Subject: "Scan", Body: "Attached."})
	if err != nil {
		t.Fatal(err)
	}
	e, err := attachmentEnvelope(d, map[string]any{"threadId": "t1"}, files)
	if err != nil {
		t.Fatal(err)
	}
	if len(e.files) != 2 || e.files[0].Stage != "stg_a" || len(e.files[0].Gap) != 0 || e.files[1].Encoding != kit.EncBase64MIME {
		t.Fatalf("files %+v", e.files)
	}
	body := string(e.prefix) + mimeBase64(file) + string(e.files[1].Gap) + mimeBase64(img) + string(e.suffix)
	_, params, err := mime.ParseMediaType(e.ctype)
	if err != nil {
		t.Fatal(err)
	}
	mr := multipart.NewReader(strings.NewReader(body), params["boundary"])
	var parts []string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(p)
		parts = append(parts, string(b))
	}
	if len(parts) != 2 || parts[0] != `{"threadId":"t1"}` {
		t.Fatalf("parts %q", parts[:1])
	}
	m, err := mail.ReadMessage(strings.NewReader(parts[1]))
	if err != nil {
		t.Fatal(err)
	}
	if m.Header.Get("Subject") != "Scan" {
		t.Errorf("subject %q", m.Header.Get("Subject"))
	}
	atts, err := fakes.GmailMailParts(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if len(atts) != 2 || atts[0].Name != st.Name || atts[0].Type != "application/pdf" || !bytes.Equal(atts[0].Content, file) ||
		atts[1].Name != "photo.png" || !bytes.Equal(atts[1].Content, img) {
		t.Fatalf("attachments %+v", atts)
	}
}

// TestAttachmentHeadersHoldOneHeaderEach: a name or a type with line breaks, quotes or parameters can't add a header
// or a parameter to the attachment's part.
func TestAttachmentHeadersHoldOneHeaderEach(t *testing.T) {
	h := attachmentHeaders(kit.StageInfo{Name: "a\r\nBcc: eve@example.com\".pdf", Type: "text/plain; x=\"y\"\r\nBcc: eve@example.com"})
	lines := strings.Split(strings.TrimSuffix(h, "\r\n\r\n"), "\r\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "Content-Type: application/octet-stream;") ||
		!strings.HasPrefix(lines[1], "Content-Disposition: attachment;") || lines[2] != "Content-Transfer-Encoding: base64" {
		t.Fatalf("headers %q", lines)
	}
	_, params, err := mime.ParseMediaType(strings.TrimPrefix(lines[1], "Content-Disposition: "))
	if err != nil || params["filename"] != "aBcc: eve@example.com\".pdf" {
		t.Fatalf("filename %q, %v", params["filename"], err)
	}
}

// connCtx is a kit.Ctx that knows only its connection (no settings): enough for code that reads settings and sends
// nothing.
type connCtx struct {
	kit.Ctx
	conn kit.Connection
}

func (c connCtx) Connection() kit.Connection { return c.conn }
