package google

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/mail"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"

	"viakelso.com/kelso/connectors/kit"
)

func b64url(s string) string { return base64.URLEncoding.EncodeToString([]byte(s)) }

// parseMessage parses a composed message with the standard library, as a receiving mail system would.
func parseMessage(t testing.TB, raw []byte) (*mail.Message, string) {
	t.Helper()
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("composed message does not parse: %v\n%s", err, raw)
	}
	b, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
	if err != nil {
		t.Fatalf("body is not base64: %v", err)
	}
	return m, string(b)
}

func mustAddr(t testing.TB, s string) address {
	t.Helper()
	a, err := parseAddress(s)
	if err != nil {
		t.Fatalf("parseAddress(%q): %v", s, err)
	}
	return a
}

// MIME: compose and parse round trip, encoded words, no header injection.
func TestComposeRoundTrip(t *testing.T) {
	d := draft{
		To:        []address{mustAddr(t, "Ann <ann@example.com>"), mustAddr(t, "bob@example.com")},
		Cc:        []address{mustAddr(t, "Zoë Ünal <zoe@example.com>")},
		Bcc:       []address{mustAddr(t, `"Doe, Jane" <jane@example.com>`)},
		Subject:   "Grüße, team",
		Body:      "Hallo\nzweite Zeile\r\ndritte\rvierte",
		InReplyTo: "<a1@mail.example.com>",
	}
	raw, err := d.rfc5322()
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(raw), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("line %d is %d octets", i, len(line))
		}
		if strings.ContainsAny(line, "\r\n") {
			t.Fatalf("bare line break in line %d", i)
		}
	}
	m, body := parseMessage(t, raw)
	dec := new(mime.WordDecoder)
	subject, err := dec.DecodeHeader(m.Header.Get("Subject"))
	if err != nil || subject != "Grüße, team" {
		t.Fatalf("subject %q, %v", subject, err)
	}
	check := func(name string, want ...string) {
		t.Helper()
		list, err := m.Header.AddressList(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		var got []string
		for _, a := range list {
			got = append(got, a.Name+"|"+a.Address)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s = %q, want %q", name, got, want)
		}
	}
	check("To", "Ann|ann@example.com", "|bob@example.com")
	check("Cc", "Zoë Ünal|zoe@example.com")
	check("Bcc", "Doe, Jane|jane@example.com")
	if got := m.Header.Get("In-Reply-To"); got != "<a1@mail.example.com>" {
		t.Fatalf("In-Reply-To %q", got)
	}
	if got := m.Header.Get("References"); got != "<a1@mail.example.com>" {
		t.Fatalf("References %q", got)
	}
	if body != "Hallo\r\nzweite Zeile\r\ndritte\r\nvierte" {
		t.Fatalf("body %q", body)
	}
	want := []string{"To", "Cc", "Bcc", "Subject", "In-Reply-To", "References", "Mime-Version", "Content-Type", "Content-Transfer-Encoding"}
	if len(m.Header) != len(want) {
		t.Fatalf("headers %v, want exactly %v", m.Header, want)
	}
	// Deterministic: the same draft gives the same bytes (the approval can bind the exact request).
	again, _ := d.rfc5322()
	if !bytes.Equal(raw, again) {
		t.Fatal("composition is not deterministic")
	}
}

func TestComposeLongValuesFold(t *testing.T) {
	long := strings.Repeat("Größe ", 80) // 480 runes, non-ASCII: many encoded words
	var to []address
	for i := range 100 {
		to = append(to, address{Name: strings.Repeat("Ü", 150), Addr: "user" + strings.Repeat("x", i%40) + "@example.com"})
	}
	raw, err := draft{To: to, Subject: long, Body: "x"}.rfc5322()
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(raw), "\r\n") {
		if len(line) > 998 {
			t.Fatalf("line %d is %d octets", i, len(line))
		}
	}
	m, _ := parseMessage(t, raw)
	subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil || strings.ReplaceAll(subject, " ", "") != strings.ReplaceAll(long, " ", "") {
		// Whitespace between adjacent encoded words is not part of the text (RFC 2047 6.2); the encoder keeps
		// every character inside the words.
		t.Fatalf("subject round trip: %q, %v", subject, err)
	}
	list, err := m.Header.AddressList("To")
	if err != nil || len(list) != 100 || list[0].Name != strings.Repeat("Ü", 150) {
		t.Fatalf("To round trip: %d, %v", len(list), err)
	}
}

func TestComposeRefuses(t *testing.T) {
	ok := []address{{Addr: "ann@example.com"}}
	cases := map[string]draft{
		"no recipients":          {Subject: "s"},
		"CRLF in subject":        {To: ok, Subject: "hi\r\nBcc: x@evil.example"},
		"LF in subject":          {To: ok, Subject: "hi\nBcc: x@evil.example"},
		"NUL in subject":         {To: ok, Subject: "a\x00b"},
		"line separator":         {To: ok, Subject: "a\u2028b"},
		"long subject":           {To: ok, Subject: strings.Repeat("a", maxSubject+1)},
		"invalid UTF-8":          {To: ok, Subject: "a\xffb"},
		"bad in-reply-to":        {To: ok, Subject: "s", InReplyTo: "<a@b>\r\nBcc: x@evil.example"},
		"in-reply-to no angle":   {To: ok, Subject: "s", InReplyTo: "a@b"},
		"in-reply-to with space": {To: ok, Subject: "s", InReplyTo: "<a b@c>"},
	}
	for name, d := range cases {
		if _, err := d.rfc5322(); err == nil {
			t.Errorf("%s: composed", name)
		}
	}
}

func TestEncodedWordLookalikesAreEncoded(t *testing.T) {
	// ASCII text that a reader would decode as an encoded word is itself encoded, so it reads back literally.
	raw, err := draft{To: []address{{Name: "=?UTF-8?B?QWRtaW4=?=", Addr: "a@example.com"}}, Subject: "=?UTF-8?B?QWRtaW4=?=", Body: ""}.rfc5322()
	if err != nil {
		t.Fatal(err)
	}
	m, _ := parseMessage(t, raw)
	s, _ := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if s != "=?UTF-8?B?QWRtaW4=?=" {
		t.Fatalf("subject %q", s)
	}
	list, err := m.Header.AddressList("To")
	if err != nil || list[0].Name != "=?UTF-8?B?QWRtaW4=?=" {
		t.Fatalf("name %v %v", list, err)
	}
}

func TestParseAddress(t *testing.T) {
	good := map[string]address{
		"ann@example.com":                  {Addr: "ann@example.com"},
		"  Ann@Example.COM ":               {Addr: "Ann@Example.COM"},
		"<ann@example.com>":                {Addr: "ann@example.com"},
		"Ann <ann@example.com>":            {Name: "Ann", Addr: "ann@example.com"},
		`"Doe, Ann" <ann@example.com>`:     {Name: "Doe, Ann", Addr: "ann@example.com"},
		"Zoë Ünal <zoe@mail.example.co>":   {Name: "Zoë Ünal", Addr: "zoe@mail.example.co"},
		"o'brien+tag@sub-1.example.com":    {Addr: "o'brien+tag@sub-1.example.com"},
		"first.last@example.museum":        {Addr: "first.last@example.museum"},
		"x@xn--bcher-kva.example":          {Addr: "x@xn--bcher-kva.example"},
		"a!#$%&'*+/=?^_`{|}~-@example.com": {Addr: "a!#$%&'*+/=?^_`{|}~-@example.com"},
	}
	for in, want := range good {
		got, err := parseAddress(in)
		if err != nil || got != want {
			t.Errorf("parseAddress(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	bad := []string{
		"", "ann", "@example.com", "ann@", "ann@example", "ann@@example.com", "ann@ex@ample.com",
		"ann@example.123", "ann@1.2.3.4", "ann@[127.0.0.1]", ".ann@example.com", "ann.@example.com", "a..b@example.com",
		"ann@-example.com", "ann@example-.com", "ann@exa_mple.com", "ann@example..com",
		"ann@example.com\r\nBcc: x@evil.example", "Ann <ann@example.com>\r\nBcc: <x@evil.example>",
		"Ann <ann@example.com", "Ann ann@example.com>", "A <b> <ann@example.com>", "Ann <ann@example.com> x",
		`"Ann <ann@example.com>`, `An"n <ann@example.com>`, `A\n <ann@example.com>`,
		"Ann\u202e <ann@example.com>", "Ann\x00 <ann@example.com>", "Ann\u200b <ann@example.com>",
		"jürgen@example.com", "ann@exämple.com", "аnn@example.com", // Cyrillic а
		"group: ann@example.com;", "ann@example.com (comment)", "<@route:ann@example.com>",
		strings.Repeat("a", 65) + "@example.com", "a@" + strings.Repeat("b", 64) + ".com",
		strings.Repeat("N", maxDisplayName+1) + " <ann@example.com>", "a@b.c\xff",
	}
	for _, in := range bad {
		if a, err := parseAddress(in); err == nil {
			t.Errorf("parseAddress(%q) accepted %+v", in, a)
		} else if !errors.Is(err, errAddress) {
			t.Errorf("parseAddress(%q): error %v, want the fixed errAddress", in, err)
		}
	}
}

func TestDecodeWords(t *testing.T) {
	cases := map[string]string{
		"plain": "plain",
		"=?UTF-8?B?R3LDvMOfZQ==?= =?ISO-8859-1?Q?caf=E9?=": "Grüßecafé",
		"=?windows-1252?Q?=93quoted=94?=":                  "“quoted”",
		"=?utf-8?q?a_b?=":                                  "a b",
		"=?x-unknown?B?QUJD?=":                             "=?x-unknown?B?QUJD?=",
		"=?UTF-8?B?not base64!?=":                          "=?UTF-8?B?not base64!?=",
	}
	for in, want := range cases {
		if got := decodeWords(in); got != want {
			t.Errorf("decodeWords(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOneLine(t *testing.T) {
	if got := oneLine(" a\r\n\tb\x00c\u2028d\xff "); got != "a   b c d�" {
		t.Fatalf("%q", got)
	}
}

func textOf(p *gmailPart) (string, bodySource) {
	b := bodyText(p)
	return b.Text, b.From
}

// HTML-only bodies as text.
func TestBodyText(t *testing.T) {
	html := &gmailPart{MimeType: "text/html", Body: gmailBody{Data: b64url("<div>Hi&nbsp;<b>there</b></div><p>Line 2 &amp; more</p>")}}
	if got, from := textOf(html); got != "Hi there\nLine 2 & more" || from != bodyHTML {
		t.Fatalf("html: %q %s", got, from)
	}
	alt := &gmailPart{MimeType: "multipart/alternative", Parts: []gmailPart{
		{MimeType: "text/plain", Body: gmailBody{Data: b64url("plain\r\ntext")}},
		{MimeType: "text/html", Body: gmailBody{Data: b64url("<p>rich</p>")}},
	}}
	if got, from := textOf(alt); got != "plain\ntext" || from != bodyPlain {
		t.Fatalf("alternative: %q %s", got, from)
	}
	mixed := &gmailPart{MimeType: "multipart/mixed", Parts: []gmailPart{
		{MimeType: "text/plain", Body: gmailBody{Data: b64url("caf\xe9\x01")},
			Headers: []gmailHeader{{Name: "Content-Type", Value: `text/plain; charset="ISO-8859-1"`}}},
		{MimeType: "text/plain", Filename: "notes.txt", Body: gmailBody{AttachmentID: "att1"}},
		{MimeType: "text/plain", Body: gmailBody{Data: b64url("secret attachment")},
			Headers: []gmailHeader{{Name: "Content-Disposition", Value: "attachment"}}},
		{MimeType: "application/pdf", Filename: "x.pdf", Body: gmailBody{AttachmentID: "att2"}},
	}}
	if got, from := textOf(mixed); got != "café" || from != bodyPlain {
		t.Fatalf("mixed: %q %s", got, from)
	}
	unpadded := &gmailPart{MimeType: "text/plain", Body: gmailBody{Data: strings.TrimRight(b64url("ab"), "=")}}
	if got := bodyText(unpadded).Text; got != "ab" {
		t.Fatalf("unpadded: %q", got)
	}
	if got, from := textOf(&gmailPart{MimeType: "image/png", Body: gmailBody{Data: b64url("x")}}); got != "" || from != bodyNone {
		t.Fatalf("none: %q %s", got, from)
	}
	if got, from := textOf(nil); got != "" || from != bodyNone {
		t.Fatalf("nil: %q %s", got, from)
	}
	// A hostile tree deeper than maxPartDepth is read down to the limit, without recursion trouble.
	deep := &gmailPart{MimeType: "text/plain", Body: gmailBody{Data: b64url("deep")}}
	for range 10 * maxPartDepth {
		deep = &gmailPart{MimeType: "multipart/mixed", Parts: []gmailPart{*deep}}
	}
	if got := bodyText(deep).Text; got != "" {
		t.Fatalf("deep: %q", got)
	}
}

func TestHTMLToText(t *testing.T) {
	cases := map[string]string{
		"<html><head><title>T</title><style>p{}</style></head><body><p>A</p><script>alert(1)</script>B</body></html>": "A\nB",
		"<ul><li>one</li><li>two</li></ul>":     "• one\n• two",
		"a<br>b<br/>c<BR />d":                   "a\nb\nc\nd",
		"<!-- hidden --><p>x &lt;y&gt; &#39;z'": "x <y> 'z'",
		"1 < 2 and 3 > 2":                       "1 < 2 and 3 > 2",
		"<p>a</p>\n\n\n\n<p>b</p>":              "a\n\nb",
	}
	for in, want := range cases {
		if got := htmlToText(in); got != want {
			t.Errorf("htmlToText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDecodeCharset(t *testing.T) {
	if s, ok := decodeCharset([]byte{0x80, 0x81, 'a'}, "windows-1252"); !ok || s != "€�a" {
		t.Fatalf("%q %v", s, ok)
	}
	if s, ok := decodeCharset([]byte("a\xffb"), "koi8-r"); ok || s != "a�b" {
		t.Fatalf("%q %v", s, ok)
	}
}

func TestTruncateRunes(t *testing.T) {
	if s, cut := truncateRunes("äöü", 2); s != "äö" || !cut {
		t.Fatalf("%q %v", s, cut)
	}
	if s, cut := truncateRunes("äöü", 3); s != "äöü" || cut {
		t.Fatalf("%q %v", s, cut)
	}
}

func FuzzParseAddress(f *testing.F) {
	for _, s := range []string{"ann@example.com", `"Doe, Ann" <ann@example.com>`, "Zoë <z@example.com>", "a <b@c.d>\r\nX: y"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		a, err := parseAddress(s)
		if err != nil {
			return
		}
		// Anything accepted composes into a message whose To header holds exactly that one address.
		raw, err := draft{To: []address{a}, Subject: "s", Body: ""}.rfc5322()
		if err != nil {
			t.Fatalf("accepted %q but can't compose: %v", s, err)
		}
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("accepted %q: message does not parse: %v", s, err)
		}
		list, err := m.Header.AddressList("To")
		if err != nil || len(list) != 1 || !strings.EqualFold(list[0].Address, a.Addr) {
			t.Fatalf("accepted %q: To reads back as %v, %v", s, list, err)
		}
		if a.Name != "" && list[0].Name != a.Name {
			t.Fatalf("accepted %q: name reads back as %q", s, list[0].Name)
		}
		if len(m.Header) != 5 {
			t.Fatalf("accepted %q: headers %v", s, m.Header)
		}
	})
}

func FuzzCompose(f *testing.F) {
	f.Add("Hello", "Body\nline", "<a@b.c>")
	f.Add("Grüße =?x?=", "\r\r\n", "")
	f.Fuzz(func(t *testing.T, subject, body, inReplyTo string) {
		raw, err := draft{To: []address{{Addr: "ann@example.com"}}, Subject: subject, Body: body, InReplyTo: inReplyTo}.rfc5322()
		if err != nil {
			return
		}
		m, err := mail.ReadMessage(bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("message does not parse: %v", err)
		}
		want := 5
		if inReplyTo != "" {
			want = 7
		}
		if len(m.Header) != want {
			t.Fatalf("subject %q made headers %v", subject, m.Header)
		}
		got, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
		if err != nil {
			t.Fatalf("subject does not decode: %v", err)
		}
		if strings.ReplaceAll(got, " ", "") != strings.ReplaceAll(subject, " ", "") && strings.TrimSpace(got) != strings.TrimSpace(subject) {
			t.Fatalf("subject %q reads back as %q", subject, got)
		}
		b, err := io.ReadAll(base64.NewDecoder(base64.StdEncoding, m.Body))
		if err != nil {
			t.Fatalf("body: %v", err)
		}
		if want := strings.ReplaceAll(normalizeNewlines(strings.ToValidUTF8(body, "�")), "\n", "\r\n"); string(b) != want {
			t.Fatalf("body %q reads back as %q", body, b)
		}
	})
}

func FuzzBodyText(f *testing.F) {
	f.Add("text/html", b64url("<p>a</p>"), `text/html; charset="windows-1252"`)
	f.Add("text/plain", "!!", "")
	f.Fuzz(func(t *testing.T, mimeType, data, contentType string) {
		p := &gmailPart{MimeType: "multipart/mixed", Parts: []gmailPart{{MimeType: mimeType, Body: gmailBody{Data: data},
			Headers: []gmailHeader{{Name: "Content-Type", Value: contentType}}}}}
		b := bodyText(p)
		if !utf8.ValidString(b.Text) || !utf8.ValidString(b.Hidden) || len(b.Links) > kit.MailLinks {
			t.Fatalf("invalid UTF-8 out of %q", data)
		}
	})
}

func FuzzHeaderValues(f *testing.F) {
	f.Add("=?UTF-8?B?R3LDvMOfZQ==?=")
	f.Add("a\r\n b")
	f.Fuzz(func(t *testing.T, v string) {
		p := &gmailPart{Headers: []gmailHeader{{Name: "Subject", Value: v}}}
		got := p.headerValue("subject")
		if !utf8.ValidString(got) || strings.ContainsAny(got, "\r\n\x00") {
			t.Fatalf("header %q projects to %q", v, got)
		}
	})
}

// FuzzMessageJSON feeds arbitrary users.messages.get answers through the projection: no panic, valid UTF-8, header
// values on one line.
func FuzzMessageJSON(f *testing.F) {
	f.Add(`{"id":"a","threadId":"t","labelIds":["INBOX"],"snippet":"x &amp; y","payload":{"mimeType":"text/plain","headers":[{"name":"From","value":"a@b.c"}],"body":{"data":"aGk="}}}`)
	f.Add(`{"payload":{"mimeType":"multipart/mixed","parts":[{"mimeType":"text/html","body":{"data":"PGI-aGk8L2I-"}}]}}`)
	f.Fuzz(func(t *testing.T, s string) {
		var m gmailMessage
		if json.Unmarshal([]byte(s), &m) != nil {
			return
		}
		sum := summarize(&m, defaultSummarySizes)
		vs := append([]string{sum.From.Name, sum.From.Address, sum.Subject, sum.Date, sum.Snippet, sum.MessageID, sum.InReplyTo},
			sum.References...)
		for _, l := range [][]Mailbox{sum.To, sum.Cc, sum.ReplyTo} {
			for _, mb := range l {
				vs = append(vs, mb.Name, mb.Address)
			}
		}
		for _, mb := range append([]Mailbox{sum.From}, sum.To...) {
			if mb.Address != "" && (strings.ContainsAny(mb.Address, " <>\"") || strings.Count(mb.Address, "@") < 1) {
				t.Fatalf("address %q", mb.Address)
			}
		}
		for _, v := range vs {
			if !utf8.ValidString(v) || strings.ContainsAny(v, "\r\n") {
				t.Fatalf("projected %q", v)
			}
		}
		if sum.Labels == nil || sum.Headers == nil {
			t.Fatal("labels and headers are never null")
		}
		if b := bodyText(m.Payload); !utf8.ValidString(b.Text) || !utf8.ValidString(b.Hidden) {
			t.Fatal("body is not UTF-8")
		}
	})
}
