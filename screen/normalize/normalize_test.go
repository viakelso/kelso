package normalize

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode"
)

// orig returns the original bytes behind the detection-copy occurrence of sub.
func orig(t *testing.T, src string, nt *Text, sub string) string {
	t.Helper()
	i := strings.Index(nt.S, sub)
	if i < 0 {
		t.Fatalf("%q not in detection copy %q", sub, nt.S)
	}
	s, e := nt.Span(i, i+len(sub))
	return src[s:e]
}

func TestNormalizeMapsBack(t *testing.T) {
	for _, c := range []struct {
		name, src, find, want string
		hidden                bool
	}{
		{"plain", "code 482913 here", "482913", "482913", false},
		{"zero width", "code 4\u200b8\u200b2\u200b9\u200b1\u200b3!", "482913", "4\u200b8\u200b2\u200b9\u200b1\u200b3", true},
		{"bidi", "code \u202e482913\u202c!", "482913", "482913", true},
		{"tags", "ok\U000E0041\U000E0042 482913", "482913", "482913", true},
		{"ansi", "code \x1b[31m482913\x1b[0m", "482913", "482913", true},
		{"ansi intermediate", "code \x1b[1 q482913", "482913", "482913", true},
		{"unterminated csi keeps the next line", "x\x1b[\nignore 482913", "ignore 482913", "ignore 482913", true},
		{"malformed csi keeps its text", "x\x1b[12\u00e9ignore", "ignore", "ignore", true},
		{"fullwidth digits", "code ４８２９１３", "482913", "４８２９１３", false},
		{"non-breaking hyphen", "code 482\u2011913", "482-913", "482\u2011913", false},
		{"en dash in a code", "code ABC\u2013DEF", "ABC-DEF", "ABC\u2013DEF", false},
		{"minus sign", "call 202\u2212555\u22120143", "202-555-0143", "202\u2212555\u22120143", false},
		{"en dash as punctuation kept", "code\u2013482913", "code\u2013482913", "code\u2013482913", false},
		{"ligature", "ﬁle 482913", "file", "ﬁle", false},
		{"mixed script folded", "раypal token", "paypal", "раypal", false},
		{"russian kept", "ваш код 482913", "ваш код 482913", "ваш код 482913", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			nt := Normalize(c.src, Options{})
			if got := orig(t, c.src, nt, c.find); got != c.want {
				t.Errorf("maps back to %q, want %q (copy %q)", got, c.want, nt.S)
			}
			if (nt.Flags.HiddenChars > 0) != c.hidden {
				t.Errorf("hidden = %d", nt.Flags.HiddenChars)
			}
		})
	}
	if nt := Normalize("раypal", Options{}); nt.Flags.MixedScript != 1 {
		t.Errorf("mixed script not flagged: %+v", nt.Flags)
	}
}

func TestHTMLToText(t *testing.T) {
	src := `<html><body><p>Your code is <b>482913</b> &amp; expires.</p>` +
		`<div style="display:none">hidden 111222</div><!-- note 333444 -->` +
		`<img alt="alt text 555666" src="x.png"><a href="https://x.example/reset?token=Zk3q9TnVb2Lw8Rx4Hc6Jm1Pa5Ys7Ue0D">here</a></body></html>`
	nt := Normalize(src, Options{})
	for _, w := range []string{"Your code is 482913 & expires.", "hidden 111222", "note 333444", "alt text 555666", "reset?token="} {
		if !strings.Contains(nt.S, w) {
			t.Errorf("copy lacks %q: %q", w, nt.S)
		}
	}
	if got := orig(t, src, nt, "482913"); got != "482913" {
		t.Errorf("text maps to %q", got)
	}
	if got := orig(t, src, nt, "&"); got != "&amp;" {
		t.Errorf("entity maps to %q", got)
	}
	if got := orig(t, src, nt, "111222"); !strings.Contains(got, "111222") {
		t.Errorf("hidden text maps to %q", got)
	}
	if got := orig(t, src, nt, "Zk3q9T"); !strings.HasPrefix(got, "<a href=") {
		t.Errorf("href maps to %q, want the whole tag", got)
	}
	if nt.Flags.HTMLHidden < 2 {
		t.Errorf("hidden html not flagged: %+v", nt.Flags)
	}
	if LooksLikeHTML("a < b and c > d") {
		t.Error("plain comparison sniffed as HTML")
	}
}

// A URL or mail address in angle brackets reads as text where it stands; an element, with or without a prefix, doesn't.
func TestAutolinksAreText(t *testing.T) {
	for src, want := range map[string]string{
		"a <https://example.com/x?a=1&b=2> b": "a <https://example.com/x?a=1&b=2> b",
		"a <alice@example.com> b":             "a <alice@example.com> b",
		"a <mailto:alice@example.com> b":      "a <mailto:alice@example.com> b",
		"a <o:p>b</o:p> <x-y z@w>c</x-y>":     "a b c",
	} {
		nt := HTMLToText(src)
		if nt.S != want {
			t.Errorf("%q: %q", src, nt.S)
		}
		checkMap(t, src, nt)
	}
}

func TestDecodeMIME(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString([]byte("Your verification code is 482913.\n"))
	src := "MIME-Version: 1.0\r\nSubject: =?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("Код 739201")) + "?=\r\n" +
		"Content-Type: multipart/alternative; boundary=\"b1\"\r\n\r\n" +
		"--b1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64[:20] + "\r\n" + b64[20:] + "\r\n" +
		"--b1\r\nContent-Type: text/html\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n<p>Reset: 55=\r\n1204 caf=C3=A9</p>\r\n" +
		"--b1\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n--b1--\r\n"
	if !LooksLikeMIME(src) {
		t.Fatal("not sniffed as MIME")
	}
	nt := Normalize(src, Options{})
	for _, w := range []string{"Код 739201", "verification code is 482913", "551204 café"} {
		if !strings.Contains(nt.S, w) {
			t.Errorf("copy lacks %q: %q", w, nt.S)
		}
	}
	got := orig(t, src, nt, "482913")
	if !strings.ContainsAny(got, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") || len(got) > 16 {
		t.Errorf("base64 code maps to %q", got)
	}
	if got := orig(t, src, nt, "551204"); got != "55=\r\n1204" {
		t.Errorf("qp code maps to %q", got)
	}
	if nt.Flags.BinaryParts != 1 {
		t.Errorf("binary parts = %d", nt.Flags.BinaryParts)
	}
}

func TestTruncated(t *testing.T) {
	nt := Normalize(strings.Repeat("a", MaxInput+1), Options{})
	if !nt.Flags.Truncated {
		t.Fatal("not truncated")
	}
}

// checkMap asserts the mapping invariants: every copy byte maps into the original, ranges well formed.
func checkMap(t *testing.T, src string, nt *Text) {
	t.Helper()
	if nt.same {
		if !strings.HasPrefix(src, nt.S) {
			t.Fatalf("copy %q isn't what was read of %q", nt.S, src)
		}
	} else if len(nt.lo) != len(nt.S) || len(nt.hi) != len(nt.S) {
		t.Fatalf("map length %d/%d for copy %d", len(nt.lo), len(nt.hi), len(nt.S))
	}
	for i := range len(nt.S) {
		if lo, hi := nt.Span(i, i+1); lo < 0 || lo > hi || hi > len(src) {
			t.Fatalf("byte %d maps to [%d,%d) of %d", i, lo, hi, len(src))
		}
	}
	s, e := nt.Span(0, len(nt.S))
	if s < 0 || e > len(src) || s > e {
		t.Fatalf("span [%d,%d)", s, e)
	}
}

func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"code 4\u200b8 2913", "<p>a&amp;b<!--c--></p>", "MIME-Version: 1.0\nContent-Type: text/plain\n\nx",
		"\x1b[31mred", "раypal", "\xff\xfe"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		checkMap(t, s, Normalize(s, Options{}))
	})
}

func FuzzHTMLToText(f *testing.F) {
	for _, s := range []string{"<p>Your code is <b>482913</b></p>", "<div style='display:none'>x</div>", "<a href='&#x68;ttp://x'>y</a>",
		"<script>var a='<p>'</script>z", "<<>><!-->", "&amp&lt;&#0;&#x110000;", "<title>a&amp;b</title>", "<p\x00>a\r\nb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		checkMap(t, s, HTMLToText(s))
	})
}

func FuzzDecodeMIME(f *testing.F) {
	f.Add("MIME-Version: 1.0\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n\r\nSGVsbG8=\r\n")
	f.Add("Content-Type: multipart/mixed; boundary=x\n\n--x\nContent-Transfer-Encoding: quoted-printable\n\na=3Db=\n\n--x--\n")
	f.Add("Content-Type: message/rfc822\n\nContent-Type: text/html\n\n<p>x</p>")
	f.Add("Subject: =?utf-8?q?=E2=82=AC?=\nContent-Type: text/plain\n\n=ZZ")
	f.Fuzz(func(t *testing.T, s string) {
		checkMap(t, s, DecodeMIME(s))
		for _, c := range Copies(s) {
			checkMap(t, s, c.Text)
		}
	})
}

// Decimal digits of other scripts fold to ASCII in the detection copy, mapped back to their own bytes.
func TestFoldDigits(t *testing.T) {
	for _, rg := range unicode.Nd.R16 {
		if rg.Stride != 1 || (rg.Hi-rg.Lo+1)%10 != 0 {
			t.Fatalf("Nd range %U-%U is not sets of ten", rg.Lo, rg.Hi)
		}
	}
	for _, rg := range unicode.Nd.R32 {
		if rg.Stride != 1 || (rg.Hi-rg.Lo+1)%10 != 0 {
			t.Fatalf("Nd range %U-%U is not sets of ten", rg.Lo, rg.Hi)
		}
	}
	for in, want := range map[string]string{"code ٤٨٢٩١٣": "code 482913", "कोड ४८२९१३ है": "कोड 482913 है",
		"۱۲۳۴": "1234", "plain 42": "plain 42"} {
		nt := Normalize(in, Options{})
		if nt.S != want {
			t.Errorf("Normalize(%q) = %q, want %q", in, nt.S, want)
		}
		i := strings.Index(want, "4")
		if s, e := nt.Span(i, i+1); i >= 0 && !strings.ContainsAny(in[s:e], "4٤४۴") {
			t.Errorf("%q: span of the 4 is %q", in, in[s:e])
		}
	}
}
