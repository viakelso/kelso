package filter_test

import (
	"encoding/base64"
	"reflect"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/markers"
)

// Text that starts with MIME or HTTP headers is screened whole, whatever its headers say of the body: the text as it
// is, and every part decoded.
func TestHeaderBlockDoesntHideText(t *testing.T) {
	secret := canary.GitHubPAT("mime")
	const code = "Your verification code is 482913"
	multipart := "Content-Type: multipart/mixed; boundary=b1\n\n"
	manyParts := multipart + strings.Repeat("--b1\n\nfiller\n", 500)
	encoded := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for name, wrap := range map[string]func(s string) string{
		"HTTP request": func(s string) string {
			return "Host: api.example.com\nContent-Type: application/json\n\n{\"note\": \"" + s + "\"}"
		},
		"binary type":           func(s string) string { return "Content-Type: application/octet-stream\n\n" + s },
		"unknown multipart":     func(s string) string { return "Content-Type: multipart/mixed\n\n" + s },
		"not the encoding":      func(s string) string { return "Content-Transfer-Encoding: base64\n\n" + s },
		"part after many":       func(s string) string { return manyParts + "--b1\n\n" + s + "\n--b1--\n" },
		"before first boundary": func(s string) string { return multipart + s + "\n--b1\n\nx\n--b1--\n" },
		"after last boundary":   func(s string) string { return multipart + "--b1\n\nx\n--b1--\n" + s },
		"on a boundary line":    func(s string) string { return multipart + "--b1 " + s + "\n\nx\n--b1--\n" },
		"binary part": func(s string) string {
			return multipart + "--b1\nContent-Type: application/octet-stream\n\n" + s + "\n--b1--\n"
		},
		"after long headers": func(s string) string {
			return "Content-Type: text/plain\nX-Long: " + strings.Repeat("a ", 40<<10) + "\n\n" + s
		},
		"encoded binary part": func(s string) string {
			return multipart + "--b1\nContent-Type: application/json\nContent-Transfer-Encoding: base64\n\n" + encoded(s) + "\n--b1--\n"
		},
		"encoded part after many": func(s string) string {
			return manyParts + "--b1\nContent-Transfer-Encoding: base64\n\n" + encoded(s) + "\n--b1--\n"
		},
		"encoded part after the last boundary": func(s string) string {
			return multipart + "--b1--\n--b1\nContent-Transfer-Encoding: base64\n\n" + encoded(s) + "\n"
		},
	} {
		for kind, s := range map[string]string{"secret": secret, "otp": code} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				c := conn()
				c.Locks = []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindSecret, screen.KindOTP}}}
				for _, cn := range []screen.Connection{conn(), c} {
					r := runOp(t, cn, agentOp, issueFM, issues(wrap(s)))
					for sink, out := range map[string][]byte{"response": r.Response.JSON, "log": r.Log} {
						got := string(out)
						if strings.Contains(got, secret) || strings.Contains(got, "482913") ||
							strings.Contains(got, encoded(s)) {
							t.Errorf("%s: it survived", sink)
						}
						if !strings.Contains(got, "[kelso:") {
							t.Errorf("%s: no marker", sink)
						}
					}
				}
			})
		}
	}
}

// A secret inside a tag of an HTML text (its name, an attribute that shows no text) is removed too.
func TestSecretInsideMarkup(t *testing.T) {
	secret := canary.GitHubPAT("mime")
	for _, s := range []string{"<p>use <" + secret + "> here</p>", `<p data-key="` + secret + `">x</p>`} {
		r := runOp(t, conn(), agentOp, issueFM, issues(s))
		if strings.Contains(string(r.Response.JSON), secret) || strings.Contains(string(r.Log), secret) {
			t.Errorf("the secret survived in %q", strings.ReplaceAll(s, secret, "…"))
		}
	}
}

// A one-time code inside a tag of an HTML text (its name, an attribute that shows no text, a doctype) is removed too,
// in a text that is HTML and in an HTML part, encoded or not; what stands around it stays.
func TestCodeInsideMarkup(t *testing.T) {
	c := conn()
	c.Locks = []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindOTP}}}
	for name, s := range map[string]string{
		"tag name":     "Hi<br>Sign in: <Your verification code is 482913>",
		"attribute":    `<p data-x="Your verification code is 482913">hi</p>`,
		"style":        `<p style="Your verification code is 482913">hi</p>`,
		"names":        `<p your verification code is 482913>hi</p>`,
		"entities":     `<p data-x="Your verification code is &#52;82913">hi</p>`,
		"end tag":      `<p>hi</p your verification code is 482913>`,
		"doctype":      `<!DOCTYPE html Your verification code is 482913><p>hi</p>`,
		"in HTML part": "Content-Type: text/html\n\n" + `<x-y data-x="Your verification code is 482913">hi</x-y>`,
	} {
		r := runOp(t, c, agentOp, issueFM, issues(s))
		if got := body(t, r, 0); strings.Contains(got, "82913") || !strings.Contains(got, "[kelso:") || !strings.Contains(got, "erification code is ") {
			t.Errorf("%s: %q", name, got)
		}
	}
	encoded := base64.StdEncoding.EncodeToString([]byte(`<p data-x="Your verification code is 482913">hi</p>`))
	r := runOp(t, c, agentOp, issueFM, issues("Content-Type: text/html\nContent-Transfer-Encoding: base64\n\n"+encoded))
	if got := body(t, r, 0); strings.Contains(got, encoded) || !strings.Contains(got, "[kelso:") {
		t.Errorf("in an encoded part: %q", got)
	}
}

// A sign-in link inside a tag of an HTML text is removed too: a link in angle brackets is a tag to an HTML reader, and
// its label stands in the text before it. What stands around it stays.
func TestLinkInsideMarkup(t *testing.T) {
	c := conn()
	c.Locks = []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindAuthLink}}}
	const magic, labelled = "https://app.example.com/magic-link/ab12cd", "https://app.example.com/l/ab12cd"
	for name, tc := range map[string]struct{ link, text string }{
		"brackets":        {magic, "Hi<br>\nReset your password: Sign in: <" + magic + ">\nBye"},
		"no label":        {magic, "Hi<br>\nSee <" + magic + ">\nBye"},
		"labelled":        {labelled, "Hi<br>\nSign in: <" + labelled + ">\nBye"},
		"in an HTML part": {magic, "Content-Type: text/html\n\nHi<br>\nSign in: <" + magic + ">\nBye"},
		"attribute":       {magic, `Hi<p data-x="Sign in: ` + magic + `">hi</p>Bye`},
		"entity":          {"/magic-link/ab", `Hi<p data-x="Sign in: https://app.example.com/magic-link/ab&#49;2cd">hi</p>Bye`},
	} {
		got := body(t, runOp(t, c, agentOp, issueFM, issues(tc.text)), 0)
		if strings.Contains(got, tc.link) || !strings.Contains(got, "[kelso:") || !strings.Contains(got, "Hi<") || !strings.HasSuffix(got, "Bye") {
			t.Errorf("%s: %q", name, got)
		}
	}
	// A link that signs no one in stays, in brackets and in an attribute.
	const plain = `<p data-doc="https://example.com/docs/setup">Hi<br>` + "\nSee <https://example.com/docs/start></p>" + `<a href="https://example.com/help">Help</a>`
	if got := body(t, runOp(t, c, agentOp, issueFM, issues(plain)), 0); got != plain {
		t.Errorf("changed: %q", got)
	}
}

// A value with a link in angle brackets inside it is removed whole: to an HTML reader the link is a tag it doesn't know,
// and the value reads in one piece. Links between a value and its label don't part them either.
func TestValueSplitByALink(t *testing.T) {
	c := conn()
	c.Locks = []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindSecret, screen.KindOTP, screen.KindAuthLink}}}
	secret := canary.GitHubPAT("split")
	encoded := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	texts := map[string][3]string{}
	for _, link := range []string{"<https://a.b/c>", "<a@b>", "<st1:x>"} {
		texts["code "+link] = [3]string{"Your verification code is 482", link, "913"}
		texts["secret "+link] = [3]string{"key " + secret[:20], link, secret[20:]}
		texts["sign-in link "+link] = [3]string{"https://app.example.com/magic-link/", link, "ab12cd"}
	}
	texts["code far from its label"] = [3]string{"Your verification code is ", strings.Repeat("<smarttag:number>", 8), "482913"}
	for name, p := range texts {
		html := "<p>" + p[0] + p[1] + p[2] + "</p>"
		for form, text := range map[string]string{
			"HTML":         html,
			"HTML part":    "Content-Type: text/html\n\n" + html,
			"encoded part": "Content-Type: text/html\nContent-Transfer-Encoding: base64\n\n" + encoded(html),
		} {
			got := body(t, runOp(t, c, agentOp, issueFM, issues(text)), 0)
			if strings.Contains(got, p[2]) || strings.Contains(got, encoded(html)) || !strings.Contains(got, "[kelso:") {
				t.Errorf("%s, %s: %q", name, form, strings.ReplaceAll(got, p[2], "…"))
			}
		}
	}
}

// Ordinary markup holds no code: the sizes, colours and ids of a page about codes stay.
func TestMarkupWithoutCode(t *testing.T) {
	s := `<table class="code" width="600" cellpadding="0" style="max-width:600px;color:#202124"><tr>` +
		`<td id="promo-code" bgcolor="#333333" style="font-size:14px;color:#123456;padding:10px 2000px">Use it at the till.</td>` +
		`</tr></table><img src="https://example.com/a.png" width="1200" height="1080" class="verification-code-banner" data-id="ab12cd34">`
	if got := body(t, runOp(t, conn(), agentOp, issueFM, issues(s)), 0); got != s {
		t.Errorf("changed: %q", got)
	}
}

// A secret in an encoded part is found, or the field is reported, however the part names its encoding.
func TestEncodedPartsAreReadOrReported(t *testing.T) {
	secret := canary.GitHubPAT("mime")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	const cte = "Content-Transfer-Encoding: "
	for name, tc := range map[string]struct {
		text   string
		unread bool
	}{
		"comment":            {cte + "base64 (a (nested\\) one) comment)\n\n" + b64(secret), false},
		"comment before":     {cte + "(x) base64\n\n" + b64(secret), false},
		"quoted":             {cte + "\"base64\"\n\n" + b64(secret), false},
		"parameter":          {cte + "base64; x=y\n\n" + b64(secret), false},
		"two headers":        {cte + "base64\n" + cte + "7bit\n\n" + b64(secret), false},
		"two encodings":      {cte + "base64\n" + cte + "quoted-printable\n\n" + b64(secret), true},
		"unknown":            {cte + "x-uuencode\n\n" + b64(secret), true},
		"multipart":          {"Content-Type: multipart/mixed; boundary=b1\n" + cte + "base64\n\n" + b64("--b1\n\n"+secret+"\n--b1--\n"), false},
		"multipart, no part": {"Content-Type: multipart/mixed; boundary=b1\n" + cte + "base64\n\n" + b64(secret), false},
		"HTML attribute":     {"Content-Type: text/html\n" + cte + "base64\n\n" + b64(`<p data-key="`+secret+`">x</p>`), false},
	} {
		r := runOp(t, conn(), agentOp, issueFM, issues(tc.text))
		got := string(r.Response.JSON) + string(r.Log)
		if strings.Contains(got, b64(secret)) || !strings.Contains(got, "[kelso:") {
			t.Errorf("%s: it survived", name)
		}
		if reported := slices.Contains(r.Screening.Unscreened, "items[0].body"); reported != tc.unread {
			t.Errorf("%s: reported %v", name, reported)
		}
	}
	// A multipart that says it is encoded and isn't, as some mailers send, is read as it is.
	plain := "Content-Type: multipart/mixed; boundary=b1\n" + cte + "quoted-printable\n\n--b1\n\nhello\n--b1--\n"
	if r := runOp(t, conn(), agentOp, issueFM, issues(plain)); body(t, r, 0) != plain || len(r.Screening.Unscreened) != 0 {
		t.Errorf("a plain multipart: %q %v", body(t, r, 0), r.Screening.Unscreened)
	}
}

// What the filter can't read of a MIME text is never passed in silence: a binary part lists the field as unscreened,
// and withholds it under a lock; parts nested past the depth the normaliser decodes withhold it.
func TestUnreadableMIMEIsReported(t *testing.T) {
	bin := base64.StdEncoding.EncodeToString([]byte{0x89, 'P', 'N', 'G', 0, 0, 0xff, 0xfe})
	text := "Content-Type: multipart/mixed; boundary=b1\n\n--b1\n\nhello\n--b1\nContent-Type: image/png\n" +
		"Content-Transfer-Encoding: base64\n\n" + bin + "\n--b1--\n"
	r := runOp(t, conn(), agentOp, issueFM, issues(text))
	if body(t, r, 0) != text || !slices.Contains(r.Screening.Unscreened, "items[0].body") {
		t.Errorf("binary part: %q %v", body(t, r, 0), r.Screening.Unscreened)
	}
	c := conn()
	c.Locks = []screen.Lock{{Connection: "*", NeverPass: []string{screen.KindSecret}}}
	r = runOp(t, c, agentOp, issueFM, issues(text))
	if body(t, r, 0) != markers.Unreadable {
		t.Errorf("binary part under a lock: %q", body(t, r, 0))
	}

	nested := "Content-Transfer-Encoding: base64\n\n" + base64.StdEncoding.EncodeToString([]byte(canary.GitHubPAT("mime")))
	for range 40 {
		nested = "Content-Type: message/rfc822\n\n" + nested
	}
	r = runOp(t, conn(), agentOp, issueFM, issues(nested))
	if body(t, r, 0) != markers.FilterUnavailable || !slices.Contains(r.Screening.Unscreened, "items[0].body") {
		t.Errorf("deep nesting: %q %v", body(t, r, 0), r.Screening.Unscreened)
	}
}

// Reading a text as it is and decoded doesn't count a finding twice: a header block in front changes no count.
func TestFindingsCountedOnce(t *testing.T) {
	text := "token " + canary.GitHubPAT("mime")
	plain := runOp(t, conn(), agentOp, issueFM, issues(text)).Screening.Fields
	headed := runOp(t, conn(), agentOp, issueFM, issues("Content-Type: text/plain\n\n"+text)).Screening.Fields
	if len(plain) == 0 || !reflect.DeepEqual(plain, headed) {
		t.Errorf("plain %+v, after a header %+v", plain, headed)
	}
}
