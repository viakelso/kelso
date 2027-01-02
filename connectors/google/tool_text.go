package google

import (
	"html"
	"mime"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"viakelso.com/kelso/connectors/kit"
)

// What Google's Gmail tools make of the plain text they are given. They write an HTML form of it next to the text, put the text
// of the message answered below a reply draft, and lead every web address through google.com.

// toolHTML is the HTML form: one block of text and line breaks. In a reply draft the quote follows, after the end of the document
// when the draft is new and before it once the draft was changed.
var toolHTML = regexp.MustCompile(`(?s)^\s*<html><body><div dir="auto">((?:[^<]|<br\s*/?>)*)</div>(?:</body></html>)?` +
	`(<br\s*/?><div class="gmail_extra">.*<blockquote class="gmail_quote".*</blockquote>.*</div>)?(?:</body></html>)?\s*$`)

var htmlBreak = regexp.MustCompile(`<br\s*/?>`)

// toolForm reports whether p holds nothing but a plain text in the form that Google's tools give it, so that replacing the text loses
// nothing, and whether the message answered is quoted below. Any formatting, attachment or unreadable part makes it false.
func toolForm(p *gmailPart) (is, quoted bool) {
	texts := map[string][]string{}
	var walk func(p *gmailPart, depth int) bool
	walk = func(p *gmailPart, depth int) bool {
		if p == nil || depth > maxPartDepth || p.isAttachment() {
			return false
		}
		mt, _, _ := mime.ParseMediaType(p.MimeType)
		if strings.HasPrefix(mt, "multipart/") {
			return !slices.ContainsFunc(p.Parts, func(c gmailPart) bool { return !walk(&c, depth+1) })
		}
		b, ok := decodeData(p.Body.Data)
		s, known := decodeCharset(b, p.charset())
		texts[mt] = append(texts[mt], s)
		return ok && known && (mt == "text/plain" || mt == "text/html")
	}
	if !walk(p, 0) || len(texts["text/html"]) != 1 || len(texts["text/plain"]) > 1 {
		return false, false
	}
	m := toolHTML.FindStringSubmatch(texts["text/html"][0])
	if m == nil {
		return false, false
	}
	shown := html.UnescapeString(htmlBreak.ReplaceAllString(m[1], "\n"))
	for _, plain := range texts["text/plain"] { // the HTML form could say something else
		if !slices.Equal(strings.Fields(plain), strings.Fields(shown)) {
			return false, false
		}
	}
	return true, m[2] != ""
}

// linkNote is the risk note of a mail or draft whose text may have a web address, as Google's tools write it.
const linkNote = "Google changes each web address in the text into one that leads through google.com to the address shown. kelso can't turn that off."

// linkNotes is linkNote where it may hold. Google also changes an address without https:// before it, such as example.com.
func linkNotes(ctx kit.Ctx, text string) []string {
	if kit.ByTool(ctx) && mayLink.MatchString(text) {
		return []string{linkNote}
	}
	return nil
}

var mayLink = regexp.MustCompile(`(?i)https?://|[\p{L}\p{N}-]\.[\p{L}]{2,}`)

// googleLink is a web address as Google's tools write it.
var googleLink = regexp.MustCompile(`https://www\.google\.com/url\?q=([^\s&<>"]+)&source=gmail&ust=[0-9]+&sa=E`)

// ownLinks gives a text that Google's tools wrote its own web addresses back. The tools change them again at each write: without
// this, every change of a draft, and its sending, would put one more of Google's around each.
func ownLinks(text string) string {
	return googleLink.ReplaceAllStringFunc(text, func(l string) string {
		to, err := url.PathUnescape(googleLink.FindStringSubmatch(l)[1])
		lower := strings.ToLower(to)
		if err != nil || !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") ||
			strings.ContainsFunc(to, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
			return l
		}
		return to
	})
}
