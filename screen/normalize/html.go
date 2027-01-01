package normalize

import (
	"bytes"
	"html"
	"regexp"
	"strings"

	xhtml "golang.org/x/net/html"
)

var htmlSniff = regexp.MustCompile(`(?i)<(?:!doctype\s+html|html|head|body|div|p|br|span|a\s|table|td|tr|img|font|style|b|i|u|strong|em|ul|ol|li|h[1-6]|!--)[\s/>]`)

// LooksLikeHTML reports whether s has HTML markup worth parsing.
func LooksLikeHTML(s string) bool { return strings.Contains(s, "<") && htmlSniff.MatchString(s) }

// HTMLToText returns the detection copy of an HTML document: text content, autolinks included, then comments, hidden elements,
// script and style text, and alt, title, href, src and aria-label values, each mapped back into src. It never
// panics and accepts any input.
func HTMLToText(src string) *Text {
	var f Flags
	n := len(src)
	if len(src) > MaxInput {
		src, f.Truncated = src[:MaxInput], true
	}
	return htmlToText(identity(src), &f, true).text(n, f)
}

var (
	blockTags = map[string]bool{"p": true, "br": true, "div": true, "li": true, "tr": true, "td": true, "th": true,
		"h1": true, "h2": true, "h3": true, "h4": true, "h5": true, "h6": true, "table": true, "ul": true, "ol": true,
		"blockquote": true, "pre": true, "hr": true, "section": true, "article": true, "header": true, "footer": true,
		"title": true}
	voidTags = map[string]bool{"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
		"img": true, "input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true}
	textAttrs = map[string]bool{"alt": true, "title": true, "href": true, "src": true, "aria-label": true,
		"placeholder": true, "content": true, "value": true}
	hiddenStyle = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:[^.\d]|$)|opacity\s*:\s*0(?:[^.\d]|$)|(?:max-)?(?:height|width)\s*:\s*0(?:[^.\d]|$)`)
)

// autolink is a URL or mail address in angle brackets (CommonMark 6.5), as Markdown and plain-text mail write links.
// HTML takes it for a tag; it is no element of a page, and who reads the source reads a link.
var autolink = regexp.MustCompile(`^<(?:[A-Za-z][A-Za-z0-9.+-]{1,31}:[^\s<>]*|[^\s<>@"'=]+@[A-Za-z0-9.-]+)>$`)

type openTag struct {
	name   string
	hidden bool
}

// htmlToText tokenises src.b and emits text with mappings. Hidden material is appended after the visible text so
// the visible text keeps its shape for detectors. links reads autolinks as text; without it they are the unknown tags
// an HTML reader skips.
func htmlToText(src *mapped, f *Flags, links bool) *mapped {
	visible := &mapped{}
	extra := &mapped{}
	z := xhtml.NewTokenizer(bytes.NewReader(src.b))
	var stack []openTag
	hiddenDepth := 0
	pos := 0
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			break
		}
		raw := z.Raw()
		a, b := pos, pos+len(raw)
		if b > len(src.b) { // defensive: Raw always covers consumed input
			b = len(src.b)
		}
		pos = b
		link := tt != xhtml.TextToken && autolink.Match(raw)
		if link {
			f.Autolinks++
			if links {
				tt = xhtml.TextToken
			}
		}
		switch tt {
		case xhtml.TextToken:
			data := raw
			if !link {
				data = z.Text()
			}
			inRaw := len(stack) > 0 && (stack[len(stack)-1].name == "script" || stack[len(stack)-1].name == "style")
			dst := visible
			if hiddenDepth > 0 || inRaw {
				dst = extra
				f.HTMLHidden++
			}
			emitText(dst, src, a, b, data)
			if dst == extra {
				extra.emit([]byte("\n"), src, a, b)
			}
		case xhtml.CommentToken:
			f.HTMLHidden++
			extra.emit(z.Text(), src, a, b)
			extra.emit([]byte("\n"), src, a, b)
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken, xhtml.EndTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			hide := false
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				key := string(k)
				switch {
				case key == "hidden", key == "aria-hidden" && string(v) == "true":
					hide = true
				case key == "style" && hiddenStyle.Match(v):
					hide = true
				case textAttrs[key] && len(v) > 0:
					extra.emit(v, src, a, b)
					extra.emit([]byte("\n"), src, a, b)
				}
			}
			if blockTags[tag] {
				visible.emit([]byte("\n"), src, a, b)
			}
			switch {
			case tt == xhtml.EndTagToken:
				for i := len(stack) - 1; i >= 0; i-- {
					if stack[i].name == tag {
						for _, o := range stack[i:] {
							if o.hidden {
								hiddenDepth--
							}
						}
						stack = stack[:i]
						break
					}
				}
			case tt == xhtml.StartTagToken && !voidTags[tag] && len(stack) < 512:
				stack = append(stack, openTag{name: tag, hidden: hide})
				if hide {
					hiddenDepth++
					f.HTMLHidden++
				}
			}
		}
	}
	// Anything the tokenizer didn't hand out (it shouldn't happen) stays in the copy as it is.
	if pos < len(src.b) {
		visible.copyRange(src, pos, len(src.b))
	}
	if len(extra.b) > 0 {
		visible.emit([]byte("\n"), src, len(src.b), len(src.b))
		visible.copyRange(extra, 0, len(extra.b))
	}
	return visible
}

// emitText appends the decoded text data of the raw token src[a:b]. When decoding entity by entity reproduces
// data, each entity maps to its own bytes; otherwise the whole token is the source of every byte (coarser, never
// wrong).
func emitText(dst, src *mapped, a, b int, data []byte) {
	raw := src.b[a:b]
	if bytes.Equal(raw, data) {
		dst.copyRange(src, a, b)
		return
	}
	tmp := &mapped{}
	for i := 0; i < len(raw); {
		switch raw[i] {
		case '&':
			end := entityEnd(raw, i)
			if end < 0 {
				tmp.copyRange(src, a+i, a+i+1)
				i++
				continue
			}
			tmp.emit([]byte(html.UnescapeString(string(raw[i:end]))), src, a+i, a+end)
			i = end
		case '\r':
			end := i + 1
			if end < len(raw) && raw[end] == '\n' {
				end++
			}
			tmp.emit([]byte("\n"), src, a+i, a+end)
			i = end
		case 0:
			tmp.emit([]byte("�"), src, a+i, a+i+1)
			i++
		default:
			end := i + 1
			for end < len(raw) && raw[end] != '&' && raw[end] != '\r' && raw[end] != 0 {
				end++
			}
			tmp.copyRange(src, a+i, a+end)
			i = end
		}
	}
	if bytes.Equal(tmp.b, data) {
		dst.copyRange(tmp, 0, len(tmp.b))
		return
	}
	dst.emit(data, src, a, b)
}

// entityEnd returns the end of a character reference starting at raw[i] == '&', or -1.
func entityEnd(raw []byte, i int) int {
	for j := i + 1; j < len(raw) && j <= i+32; j++ {
		c := raw[j]
		if c == ';' {
			if j == i+1 {
				return -1
			}
			return j + 1
		}
		if c != '#' && (c < '0' || c > '9') && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') {
			return -1
		}
	}
	return -1
}

// tagText is what the tags of an HTML document say, a line each: names and values in their order, entities decoded,
// the punctuation around them as spaces. The document's text and comments are not in it, nor are tags of a bare name.
func tagText(src *mapped) *mapped {
	out := &mapped{}
	z := xhtml.NewTokenizer(bytes.NewReader(src.b))
	pos := 0
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			return out
		}
		a := pos
		pos = min(pos+len(z.Raw()), len(src.b))
		switch tt {
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken, xhtml.EndTagToken, xhtml.DoctypeToken:
		default:
			continue
		}
		raw := src.b[a:pos]
		if !bytes.ContainsAny(raw, " \t\r\n\f") && !bytes.ContainsAny(raw, "0123456789/=") {
			continue
		}
		from := len(out.b)
		emitText(out, src, a, pos, []byte(html.UnescapeString(string(raw))))
		for i := from; i < len(out.b); i++ {
			switch out.b[i] {
			case '<', '>', '"', '\'', '=', '\n', '\r':
				out.b[i] = ' '
			}
		}
		out.emit([]byte("\n"), src, a, pos)
	}
}
