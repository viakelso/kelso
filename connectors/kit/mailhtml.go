package kit

import (
	"html"
	"regexp"
	"strings"
)

// MailHTMLText is what a reader of an HTML mail body sees, and what the body hides from them.
type MailHTMLText struct {
	Text   string   // visible text, "\n" line ends
	Hidden string   // text of hidden or tiny elements, kept apart from Text
	Links  []string // link targets in order, without duplicates, at most MailLinks
	// LinksTotal counts the distinct link targets, those past MailLinks too.
	LinksTotal int
}

// Caps on what an HTML body yields besides its text.
const (
	MailLinks     = 100
	MailLinkLen   = 2048
	MailHTMLDepth = 512 // open elements tracked
)

var (
	reHTMLDrop = []*regexp.Regexp{
		regexp.MustCompile(`(?s)<!--.*?-->`),
		regexp.MustCompile(`(?is)<script\b.*?</script\s*>`),
		regexp.MustCompile(`(?is)<style\b.*?</style\s*>`),
		regexp.MustCompile(`(?is)<head\b.*?</head\s*>`),
		regexp.MustCompile(`(?is)<title\b.*?</title\s*>`),
		regexp.MustCompile(`(?is)<template\b.*?</template\s*>`),
	}
	reSpaceBeforeNL = regexp.MustCompile(`[ \t\x{a0}]+\n`)
	reManyNL        = regexp.MustCompile(`\n{3,}`)
	reTagName       = regexp.MustCompile(`^/?([A-Za-z][A-Za-z0-9-]*)`)
	reHref          = regexp.MustCompile(`(?is)\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reHiddenAttr    = regexp.MustCompile(`(?i)(?:^|\s)(?:hidden(?:\s|=|$)|aria-hidden\s*=\s*["']?true)`)
	reStyle         = regexp.MustCompile(`(?is)\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reHiddenStyle   = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|font-size\s*:\s*(?:0|0?\.\d+|1)(?:px|pt|em|rem|%)?\s*(?:;|$|!)|(?:max-)?(?:height|width)\s*:\s*0(?:px)?\s*(?:;|$|!)`)
)

// voidElements have no end tag.
var voidElements = map[string]bool{"area": true, "base": true, "br": true, "col": true, "embed": true, "hr": true,
	"img": true, "input": true, "link": true, "meta": true, "source": true, "track": true, "wbr": true}

// blockEnds end a line.
var blockEnds = map[string]bool{"p": true, "div": true, "li": true, "tr": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "blockquote": true, "table": true, "ul": true, "ol": true, "pre": true,
	"section": true, "article": true}

// MailHTML turns an HTML body into text. It is a reading aid, not a sanitiser, and keeps two signals the content
// pipeline uses (10 Item classes, injection screening): text in hidden or tiny elements (display:none,
// visibility:hidden, opacity:0, font-size up to 1px, zero height or width, the hidden attribute) goes to Hidden
// instead of the text, and link targets go to Links (the text keeps the link's words only). Comments, scripts,
// styles and the head go; line breaks and block ends become new lines; entities are decoded.
func MailHTML(s string) MailHTMLText {
	s = strings.ReplaceAll(strings.ReplaceAll(strings.ToValidUTF8(s, "\uFFFD"), "\r\n", "\n"), "\r", "\n")
	for _, re := range reHTMLDrop {
		s = re.ReplaceAllString(s, "")
	}
	type open struct {
		name   string
		hidden bool
	}
	var stack []open
	var text, hidden strings.Builder
	links := []string{}
	seen := map[string]bool{}
	total := 0
	isHidden := func() bool { return len(stack) > 0 && stack[len(stack)-1].hidden }
	emit := func(t string) {
		if t == "" {
			return
		}
		if isHidden() {
			hidden.WriteString(t)
		} else {
			text.WriteString(t)
		}
	}
	// One pass. A tag ends at the next ">" (quotes are not tracked, so a hostile body can't make the scan
	// quadratic); a "<" with no ">" after it is text.
	for pos := 0; pos < len(s); {
		i := strings.IndexByte(s[pos:], '<')
		if i < 0 {
			emit(html.UnescapeString(s[pos:]))
			break
		}
		emit(html.UnescapeString(s[pos : pos+i]))
		pos += i
		m := reTagName.FindStringSubmatch(s[pos+1 : min(len(s), pos+1+64)])
		end := -1
		if m != nil {
			end = strings.IndexByte(s[pos:], '>')
		}
		if end < 0 {
			emit("<")
			pos++
			continue
		}
		tag := s[pos+1 : pos+end]
		attrs := tag[len(m[0]):]
		pos += end + 1
		name := strings.ToLower(m[1])
		if strings.HasPrefix(tag, "/") {
			if blockEnds[name] {
				emit("\n")
			}
			for j := len(stack) - 1; j >= 0; j-- {
				if stack[j].name == name {
					stack = stack[:j]
					break
				}
			}
			continue
		}
		switch name {
		case "br":
			emit("\n")
		case "li":
			emit("• ")
		case "a":
			if h := reHref.FindStringSubmatch(attrs); h != nil {
				u := strings.TrimSpace(html.UnescapeString(h[1] + h[2] + h[3]))
				if len(u) <= MailLinkLen && !seen[u] && linkScheme(u) {
					seen[u] = true
					total++
					if len(links) < MailLinks {
						links = append(links, u)
					}
				}
			}
		}
		if voidElements[name] || strings.HasSuffix(tag, "/") {
			continue
		}
		h := isHidden() || reHiddenAttr.MatchString(attrs)
		if st := reStyle.FindStringSubmatch(attrs); st != nil && reHiddenStyle.MatchString(html.UnescapeString(st[1]+st[2])) {
			h = true
		}
		if len(stack) < MailHTMLDepth {
			stack = append(stack, open{name: name, hidden: h})
		} else if h {
			stack[len(stack)-1].hidden = true // too deep to track: err on the side of hidden
		}
	}
	tidy := func(t string) string {
		t = strings.ReplaceAll(t, "\u00a0", " ")
		t = reSpaceBeforeNL.ReplaceAllString(t, "\n")
		return strings.TrimSpace(reManyNL.ReplaceAllString(t, "\n\n"))
	}
	out := MailHTMLText{Text: tidy(text.String()), Hidden: tidy(hidden.String()), LinksTotal: total}
	if len(links) > 0 {
		out.Links = links
	}
	return out
}

// linkScheme reports whether a link target is one a reader would follow (http, https or mailto).
func linkScheme(u string) bool {
	l := strings.ToLower(u)
	return strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "mailto:")
}
