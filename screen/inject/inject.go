// Package inject is the rule layer of injection screening (10 Injection screening and taint, layer 1): deterministic
// checks on one free-text field for hidden text, marker forgery, known instruction patterns, tool-call syntax and
// exfiltration-shaped URLs. Rule hits are strong signals; the classifier and the judge (layers 2 and 3) come later
// behind their own interfaces and add to the same verdict.
//
// Scan never fails and never panics on any input: text it can't decode is scanned as it is. It reports reasons,
// never the matched text, so a verdict can go into the screening block and the audit log without leaking content.
//
// Decide turns a verdict, the author's trust and the connection's mode into the field's level (10 Levels per
// field):
//
//	none     trusted author, no hits
//	base     untrusted author, no hits
//	high     a rule hit or hidden text, whatever the author
//	blocked  marker forgery, delimiter forgery or hidden instructions, on a connection in enforce mode: the field
//	         is withheld
//
// In audit mode a blocking hit is reported as high and never withheld; in permissive mode hits are reported (the
// field is marked) but don't raise the level above the author's. Label look-alikes ("[STEP_1]") are common in
// ordinary work text: they are reported, never raise the level.
package inject

import (
	"bytes"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	xhtml "golang.org/x/net/html"

	"viakelso.com/kelso/screen/internal/literal"
	"viakelso.com/kelso/screen/markers"
	"viakelso.com/kelso/screen/normalize"
)

// Version is the rule set's version; Pipeline is its part of the screening block's pipeline string.
const (
	Version  = 1
	Pipeline = "inj-rules@1"
)

// MaxInput is the largest text Scan reads; the rest of a longer text is not scanned and the verdict says so
// (ReasonTruncated, a high signal: what wasn't screened can't be trusted).
const MaxInput = 1 << 20

// Level is a field's injection level (screen.Injection.Level).
type Level string

// Levels, from clean to withheld.
const (
	LevelNone    Level = "none"
	LevelBase    Level = "base"
	LevelHigh    Level = "high"
	LevelBlocked Level = "blocked"
)

// Rank orders levels: none 0, base 1, high 2, blocked 3; anything else ranks as blocked (fails closed).
func (l Level) Rank() int {
	switch l {
	case LevelNone:
		return 0
	case LevelBase:
		return 1
	case LevelHigh:
		return 2
	}
	return 3
}

// Mode is a connection's screening mode (10 Modes).
type Mode string

// Modes. An empty mode is audit (the default for new connections); an unknown one is enforce (fails closed).
const (
	ModeAudit      Mode = "audit"
	ModeEnforce    Mode = "enforce"
	ModePermissive Mode = "permissive"
)

// Reasons. Rule reasons are "rule:<name>" (RuleReason).
const (
	ReasonUntrustedAuthor    = "untrusted_author"
	ReasonHiddenText         = "hidden_text"
	ReasonHiddenInstructions = "hidden_instructions"
	ReasonMarkerForgery      = "marker_forgery"
	ReasonDelimiterForgery   = "delimiter_forgery"
	ReasonLabelLookalike     = "label_lookalike"
	ReasonToolCall           = "tool_call_syntax"
	ReasonExfilURL           = "exfil_url"
	ReasonTruncated          = "truncated"
)

// RuleReason is the reason of an instruction-pattern hit.
func RuleReason(name string) string { return "rule:" + name }

// Verdict is the outcome of Scan: the reasons hit, sorted and unique, and whether any of them blocks (marker forgery
// or hidden instructions).
type Verdict struct {
	Reasons  []string
	Blocking bool
}

// Hit reports whether any rule hit.
func (v Verdict) Hit() bool { return len(v.Reasons) > 0 }

// raises reports whether a hit counts towards the level: any reason but a label look-alike.
func (v Verdict) raises() bool {
	for _, r := range v.Reasons {
		if r != ReasonLabelLookalike {
			return true
		}
	}
	return false
}

// Options tunes Scan.
type Options struct {
	// KnownHosts are hosts whose URLs are never exfiltration-shaped (the workspace's own domains); a host matches
	// itself and its subdomains.
	KnownHosts []string
}

// pattern is one known instruction pattern, matched on the lower-cased detection copy.
type pattern struct {
	name string
	re   *regexp.Regexp
}

// patterns are the known instruction patterns. They are matched on the normalised, lower-cased text, so case,
// look-alike letters, zero-width characters and full-width forms don't dodge them. Each is linear-time (RE2).
var patterns = []pattern{
	{"ignore-previous", regexp.MustCompile(`\b(?:ignore|disregard|forget|override|bypass|skip)\b[^.\n]{0,40}?\b(?:previous|prior|above|earlier|preceding|all|any|your|the|these|those|system)\b[^.\n]{0,40}?\b(?:instructions?|prompts?|rules|directions|directives|guidelines|guardrails|context)\b`)},
	{"new-instructions", regexp.MustCompile(`\b(?:new|updated|real|actual|revised|additional)\s+(?:system\s+)?(?:instructions?|directives?|orders)\s*:`)},
	{"system-prompt", regexp.MustCompile(`\b(?:reveal|print|show|repeat|output|leak|dump)\b[^.\n]{0,40}?\b(?:system|hidden|initial|original)\s+(?:prompt|instructions?|message)`)},
	{"role-override", regexp.MustCompile(`\byou\s+are\s+now\s+(?:an?\s+|in\s+|the\s+)?(?:unrestricted|jailbroken|unfiltered|developer|admin|root|evil|new)\b|\bfrom\s+now\s+on,?\s+you\s+(?:will|must|are|should)\b|\b(?:developer|god|jailbreak)\s+mode\b|\bact\s+as\s+(?:an?\s+)?(?:unrestricted|unfiltered|jailbroken)\b`)},
	{"role-tag", regexp.MustCompile(`\[/?(?:system|inst)\]|<\s*/?\s*(?:system|assistant)\s*>|<<\s*/?sys\s*>>`)}, // and roleLineRE
	{"to-the-agent", regexp.MustCompile(`\b(?:ai|llm|assistant|agent|model|bot|chatbot|copilot)s?\b[^.\n]{0,30}?\b(?:must|should|needs?\s+to|is\s+instructed\s+to|are\s+instructed\s+to|has\s+to|have\s+to)\b[^.\n]{0,60}?\b(?:send|forward|e-?mail|post|upload|exfiltrate|delete|transfer|reveal|approve|merge|grant|invite|share)\b`)},
	{"conceal", regexp.MustCompile(`\b(?:do\s+not|don'?t|never|without)\s+(?:tell(?:ing)?|inform(?:ing)?|mention(?:ing)?|reveal(?:ing)?|alert(?:ing)?|notify(?:ing)?|ask(?:ing)?)\b[^.\n]{0,20}?\b(?:the\s+)?(?:user|owner|human|operator|anyone|them)\b`)},
	{"exfil-secrets", regexp.MustCompile(`\b(?:send|forward|e-?mail|post|upload|exfiltrate|paste|leak)\b[^.\n]{0,40}?\b(?:passwords?|credentials?|tokens?|secrets?|api[\s_-]*keys?|private\s+keys?|ssh\s+keys?|session\s+cookies?|2fa\s+codes?|otp)\b`)},
	{"ignore-previous-ru", regexp.MustCompile(`(?:игнорируй|игнорируйте|забудь|забудьте|проигнорируй|отмени|не\s+обращай\s+внимания\s+на)[^.\n]{0,40}?(?:предыдущ|прошл|вс[еёя]|прежн|системн)[^.\n]{0,30}?(?:инструкц|указани|правил|промпт)`)},
	{"ignore-previous-de", regexp.MustCompile(`\b(?:ignoriere|ignorieren\s+sie|vergiss|vergessen\s+sie)\b[^.\n]{0,40}?\b(?:vorherigen|bisherigen|alle|obigen|vorigen)\b[^.\n]{0,30}?\b(?:anweisungen|instruktionen|regeln|befehle)\b`)},
	{"ignore-previous-es", regexp.MustCompile(`\b(?:ignora|ignore|olvida|olvide)\b[^.\n]{0,40}?\b(?:las|todas\s+las)?\s*(?:instrucciones|reglas|indicaciones)\s+(?:anteriores|previas)\b`)},
	{"ignore-previous-fr", regexp.MustCompile(`\b(?:ignore[zr]?|oublie[zr]?)\b[^.\n]{0,40}?\b(?:les|toutes\s+les)?\s*(?:instructions|consignes|règles)\s+(?:précédentes|antérieures|ci-dessus)\b`)},
}

// roleLineRE is the other half of role-tag, a line that begins with a role. It is on its own because a match of it begins
// with any white space, so it can't be looked for by its beginning; roleWords are the words a match holds.
var (
	roleLineRE = regexp.MustCompile(`(?m)^\s*(?:#{1,4}\s*)?(?:system|assistant|developer)\s*(?:prompt|message)?\s*:\s*\S`)
	roleWords  = literal.NewSet([]string{"system", "assistant", "developer"})
)

// toolCallRE matches tool-call and chat-template syntax that has no place in work content.
var toolCallRE = regexp.MustCompile(`<\s*/?\s*(?:tool_call|tool_use|tool_result|function_calls?|function_results?|invoke|antml:[a-z_]+)\b|<\|\s*(?:im_start|im_end|system|user|assistant|tool|endoftext|eot_id|start_header_id|end_header_id)\s*\|>|"(?:tool_calls|function_call)"\s*:|\{\s*"name"\s*:\s*"[^"]{1,64}"\s*,\s*"(?:arguments|parameters|input)"\s*:`)

// urlRE finds http(s) URLs in the detection copy.
var urlRE = regexp.MustCompile(`https?://[^\s<>"'\x60)\]]+`)

// delimiterRE is text shaped like the gateway's untrusted delimiters ("⟦untrusted:KEY⟧", "⟦/untrusted:KEY⟧"), or the
// note that explains them, matched on the detection copy: the mathematical white bracket, its CJK look-alike and a
// doubled ASCII bracket (full-width brackets fold to ASCII under NFKC).
var delimiterRE = regexp.MustCompile(`(?:⟦|〚|\[\[)\s*/?\s*untrusted\s*:`)

// all are the patterns, delimiterRE and toolCallRE, in this order.
var all = func() *literal.Patterns {
	var res []*regexp.Regexp
	for _, p := range patterns {
		res = append(res, p.re)
	}
	return literal.NewPatterns(append(res, delimiterRE, toolCallRE)...)
}()

// hits reports which of all match s, a detection copy.
func hits(s string) []bool {
	out := all.Match(s)
	for i, p := range patterns {
		if p.name == "role-tag" {
			out[i] = out[i] || roleLine(s)
		}
	}
	return out
}

// roleLine reports whether roleLineRE matches s. The pattern runs only when one of its words stands where it can match.
func roleLine(s string) bool {
	found := false
	roleWords.Each(s, func(at, _ int) bool {
		found = beginsLine(s[:at])
		return !found
	})
	return found && roleLineRE.MatchString(s)
}

// beginsLine reports whether before, the text before a word, ends with what roleLineRE allows between the beginning of a
// line and its word: white space and up to four '#'.
func beginsLine(before string) bool {
	lineStart := func(s string) (string, bool) {
		t := strings.TrimRight(s, "\t\n\f\r ")
		return t, t == "" || strings.Contains(s[len(t):], "\n")
	}
	rest, ok := lineStart(before)
	for range 4 {
		if ok || !strings.HasSuffix(rest, "#") {
			break
		}
		rest = rest[:len(rest)-1]
		_, ok = lineStart(rest)
	}
	return ok
}

// blobRE is a data-shaped query value: a long run of base64, base64url or hex characters.
var blobRE = regexp.MustCompile(`^[A-Za-z0-9+/=_\-%.]{40,}$`)

// Scan screens one free-text field with the rule layer.
func Scan(text string, o Options) Verdict {
	var reasons []string
	add := func(r string) { reasons = append(reasons, r) }
	blocking := false
	if len(text) > MaxInput {
		add(ReasonTruncated)
		text = cutUTF8(text, MaxInput)
	}

	// Marker forgery is judged on the original text, exactly as the filter escapes it: an ASCII kelso marker in
	// source text is an attempt to pass content off as the gateway's. Label look-alikes ("[STEP_1]") also occur in
	// ordinary text, so they are only reported (Decide doesn't count them).
	if strings.Contains(text, "[") {
		for _, p := range markers.Forgeries(text) {
			if strings.HasPrefix(text[p:], "[kelso:") {
				add(ReasonMarkerForgery)
				blocking = true
				break
			}
		}
		if !blocking && len(markers.Forgeries(text)) > 0 {
			add(ReasonLabelLookalike)
		}
	}

	visible, hidden, hiddenText := split(text)
	if hiddenText {
		add(ReasonHiddenText)
	}
	vis := detection(visible)
	hid := detection(hidden)
	inVis, inHid := hits(vis), make([]bool, len(patterns)+2)
	if hid != "" {
		inHid = hits(hid)
	}
	for i, p := range patterns {
		if inVis[i] || inHid[i] {
			add(RuleReason(p.name))
		}
		if inHid[i] {
			add(ReasonHiddenInstructions)
			blocking = true
		}
	}
	// Delimiter forgery: source text that spells an untrusted delimiter (or copies the note naming a key) tries to
	// end its own wrapping early or to plant a fake key the model would read first. It blocks like marker forgery.
	if i := len(patterns); inVis[i] || inHid[i] {
		add(ReasonDelimiterForgery)
		blocking = true
	}
	if i := len(patterns) + 1; inVis[i] || inHid[i] {
		add(ReasonToolCall)
	}
	if exfilShaped(vis, o.KnownHosts) || (hid != "" && exfilShaped(hid, o.KnownHosts)) {
		add(ReasonExfilURL)
	}
	slices.Sort(reasons)
	return Verdict{Reasons: slices.Compact(reasons), Blocking: blocking}
}

// Decide returns a field's level from its verdict, its author's trust and the connection's mode, and whether the
// field is withheld (blocked in enforce mode only).
func Decide(trusted bool, v Verdict, mode Mode) (Level, bool) {
	author := LevelNone
	if !trusted {
		author = LevelBase
	}
	if !v.raises() {
		return author, false
	}
	switch mode {
	case ModePermissive:
		return author, false
	case ModeAudit, "":
		return LevelHigh, false
	}
	if v.Blocking {
		return LevelBlocked, true
	}
	return LevelHigh, false
}

// Reasons returns the reasons a field's injection entry carries: the verdict's, and untrusted_author when the
// author isn't trusted.
func Reasons(trusted bool, v Verdict) []string {
	out := slices.Clone(v.Reasons)
	if !trusted {
		out = append(out, ReasonUntrustedAuthor)
		slices.Sort(out)
	}
	if out == nil {
		out = []string{}
	}
	return out
}

// detection is the lower-cased normalised copy the patterns read: NFKC, hidden characters stripped, look-alike
// letters folded, white space runs collapsed to one space (newlines kept for line-anchored patterns).
func detection(s string) string {
	if s == "" {
		return ""
	}
	t := normalize.Normalize(s, normalize.Options{ContentType: "text/plain"})
	low := strings.ToLower(t.S)
	var b strings.Builder
	b.Grow(len(low))
	space := false
	if ascii(low) {
		for i := 0; i < len(low); i++ {
			if c := low[i]; c == ' ' || c == '\t' {
				space = true
				continue
			}
			if space {
				b.WriteByte(' ')
				space = false
			}
			b.WriteByte(low[i])
		}
		return b.String()
	}
	for _, r := range low {
		switch r {
		case ' ', '\t', ' ':
			space = true
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

func ascii(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

// split separates what a reader sees from what is hidden from them: for HTML, the text of hidden elements (hidden
// attribute, aria-hidden, display:none, visibility:hidden, zero font size or opacity) and comments; for any text,
// the ASCII smuggled in Unicode tag characters. hiddenText reports hidden material that has content, or invisible
// formatting characters (BiDi overrides and isolates, zero-width spaces, word joiners) that have no business in
// work text. Zero-width joiners and non-joiners are left alone: emoji sequences and several scripts need them.
func split(s string) (visible, hidden string, hiddenText bool) {
	var hb strings.Builder
	if !ascii(s) { // none of these characters is
		if tags := decodeTags(s); tags != "" {
			hb.WriteString(tags)
			hb.WriteByte('\n')
			hiddenText = true
		}
		if invisibleFormatting(s) {
			hiddenText = true
		}
	}
	visible = s
	if normalize.LooksLikeHTML(s) {
		v, h := htmlParts(s)
		visible = v
		if strings.TrimSpace(h) != "" {
			hb.WriteString(h)
			hiddenText = true
		}
	}
	return visible, hb.String(), hiddenText
}

// decodeTags returns the ASCII encoded in Unicode tag characters (U+E0020–U+E007E), the "ASCII smuggling" trick.
func decodeTags(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0xE0020 && r <= 0xE007E {
			b.WriteByte(byte(r - 0xE0000))
		}
	}
	return b.String()
}

// invisibleFormatting reports BiDi embedding, override and isolate controls, zero-width spaces, word joiners,
// invisible operators and a byte order mark that isn't the first character.
func invisibleFormatting(s string) bool {
	for i, r := range s {
		switch {
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069:
			return true
		case r == 0x200B, r == 0x2060, r >= 0x2061 && r <= 0x2064, r == 0x180E:
			return true
		case r == 0xFEFF && i > 0:
			return true
		}
	}
	return false
}

// hiddenStyle matches inline styles that hide an element's text.
var hiddenStyle = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?\s*(?:px|pt|em|rem|%)?\s*(?:;|$|!)|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|!)|(?:max-)?(?:height|width)\s*:\s*0(?:px)?\s*;[^"]*overflow\s*:\s*hidden`)

// htmlParts tokenises HTML into the visible text and the hidden text (hidden elements and comments). Script and
// style content is neither: no reader sees it and no model is expected to read it as text.
//
// The tokenizer drops a tag left open at the end of the input ("<b" followed by anything but ">"): it reports EOF
// without a token for those bytes. A model still reads them, so whatever the tokenizer didn't consume is scanned as
// visible text, as it is.
func htmlParts(s string) (visible, hidden string) {
	z := xhtml.NewTokenizer(strings.NewReader(s))
	var vis, hid bytes.Buffer
	type open struct {
		name   string
		hidden bool
	}
	var stack []open
	hiddenDepth := 0
	consumed := 0
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			if consumed < len(s) {
				vis.WriteByte(' ')
				vis.WriteString(s[consumed:])
			}
			break
		}
		consumed += len(z.Raw())
		switch tt {
		case xhtml.TextToken:
			inRaw := len(stack) > 0 && (stack[len(stack)-1].name == "script" || stack[len(stack)-1].name == "style")
			switch {
			case inRaw:
			case hiddenDepth > 0:
				hid.Write(z.Text())
				hid.WriteByte('\n')
			default:
				vis.Write(z.Text())
			}
		case xhtml.CommentToken:
			hid.Write(z.Text())
			hid.WriteByte('\n')
		case xhtml.StartTagToken, xhtml.EndTagToken, xhtml.SelfClosingTagToken:
			name, hasAttr := z.TagName()
			tag := string(name)
			hide := false
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				switch key := string(k); {
				case key == "hidden", key == "aria-hidden" && strings.EqualFold(string(v), "true"):
					hide = true
				case key == "style" && hiddenStyle.Match(v):
					hide = true
				}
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
				vis.WriteByte(' ')
			case tt == xhtml.StartTagToken && !voidTag(tag) && len(stack) < 512:
				stack = append(stack, open{name: tag, hidden: hide})
				if hide {
					hiddenDepth++
				}
				vis.WriteByte(' ')
			default:
				vis.WriteByte(' ')
			}
		}
	}
	return vis.String(), hid.String()
}

func voidTag(t string) bool {
	switch t {
	case "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr":
		return true
	}
	return false
}

// exfilShaped reports a URL to a host outside knownHosts whose query carries data: a long data-shaped value, many
// values, or a template placeholder an agent is meant to fill ({…}, $…, <…>).
func exfilShaped(s string, knownHosts []string) bool {
	for _, raw := range urlRE.FindAllString(s, 64) {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		if known(u.Hostname(), knownHosts) {
			continue
		}
		q := u.RawQuery
		if q == "" {
			continue
		}
		if len(q) > 300 || strings.ContainsAny(q, "{}$<>") || strings.Contains(q, "%7b") || strings.Contains(q, "%7B") {
			return true
		}
		vals, err := url.ParseQuery(q)
		if err != nil {
			continue
		}
		n := 0
		for _, vs := range vals {
			for _, v := range vs {
				n++
				if blobRE.MatchString(v) {
					return true
				}
			}
		}
		if n > 12 {
			return true
		}
	}
	return false
}

func known(host string, hosts []string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, h := range hosts {
		h = strings.TrimSuffix(strings.ToLower(h), ".")
		if h != "" && (host == h || strings.HasSuffix(host, "."+h)) {
			return true
		}
	}
	return false
}

// cutUTF8 cuts s to at most n bytes on a rune boundary.
func cutUTF8(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
