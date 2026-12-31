package detectors

import (
	"net/url"
	"regexp"
	"strings"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/internal/literal"
)

// urlEnd are the bytes that end a URL: white space, quotes and angle brackets.
var urlEnd = [256]bool{'\t': true, '\n': true, '\f': true, '\r': true, ' ': true, '<': true, '>': true, '"': true,
	'\'': true, '`': true}

// urlStart returns where the http or https before the "://" at colon begins, in any case and at the beginning of a word,
// or -1 when there is none from the offset from on.
func urlStart(text string, from, colon int) int {
	for n := len("http"); n <= len("httpſ"); n++ { // U+017F is an s in another case
		s := colon - n
		if s < from {
			break
		}
		if h := text[s:colon]; strings.EqualFold(h, "http") || strings.EqualFold(h, "https") {
			if s > 0 && (isWordByte(text[s-1]) || text[s-1] == '_') {
				return -1
			}
			return s
		}
	}
	return -1
}

// authPathWords mark a URL as an auth link when it also carries a long high-entropy parameter.
var authPathWords = []string{"reset", "verify", "verif", "confirm", "magic", "login", "log-in", "log_in", "signin",
	"sign-in", "sign_in", "token", "auth", "activate", "otp", "passwordless", "recover", "unlock", "validate",
	"invite", "onetime", "one-time", "z-app-"}

// MinTokenLen and MinTokenEntropy define a "long high-entropy parameter" (bits per byte).
const (
	MinTokenLen     = 16
	MinTokenEntropy = 3.0
)

// urls returns the URL spans of text with trailing punctuation trimmed.
func urls(text string) [][2]int {
	var out [][2]int
	for pos := 0; ; {
		i := strings.Index(text[pos:], "://")
		if i < 0 {
			return out
		}
		colon := pos + i
		s := urlStart(text, pos, colon)
		pos = colon + 3
		if s < 0 {
			continue
		}
		for pos < len(text) && !urlEnd[text[pos]] {
			pos++
		}
		if pos == colon+3 {
			continue
		}
		e := pos
		for e > s && strings.ContainsRune(".,;:!?)]}>*'\"", rune(text[e-1])) {
			e--
		}
		out = append(out, [2]int{s, e})
	}
}

// URLs returns the spans of the http(s) URLs of text, trailing punctuation left out, as the link detectors see them.
func URLs(text string) [][2]int { return urls(text) }

func tokenLike(v string) bool {
	if len(v) < MinTokenLen || Entropy(v) < MinTokenEntropy {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if !isWordByte(c) && !strings.ContainsRune("-_.~%+/=:", rune(c)) {
			return false
		}
	}
	return hasDigit(v) || strings.ToLower(v) != v
}

// Lower-case tokens: a sign-in link's token may be letters of one case only ("qzvkmwtrhxpbnfdlsgjcyeoa"), which
// tokenLike leaves out as it can't tell them from words. Next to an auth word, a long run of one case with no
// separator and the spread of random letters is one.
const (
	minLowerTokenLen     = 24
	minLowerTokenEntropy = 3.9
)

// authToken reports a token value of an auth link: tokenLike, or a long lower-case run with a random spread.
func authToken(v string) bool {
	if tokenLike(v) {
		return true
	}
	if len(v) < minLowerTokenLen || Entropy(v) < minLowerTokenEntropy {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
}

// slugSegment reports a path segment that is words joined by '-' ("authentication-overhaul-2f9a7c2e1b8d"): a page
// or issue slug with a short id, not a token, unless one of its parts is a token of its own.
func slugSegment(seg string) bool {
	parts := strings.Split(seg, "-")
	if len(parts) < 2 {
		return false
	}
	wordy := false
	for _, p := range parts {
		if tokenLike(p) {
			return false
		}
		if len(p) >= 4 && strings.Trim(p, "abcdefghijklmnopqrstuvwxyz") == "" && strings.Trim(p, "abcdef") != "" {
			wordy = true
		}
	}
	return wordy
}

// issueKey is a tracker key ("ENG-123", "proj-42"), which a path holds next to words like "login" in a title slug.
var issueKey = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*-[0-9]+$`)

// pathCode reports a path segment holding a one-time code next to an auth word: digits (6–8), or a dashed or
// mixed code ("RZK-7QM", "rzk7qm") with a digit, but not an issue key ("ENG-123").
func pathCode(seg string) bool {
	if len(seg) >= 6 && codeValue(seg) && strings.Trim(seg, "0123456789") == "" {
		return true
	}
	if issueKey.MatchString(seg) {
		return false
	}
	plain := strings.ReplaceAll(seg, "-", "")
	return len(plain) >= 6 && len(seg)-len(plain) <= 2 && codeValue(plain) && hasDigit(plain) &&
		!strings.HasPrefix(seg, "-") && !strings.HasSuffix(seg, "-")
}

// codeParams name query or fragment parameters that carry a one-time code. A code-shaped value under
// one of them makes the URL an auth link; "code" itself also needs an auth word, since OAuth callbacks and
// unrelated "code" parameters are common.
var codeParams = map[string]bool{"otp": true, "pin": true, "passcode": true, "verification_code": true,
	"verificationcode": true, "verify_code": true, "one_time_code": true, "onetimecode": true, "otc": true,
	"login_code": true, "logincode": true, "auth_code": true, "confirmation_code": true, "security_code": true,
	"mfa_code": true, "2fa_code": true, "totp": true, "code": true}

// codeValue reports whether v looks like a one-time code: 4–8 digits, or 5–8 letters and digits with a digit.
func codeValue(v string) bool {
	if len(v) < 4 || len(v) > 8 {
		return false
	}
	digits := true
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
			digits = false
		default:
			return false
		}
	}
	return digits || (len(v) >= 5 && hasDigit(v))
}

// AuthLinks finds sign-in, reset and verification URLs: a URL whose path or query names an auth action and
// that carries a long high-entropy parameter or a code-shaped value, and any URL with a code parameter
// (otp=, pin=, passcode=, …) holding a code-shaped value.
func AuthLinks(text string) []Span {
	var out []Span
	for _, u := range urls(text) {
		raw := text[u[0]:u[1]]
		p, err := url.Parse(raw)
		if err != nil {
			continue
		}
		lower := strings.ToLower(p.EscapedPath() + "?" + p.RawQuery + "#" + p.Fragment)
		hit := false
		for _, w := range authPathWords {
			if strings.Contains(lower, w) {
				hit = true
				break
			}
		}
		found := false
		check := func(name, v string) {
			n := strings.ToLower(name)
			switch {
			case hit && authToken(v):
				found = true
			case codeParams[n] && codeValue(v) && (hit || n != "code"):
				found = true
			}
		}
		for _, seg := range strings.Split(p.EscapedPath(), "/") {
			if hit && ((authToken(seg) && !slugSegment(seg)) || pathCode(seg)) {
				found = true
			}
		}
		for name, vs := range p.Query() {
			for _, v := range vs {
				check(name, v)
			}
		}
		if fq, err := url.ParseQuery(p.Fragment); err == nil {
			for name, vs := range fq {
				for _, v := range vs {
					check(name, v)
				}
			}
		}
		if found {
			out = append(out, Span{Start: u[0], End: u[1], Kind: screen.KindAuthLink, Score: 0.9, Detector: "auth_link.url"})
		} else if signInLabel(text[:u[0]]) || signInAfter(text[u[1]:]) {
			out = append(out, Span{Start: u[0], End: u[1], Kind: screen.KindAuthLink, Score: 0.85, Detector: "auth_link.label"})
		}
	}
	return out
}

// Auth link strength: what one auth link says about the mail it is in. A sign-in link (a URL whose path or
// parameter names an auth action, a code parameter, or a sign-in label next to it) classifies its mail as auth mail
// on its own; a weaker one ("token" in a parameter name, an "invite", an OAuth page) is one signal of two; an
// unsubscribe or preferences link is none, though it is still removed: every GitHub notification ends with
// ".../notifications/unsubscribe-auth/<token>", and LinkedIn's links carry a midToken.
const (
	AuthLinkNoSignal = iota
	AuthLinkWeak
	AuthLinkSignIn
)

// signInWords mark a sign-in grade link when a path segment or parameter name holds one; "auth" counts as a word
// of its own ("/auth/", "auth_token"), not inside "oauth" or "author".
var (
	signInWords = []string{"reset", "verify", "verif", "confirm", "magic", "login", "log-in", "log_in", "signin",
		"sign-in", "sign_in", "activate", "otp", "passwordless", "recover", "unlock", "validate", "onetime", "one-time"}
	authWord  = regexp.MustCompile(`(?:^|[^a-z])auth(?:[^a-z]|$)`)
	unsubWord = regexp.MustCompile(`unsub|opt[-_]?out|optout|email[-_]?preferences|notification[-_]?settings|manage[-_]?subscription`)
)

// authVocab are the words a sign-in action's path segment is made of ("sign-in", "magic-link", "reset-password",
// "email_login"). A segment of several words with any other ("auth-service", "login-page", a title slug) names a
// repository or a page, not the action: GitHub's links to a repository named so carry a commit id, a pull request
// number or a notification_referrer_id.
var authVocab = map[string]bool{"sign": true, "in": true, "log": true, "login": true, "signin": true, "magic": true,
	"link": true, "reset": true, "password": true, "verify": true, "verification": true, "confirm": true,
	"confirmation": true, "email": true, "mail": true, "account": true, "auth": true, "one": true, "time": true,
	"onetime": true, "otp": true, "passwordless": true, "activate": true, "activation": true, "recover": true,
	"recovery": true, "unlock": true, "validate": true, "validation": true, "token": true, "session": true,
	"user": true, "new": true, "with": true, "code": true, "callback": true, "v1": true, "v2": true}

// actionSegment reports whether a lower-case path segment may name the link's action: one word, or words all of
// authVocab.
func actionSegment(seg string) bool {
	parts := strings.FieldsFunc(seg, func(r rune) bool { return r == '-' || r == '_' })
	if len(parts) <= 1 {
		return true
	}
	for _, w := range parts {
		if !authVocab[w] {
			return false
		}
	}
	return true
}

// AuthLinkStrength rates an auth link span of text (one AuthLinks found): AuthLinkSignIn, AuthLinkWeak or
// AuthLinkNoSignal.
func AuthLinkStrength(text string, sp Span) int {
	if sp.Start < 0 || sp.End > len(text) || sp.Start >= sp.End {
		return AuthLinkWeak
	}
	return linkStrength(text[sp.Start:sp.End], sp.Detector == "auth_link.label", 0)
}

func linkStrength(raw string, labelled bool, depth int) int {
	p, err := url.Parse(raw)
	if err != nil {
		if labelled {
			return AuthLinkSignIn
		}
		return AuthLinkWeak
	}
	var words []string
	for _, seg := range strings.Split(p.EscapedPath(), "/") {
		if (authToken(seg) && !slugSegment(seg)) || !actionSegment(strings.ToLower(seg)) {
			continue
		}
		words = append(words, strings.ToLower(seg))
	}
	q := p.Query()
	fq, _ := url.ParseQuery(p.Fragment)
	strength := AuthLinkWeak
	for _, vals := range []url.Values{q, fq} {
		for name, vs := range vals {
			n := strings.ToLower(name)
			words = append(words, n)
			for _, v := range vs {
				if codeParams[n] && n != "code" && codeValue(v) {
					strength = AuthLinkSignIn
				}
				// a redirect wrapper (safelinks, google.com/url?q=, a tracker's ?url=) rates as its target
				if depth < 3 && (strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://")) {
					if s := linkStrength(v, false, depth+1); s > strength {
						strength = s
					}
				}
			}
		}
	}
	joined := strings.Join(words, "/")
	if depth == 0 && !labelled && unsubWord.MatchString(strings.ToLower(p.EscapedPath())+"/"+joined) {
		return AuthLinkNoSignal
	}
	if labelled || strength == AuthLinkSignIn || strings.Contains(strings.ToLower(p.EscapedPath()), "z-app-") ||
		authWord.MatchString(joined) {
		return AuthLinkSignIn
	}
	for _, w := range signInWords {
		if strings.Contains(joined, w) {
			return AuthLinkSignIn
		}
	}
	return strength
}

// signInLabels are link labels of sign-in mails ("Sign in with Magic Link: <url>"): the URL itself is often a
// tracking redirect that names no auth action.
var signInLabels = regexp.MustCompile(`(?i)magic[- ]?link|(?:sign|log)[- ]?in (?:link|with|using|via)|login (?:link|with)|` +
	`click (?:here )?to (?:sign|log)[- ]?in|(?:verify|confirm) (?:your )?(?:email|e-mail|sign[- ]?in|login)|` +
	`войти по ссылке|вход по ссылке|ссылк\S* для входа|волшебн\S* ссылк|` +
	`mit diesem link anmelden|anmelde-?link|link zum anmelden|magischer link|` +
	`inicia(?:r)? sesión con|enlace (?:de inicio de sesión|mágico|para iniciar sesión)|` +
	`se connecter avec|lien de connexion|lien magique|connectez-vous avec|` +
	// a link to confirm or cancel a request, a verification or an address (a forwarding confirmation)
	`(?:confirm|verify)\s+(?:the |this |your )?(?:request|verification|forwarding|e-?mail address)\b|` +
	`cancel\s+(?:the |this )?(?:verification|forwarding)\b|` +
	`подтверд\S*\s+(?:запрос|адрес\S* электронн|пересылк)|отмен\S*\s+(?:подтверждени|пересылк|проверк)`)

// labelWords are words one of which stands in every match of signInLabels, signInRightBefore and signInToName, as
// literal.Fold writes them. Most links have none before them, and then none of the three patterns runs.
var labelWords = func() *literal.Set {
	words := []string{"sign", "log", "magi", "verify", "confirm", "cancel", "войти", "вход", "ссылк", "подтверд", "отмен",
		"anmeld", "inicia", "enlace", "connecte", "connexion", "lien"}
	for i, w := range words {
		words[i] = literal.Fold(w)
	}
	return literal.NewSet(words)
}()

// labelBefore bounds how far before a URL its label may start.
const labelBefore = 120

// signInLabel reports whether the text right before a URL (its line, or the line before when the URL starts one)
// labels it as a sign-in link.
func signInLabel(before string) bool {
	if len(before) > labelBefore {
		before = before[len(before)-labelBefore:]
	}
	t := strings.TrimRight(before, " \t")
	if i := strings.LastIndexByte(strings.TrimRight(t, "\r\n"), '\n'); i >= 0 {
		t = t[i+1:]
	}
	if !labelWords.Contains(literal.Fold(t)) {
		return false
	}
	return signInLabels.MatchString(t) || signInRightBefore.MatchString(t) || signInToName.MatchString(t)
}

// signInRightBefore is a bare sign-in label right before a URL ("Log in: <url>", "Sign in here (<url>)"), and
// signInRightAfter one right after it ("<url> to sign in"); a sign-in word farther away doesn't label a link.
var (
	// signInToName is "Log in to Linear" right before a URL: a sign-in phrase naming a service (capitalised words,
	// at most three), as a button's text reads once the mail is text; "sign in to the wiki and read <url>" isn't.
	signInToName = regexp.MustCompile(`(?:^|[^\p{L}])(?:[Ss]ign|[Ll]og|SIGN|LOG)[- ]?(?:[Ii]n|IN) (?:to|To|TO|into|for|For) ` +
		`\p{Lu}[\p{L}\p{N}.&'-]*(?: \p{Lu}[\p{L}\p{N}.&'-]*){0,2}\s*[:：]?\s*[(<\[]?\s*$`)
	signInRightBefore = regexp.MustCompile(`(?i)(?:^|[^\p{L}])(?:sign|log)[- ]?in(?: here| now| below)?\s*[:：]?\s*[(<\[]?\s*$|` +
		`(?:^|[^\p{L}])(?:войти|вход|anmelden|iniciar sesión|se connecter|connexion)\s*[:：]?\s*[(<\[]?\s*$`)
	signInRightAfter = regexp.MustCompile(`(?i)^[)>\]]?\s*(?:to|and) (?:sign|log)[- ]?in\b|` +
		`^[)>\]]?\s*(?:to|and) (?:verify|confirm) (?:your )?(?:email|e-mail|sign[- ]?in|login|account)\b`)
)

// signInAfter reports whether the text right after a URL on its line labels it as a sign-in link.
func signInAfter(after string) bool {
	if i := strings.IndexByte(after, '\n'); i >= 0 {
		after = after[:i]
	}
	if len(after) > labelBefore {
		after = after[:labelBefore]
	}
	return signInRightAfter.MatchString(after)
}

// tokenParams are query parameter names that carry bearer-like tokens.
var tokenParams = map[string]bool{"token": true, "access_token": true, "id_token": true, "refresh_token": true,
	"key": true, "api_key": true, "apikey": true, "sig": true, "signature": true, "x-amz-signature": true,
	"auth": true, "code": true, "secret": true, "password": true, "session": true, "sid": true, "jwt": true,
	"t": true, "k": true}

// URLTokens finds bearer-like token values in URL query strings and fragments; the span is the value.
func URLTokens(text string) []Span {
	var out []Span
	for _, u := range urls(text) {
		raw := text[u[0]:u[1]]
		q := strings.IndexAny(raw, "?#")
		if q < 0 {
			continue
		}
		// Walk the pairs by offset so a repeated k=v maps to its own position.
		for off := q + 1; off < len(raw); {
			end := off + strings.IndexAny(raw[off:], "&#;")
			if end < off {
				end = len(raw)
			}
			kv := raw[off:end]
			if name, val, ok := strings.Cut(kv, "="); ok && tokenParams[strings.ToLower(name)] && tokenLike(val) {
				s := u[0] + off + len(name) + 1
				out = append(out, Span{Start: s, End: s + len(val), Kind: screen.KindURLToken, Score: 0.85, Detector: "url_token.query"})
			}
			off = end + 1
		}
	}
	return out
}
