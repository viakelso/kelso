package detectors

import (
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/internal/literal"
)

// OTPWindow is how many characters may separate a code from a strong keyword (10 Detectors: "within ~40
// characters"). Whitespace doesn't count, so layout (blank lines, HTML table cells, indentation) can't push a code
// out of reach of its keyword.
const OTPWindow = 40

// maxOTPGap bounds the raw bytes between a keyword and a code, whitespace included.
const maxOTPGap = 4096

// Strong keywords mark one-time codes on their own: a code-shaped token within OTPWindow characters of one of them
// is an OTP. They are matched case-insensitively and must stand as words, except that a keyword may end a compound
// ("Bestätigungscode") and a keyword ending in '*' is a stem ("одноразов*" matches "одноразовый", "одноразового").
var strongKeywords = []string{
	// English
	"verification code", "verification number", "security code", "confirmation code", "sign-in code", "signin code",
	"sign in code", "login code", "log-in code", "log in code", "access code", "authentication code", "auth code",
	"one-time code", "one time code", "one-time password", "one time password", "one-time passcode", "one-time pin",
	"otp", "passcode", "pin code", "2fa", "two-factor", "two factor", "2-step", "two-step", "mfa",
	"temporary password", "verify code", "validation code", "your code", "approval code", "login pin",
	"use this code", "enter this code", "enter the code", "use the code below", "this code will expire",
	"this code expires", "code will expire", "code expires in", "code is valid for",
	// German
	"bestätigungscode", "sicherheitscode", "verifizierungscode", "verifikationscode", "anmeldecode", "einmalcode",
	"einmalpasswort", "einmal-passwort", "zugangscode", "prüfcode", "freigabecode", "aktivierungscode", "ihr code",
	"dein code",
	// French
	"code de vérification", "code de confirmation", "code de sécurité", "code d'accès", "code de connexion",
	"code d'authentification", "mot de passe à usage unique", "code à usage unique", "votre code", "ton code",
	// Spanish and Portuguese
	"código de verificación", "código de seguridad", "código de confirmación", "código de acceso",
	"código de inicio de sesión", "código de autenticación", "código de un solo uso", "tu código", "su código",
	"código de verificação", "código de segurança", "código de confirmação", "código de acesso", "código de login",
	"seu código",
	// Italian
	"codice di verifica", "codice di sicurezza", "codice di conferma", "codice di accesso", "codice monouso",
	"il tuo codice",
	// Dutch, Polish, Turkish
	"verificatiecode", "beveiligingscode", "inlogcode", "je code", "uw code",
	"kod weryfikacyjn*", "kod potwierdzając*", "kod dostępu", "kod jednorazow*", "twój kod",
	"doğrulama kod*", "onay kod*", "giriş kod*", "güvenlik kod*", "kod logowania", "kod sms",
	// Nordic, Finnish, Czech, Indonesian
	"engångslösenord", "engångskod", "verifieringskod", "inloggningskod", "säkerhetskod", "bekräftelsekod",
	"engangskode", "bekreftelseskode", "bekræftelseskode", "verifiseringskode", "sikkerhedskode", "sikkerhetskode",
	"vahvistuskoodi", "kertakäyttö*", "ověřovací kód", "přihlašovací kód", "bezpečnostní kód", "kode verifikasi",
	"kode otp", "kode keamanan",
	// Vietnamese, Arabic, Hebrew, Greek, Hindi
	"mã xác minh", "mã xác thực", "mã xác nhận", "mã đăng nhập", "رمز التحقق", "رمز التأكيد", "كود التحقق",
	"رمز الدخول", "קוד אימות", "κωδικός επαλήθευσης", "κωδικός επιβεβαίωσης", "सत्यापन कोड", "ओटीपी",
	// Russian and Ukrainian
	"код подтвержд*", "код для входа", "код доступа", "проверочн* код", "одноразов*", "код авторизации",
	"код безопасности", "код из смс", "код из sms", "ваш код", "твой код", "пароль для входа", "временный пароль",
	"код верификации", "код підтвердж*", "ваш пароль", "смс-код", "sms-код", "код для входу",
	// Japanese, Chinese, Korean
	"認証コード", "確認コード", "ワンタイムパスワード", "验证码", "驗證碼", "校验码", "动态码", "인증번호", "인증 코드", "인증코드",
}

// keyword is a strong keyword in lower case.
type keyword struct {
	text string
	stem bool
	cjk  bool
}

// lowerKeywords are the strong keywords, longest first.
var lowerKeywords = func() []keyword {
	out := make([]keyword, 0, len(strongKeywords))
	for _, k := range strongKeywords {
		kw := keyword{text: strings.ToLower(k)}
		if strings.HasSuffix(kw.text, "*") {
			kw.text, kw.stem = strings.TrimSuffix(kw.text, "*"), true
		}
		r, _ := utf8.DecodeRuneInString(kw.text)
		kw.cjk = r >= 0x3000
		out = append(out, kw)
	}
	sort.SliceStable(out, func(i, j int) bool { return len(out[i].text) > len(out[j].text) })
	return out
}()

// keywordSet are the texts of lowerKeywords.
var keywordSet = func() *literal.Set {
	var lits []string
	for _, k := range lowerKeywords {
		lits = append(lits, k.text)
	}
	return literal.NewSet(lits)
}()

// lowerSameLen lower-cases s rune by rune, keeping a rune as it is when its lower case has another byte length, so
// offsets into the result are offsets into s.
func lowerSameLen(s string) string {
	i := 0
	for i < len(s) && s[i] < utf8.RuneSelf {
		i++
	}
	if i == len(s) {
		return strings.ToLower(s) // of the same length for ASCII, and s itself when there is nothing to change
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if l := unicode.ToLower(r); l != r && utf8.RuneLen(l) == size {
			b.WriteRune(l)
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}

// Weak words ("code", "код", "пароль", …) count only right next to a strict-shaped code: "code: 482913", "code is
// 482913", "use code K7Q9XZ2P", "482913 is your code", "Su código es: 482913". "Код ревью PR 1234" is not an OTP,
// and neither is "Promo code: SAVE2024" (a negative word before the weak word).
const (
	weakWord = `(code|codes|код|kod|kodu|kode|código|codigo|codice|pin|tan|пароль|password|passwort|contraseña|senha|mot de passe|wachtwoord|hasło|şifre)`
	verb     = `(?:is|ist|est|es|é|è|lautet|equals|son|sind|—|–|-)`
)

// weakWords and weakVerbs restate weakWord and verb for weakBefore, which parses backwards from the code in
// constant time instead of searching for a "$"-anchored match (quadratic in the window).
var (
	weakWords = strings.Split(strings.Trim(weakWord, "()"), "|")
	weakVerbs = strings.Split(strings.Trim(verb, "(?:)"), "|")
)

// The weak "after" pattern runs anchored on a bounded window after each candidate code.
var (
	weakAfterCode = regexp.MustCompile(`(?i)^[»"'”’)\]›]?\s*(?:` + verb + `|:)\s+(?:[\p{L}]+\s+){0,4}?` + weakWord + `(?:$|[^\p{L}\p{N}])`)
)

const weakWindow = 160

// negativeWords before a weak word mean the number is not a sign-in code ("order code", "error code").
var negativeWords = map[string]bool{"order": true, "error": true, "exit": true, "status": true, "zip": true,
	"postal": true, "post": true, "area": true, "promo": true, "promotion": true, "discount": true, "coupon": true,
	"voucher": true, "booking": true, "tracking": true, "reference": true, "ref": true, "invoice": true,
	"product": true, "country": true, "source": true, "qr": true, "bar": true, "flight": true, "style": true,
	"color": true, "colour": true, "zip-": true, "gift": true, "referral": true, "course": true, "class": true,
	"bestell": true, "fehler": true, "gutschein": true, "rabatt": true, "заказа": true, "ошибки": true,
	"промокод": true, "купона": true}

// openQuotes and closeQuotes may wrap a code: "code «482913»", "code (482913)".
const (
	openQuotes  = "«\"'“‘„‚([‹"
	closeQuotes = "»\"'”’‘)]›"
)

// listWords join the codes of a list: "482913 or 771204", "4829, 1302 и 7712".
var listWords = map[string]bool{"or": true, "and": true, "oder": true, "und": true, "ou": true, "et": true, "o": true,
	"y": true, "e": true, "of": true, "en": true, "lub": true, "i": true, "veya": true, "ve": true, "или": true, "и": true,
	"або": true, "та": true, "чи": true}

// listJoin reports whether gap, the text between two codes, only joins them as a list: separators, quotes and at
// most one joining word.
func listJoin(gap string) bool {
	words := 0
	for _, f := range strings.FieldsFunc(gap, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune(",;/&+"+openQuotes+closeQuotes, r)
	}) {
		if !listWords[strings.ToLower(f)] {
			return false
		}
		words++
	}
	return words <= 1
}

// weakBefore returns the start of the weak word that before ends with — "code", "code:", "code is",
// "Code ist:", "код —", "code «" — or -1.
func weakBefore(before string) int {
	s := strings.TrimRightFunc(before, unicode.IsSpace)
	if t := strings.TrimRight(s, openQuotes); t != s {
		s = strings.TrimRightFunc(t, unicode.IsSpace)
	}
	for _, sep := range []string{":", "：", "="} {
		if t, ok := strings.CutSuffix(s, sep); ok {
			s = strings.TrimRightFunc(t, unicode.IsSpace)
			break
		}
	}
	if i := weakWordAt(s); i >= 0 {
		return i
	}
	for _, v := range weakVerbs {
		if i := suffixFold(s, v); i >= 0 && (v[0] < 'a' || i == 0 || !isLetterBefore(s, i)) {
			if j := weakWordAt(strings.TrimRightFunc(s[:i], unicode.IsSpace)); j >= 0 {
				return j
			}
		}
	}
	return -1
}

// weakWordAt returns the start of the weak word s ends with, on a word boundary, or -1.
func weakWordAt(s string) int {
	for _, w := range weakWords {
		if i := suffixFold(s, w); i >= 0 && !isLetterBefore(s, i) {
			return i
		}
	}
	return -1
}

// suffixFold returns where s ends with w, ignoring case, or -1.
func suffixFold(s, w string) int {
	i := len(s) - len(w)
	if i < 0 || !utf8.RuneStart(s[i]) || !strings.EqualFold(s[i:], w) {
		return -1
	}
	return i
}

// isLetterBefore reports whether a letter or digit precedes s[i].
func isLetterBefore(s string, i int) bool {
	r, _ := utf8.DecodeLastRuneInString(s[:i])
	return i > 0 && (unicode.IsLetter(r) || unicode.IsDigit(r))
}

// precedingWord returns the lower-case word right before byte offset i of s.
func precedingWord(s string, i int) string {
	j := i
	for j > 0 {
		r, n := utf8.DecodeLastRuneInString(s[:j])
		if !unicode.IsSpace(r) {
			break
		}
		j -= n
	}
	k := j
	for k > 0 {
		r, n := utf8.DecodeLastRuneInString(s[:k])
		if !unicode.IsLetter(r) && r != '-' {
			break
		}
		k -= n
	}
	return strings.ToLower(s[k:j])
}

// candidate is a code-shaped token; strict shapes also count next to weak words.
type candidate struct {
	s, e   int
	strict bool
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func oneCase(s string) bool { return strings.ToUpper(s) == s || strings.ToLower(s) == s }

func allUpperLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return s != ""
}

// tokenShape classifies one alphanumeric token: ok when it may be a code near a strong keyword, strict when it may
// also be one next to a weak word.
//
//   - 4–8 digits: strict.
//   - 6–8 upper-case letters and digits with at least one of each: strict.
//   - 5–8 letters and digits of any case with at least one of each: loose.
//   - 6–8 upper-case letters: loose.
//   - 6–8 letters of mixed case that don't read as a name: loose.
func tokenShape(t string) (ok, strict bool) {
	n := len(t)
	switch {
	case allDigits(t):
		return n >= 4 && n <= 8, n >= 4 && n <= 8
	case n < 5 || n > 8:
		return false, false
	case hasDigit(t) && hasLetter(t):
		return true, n >= 6 && strings.ToUpper(t) == t
	case allUpperLetters(t):
		return n >= 6, false
	case n >= 6 && hasLetter(t) && !oneCase(t) && allLetters(t) && !brandCamel.MatchString(t):
		return true, false // "QmZtRw" after "Your sign-in code is"; never a name ("GitHub", "WhatsApp")
	}
	return false, false
}

func allLetters(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i] | 0x20; c < 'a' || c > 'z' {
			return false
		}
	}
	return s != ""
}

// group is one alphanumeric run.
type group struct{ s, e int }

// maxGroups is how many runs groupsAt returns at most.
const maxGroups = 8

// groupsAt returns the runs starting at i joined by single ' ' or '-' separators, in buf.
func groupsAt(text string, i int, buf *[maxGroups]group) []group {
	gs := buf[:0]
	for len(gs) < maxGroups {
		j := i
		for j < len(text) && isWordByte(text[j]) {
			j++
		}
		if j == i {
			break
		}
		gs = append(gs, group{i, j})
		if j+1 < len(text) && (text[j] == ' ' || text[j] == '-') && isWordByte(text[j+1]) &&
			(len(gs) == 1 || text[j] == text[gs[len(gs)-1].s-1]) {
			i = j + 1
			continue
		}
		break
	}
	return gs
}

// groupedShape checks a run of groups as one code: digit groups of 1–4 with 4–8 digits in all ("4829 1302",
// "48 29 13", "4-8-2-9-1-3"); two groups of 3 or 4 letters or digits joined by '-' ("ABC-DEF", "AB12-CD34"); and a
// one-letter prefix ("G-482913").
func groupedShape(text string, gs []group) (ok, strict bool) {
	if len(gs) < 2 {
		return false, false
	}
	sep := text[gs[0].e]
	digits, allDig := 0, true
	for _, g := range gs {
		t := text[g.s:g.e]
		if !allDigits(t) || len(t) > 4 {
			allDig = false
		}
		digits += len(t)
	}
	if allDig && digits >= 4 && digits <= 8 && !dateLike(text, gs) {
		return true, true
	}
	if len(gs) != 2 || sep != '-' {
		return false, false
	}
	a, b := text[gs[0].s:gs[0].e], text[gs[1].s:gs[1].e]
	if len(a) == 1 && allUpperLetters(a) && allDigits(b) && len(b) >= 4 && len(b) <= 8 {
		return true, true // G-482913
	}
	if (len(a) == 3 || len(a) == 4) && len(a) == len(b) && oneCase(a+b) {
		up := strings.ToUpper(a+b) == a+b
		if !up && !hasDigit(a+b) {
			return false, false // "follow-up", "sign-off": a word pair, not a code
		}
		return true, up && hasDigit(a+b)
	}
	return false, false
}

// dateLike reports digit groups shaped like a date: 2026-01-15, 15-01-2026, 15 01 2026.
func dateLike(text string, gs []group) bool {
	if len(gs) != 3 {
		return false
	}
	l := [3]int{gs[0].e - gs[0].s, gs[1].e - gs[1].s, gs[2].e - gs[2].s}
	return l == [3]int{4, 2, 2} || l == [3]int{2, 2, 4} || l == [3]int{1, 2, 4} || l == [3]int{2, 1, 4}
}

// candidates returns code-shaped runs of text that stand alone: not part of a longer word, number, time, date,
// decimal, path, URL, address or amount.
func candidates(text string) []candidate {
	var out []candidate
	var buf [maxGroups]group
	for i := 0; i < len(text); {
		if !isWordByte(text[i]) {
			i++
			continue
		}
		gs := groupsAt(text, i, &buf)
		next := gs[0].e
		// leading digit groups ("4829 1302") must be taken whole, so a phone number is never cut into a code
		k := 0
		for k < len(gs) && allDigits(text[gs[k].s:gs[k].e]) && gs[k].e-gs[k].s <= 4 {
			k++
		}
		var use []group
		switch {
		case k >= 2:
			use = gs[:k]
		case len(gs) == 2:
			use = gs
		}
		found := false
		if ok, strict := groupedShape(text, use); ok {
			s, e := use[0].s, use[len(use)-1].e
			if standalone(text, s, e) {
				out = append(out, candidate{s, e, strict})
				next, found = e, true
			}
		}
		if !found {
			if ok, strict := tokenShape(text[gs[0].s:gs[0].e]); ok && standalone(text, gs[0].s, gs[0].e) {
				out = append(out, candidate{gs[0].s, gs[0].e, strict})
			}
		}
		i = next
	}
	return out
}

func standalone(text string, s, e int) bool {
	if s > 0 {
		r, n := utf8.DecodeLastRuneInString(text[:s])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("+#$€£¥/@._\\&%?", r) {
			return false
		}
		if r == '-' && s-n > 0 && isWordByte(text[s-n-1]) {
			return false // "PR-1234"
		}
		if (r == ':' || r == '=') && s-n > 0 && text[s-n-1] >= '0' && text[s-n-1] <= '9' {
			return false // "12:3045"
		}
	}
	if e < len(text) {
		r, _ := utf8.DecodeRuneInString(text[e:])
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("/@_\\%€$&=", r) {
			return false
		}
		if (r == '.' || r == ':' || r == '-') && e+1 < len(text) && isWordByte(text[e+1]) {
			return false // decimal, time, hyphenated id
		}
	}
	return true
}

// keywordSpans returns the strong keyword occurrences that stand as words, sorted by start and not overlapping
// (the longest keyword wins at a position).
func keywordSpans(text string) [][2]int {
	var all [][2]int
	for i, at := range keywordSet.All(lowerSameLen(text)) {
		k := lowerKeywords[i]
		for _, s := range at {
			e := s + len(k.text)
			if !k.cjk {
				if s > 0 {
					r, _ := utf8.DecodeLastRuneInString(text[:s])
					// a compound may end in the keyword ("Bestätigungscode"); short keywords need a clean start
					if (unicode.IsLetter(r) || unicode.IsDigit(r)) && (len(k.text) <= 4 || strings.Contains(k.text, " ")) {
						continue
					}
				}
				if k.stem {
					for e < len(text) { // extend over the word's ending
						r, n := utf8.DecodeRuneInString(text[e:])
						if !unicode.IsLetter(r) {
							break
						}
						e += n
					}
				} else if e < len(text) {
					r, _ := utf8.DecodeRuneInString(text[e:])
					if unicode.IsLetter(r) || unicode.IsDigit(r) {
						continue
					}
				}
			}
			all = append(all, [2]int{s, e})
		}
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i][0] != all[j][0] {
			return all[i][0] < all[j][0]
		}
		return all[i][1] > all[j][1]
	})
	var out [][2]int
	for _, k := range all {
		if n := len(out); n > 0 && k[0] < out[n-1][1] {
			continue
		}
		out = append(out, k)
	}
	return out
}

// nonSpace returns the prefix counts of non-space characters: n[i] is the count in text[:i] (for i at a rune
// start). With it, the window test between a keyword and a code is O(1).
func nonSpace(text string) []int32 {
	n := make([]int32, len(text)+1)
	c := int32(0)
	for i, r := range text {
		n[i] = c
		if !unicode.IsSpace(r) {
			c++
		}
	}
	for i := 1; i <= len(text); i++ { // continuation bytes and the end carry the running count
		if i == len(text) || !utf8.RuneStart(text[i]) {
			n[i] = max(n[i], n[i-1])
		}
	}
	n[len(text)] = c
	return n
}

// near reports whether the gap [lo, hi) between a keyword and a code has at most OTPWindow non-space
// characters and at most maxOTPGap bytes.
func near(ns []int32, lo, hi int) bool {
	return hi-lo <= maxOTPGap && ns[hi]-ns[lo] <= OTPWindow
}

// OTPs finds one-time codes near keywords.
func OTPs(text string) []Span {
	out, kws, ns := tokenOTPs(text)
	if !strings.Contains(text, "\n") {
		return out
	}
	if kws == nil {
		kws = keywordSpans(text)
	}
	line := lineOTPs(text, kws, ns, out)
	if len(line) == 0 {
		return out
	}
	out = append(out, line...)
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	return out
}

// tokenOTPs finds code-shaped tokens near strong keywords or next to weak words.
func tokenOTPs(text string) ([]Span, [][2]int, []int32) {
	cands := candidates(text)
	if len(cands) == 0 {
		return nil, nil, nil
	}
	var out []Span
	var ns []int32
	kws := keywordSpans(text) // sorted by start, non-overlapping
	prev := -1                // the end of the candidate right before, when it was a code
	for _, c := range cands {
		if len(kws) > 0 && ns == nil {
			ns = nonSpace(text)
		}
		was := prev
		prev = -1
		switch {
		case strongNear(ns, kws, c):
			out = append(out, Span{Start: c.s, End: c.e, Kind: screen.KindOTP, Score: 0.9, Detector: "otp.keywords"})
		case c.strict && weakNear(text, c):
			out = append(out, Span{Start: c.s, End: c.e, Kind: screen.KindOTP, Score: 0.8, Detector: "otp.code-word"})
		case c.strict && was >= 0 && listJoin(text[was:c.s]):
			// "code 482-913 or 771-204", "codes 4829, 1302": every code of the list is one
			out = append(out, Span{Start: c.s, End: c.e, Kind: screen.KindOTP, Score: 0.8, Detector: "otp.code-list"})
		default:
			continue
		}
		prev = c.e
	}
	return out, kws, ns
}

// lineOTPs finds codes standing alone on their own line next to sign-in context ("Enter this code to sign
// in:\n\nQmZtRw\n"), the layout of most sign-in mails (Notion, Slack, Linear, Apple, …). A line code may be
// letters of any case, digits or dashed groups; spans that OTPs already found are skipped.
func lineOTPs(text string, kws [][2]int, ns []int32, found []Span) []Span {
	var out []Span
	var ctx [][2]int
	ctxDone := false
	lines := textLines(text)
	for k := 0; k < len(lines); k++ {
		s, e := lines[k][0], lines[k][1]
		if e-s > maxCodeLine {
			continue
		}
		code, column := text[s:e], false
		if e-s == 1 && isWordByte(text[s]) {
			// one character per line: a code laid out in table cells ("4\n\n8\n\n2\n\n9")
			var n int
			code, e, n = charColumn(text, lines[k:])
			k, column = k+n-1, true
		} else if spacedChars.MatchString(code) || (spacedGroups.MatchString(code) && strings.ToUpper(code) == code) {
			code = strings.ReplaceAll(code, " ", "") // "Q m Z t R w", "QMZ TRW", "AB12 CD34"
		}
		if len(code) < 4 || (!column && e-s > 24) || overlaps(found, s, e) {
			continue
		}
		shape := lineShape(code)
		if shape == lineNone {
			continue
		}
		c := candidate{s: s, e: e}
		if ns == nil {
			ns = nonSpace(text)
		}
		ok := strongNear(ns, kws, c)
		if !ok && shape == lineContext {
			if !ctxDone {
				ctx, ctxDone = contextSpans(text), true
			}
			ok = contextNear(ns, ctx, c)
		}
		if ok {
			out = append(out, Span{Start: s, End: e, Kind: screen.KindOTP, Score: 0.85, Detector: "otp.line"})
		}
	}
	return out
}

// maxCodeLine is the length of the longest line spacedGroups matches (spacedChars' are shorter, and any other line counts
// up to 24 characters only).
const maxCodeLine = 4*6 + 3

// spacedGroups is a line of letter or digit groups spaced apart, a code when it has no lower-case letter.
var spacedGroups = regexp.MustCompile(`^[A-Za-z0-9]{2,6}(?: [A-Za-z0-9]{2,6}){1,3}$`)

// spacedChars is a line of single letters or digits spaced apart ("Q m Z t R w").
var spacedChars = regexp.MustCompile(`^[A-Za-z0-9](?: [A-Za-z0-9]){3,11}$`)

// textLines returns the [start, end) of every line of text with blanks (space, tab, CR) trimmed; blank lines
// are left out.
func textLines(text string) [][2]int {
	var out [][2]int
	for ls := 0; ls < len(text); {
		le := strings.IndexByte(text[ls:], '\n')
		if le < 0 {
			le = len(text)
		} else {
			le += ls
		}
		s, e := ls, le
		for s < e && (text[s] == ' ' || text[s] == '\t' || text[s] == '\r') {
			s++
		}
		for e > s && (text[e-1] == ' ' || text[e-1] == '\t' || text[e-1] == '\r') {
			e--
		}
		ls = le + 1
		if s < e {
			out = append(out, [2]int{s, e})
		}
	}
	return out
}

// charColumn joins the run of one-character lines that starts lines (at most 12, blank lines between them
// allowed): the joined code, the end of its last character and how many lines it took.
func charColumn(text string, lines [][2]int) (string, int, int) {
	var b strings.Builder
	n := 0
	for n < len(lines) && n < 12 {
		s, e := lines[n][0], lines[n][1]
		if e-s != 1 || !isWordByte(text[s]) {
			break
		}
		b.WriteByte(text[s])
		n++
	}
	return b.String(), lines[n-1][1], n
}

// overlaps reports whether one of spans, sorted and apart, shares bytes with [s, e).
func overlaps(spans []Span, s, e int) bool {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].End > s })
	return i < len(spans) && spans[i].Start < e
}

// Line code shapes.
const (
	lineNone    = iota
	lineContext // a code shape that counts next to a context word ("code", "sign in", "войти", …)
	lineStrong  // a word-like shape that counts only next to a strong keyword ("login code")
)

var (
	lineToken   = regexp.MustCompile(`^[A-Za-z0-9]{4,12}$`)
	lineDashed  = regexp.MustCompile(`^[A-Za-z0-9]{2,6}(?:-[A-Za-z0-9]{2,6}){1,3}$`)
	lineDigits  = regexp.MustCompile(`^[0-9]{2,4}(?: [0-9]{2,4}){1,3}$`)
	brandCamel  = regexp.MustCompile(`^[a-z]*(?:[A-Z][a-z]{2,})+[A-Z]{0,3}$`) // GitHub, iCloud, OpenAI
	commonWords = map[string]bool{"thanks": true, "thank": true, "regards": true, "cheers": true, "best": true,
		"hello": true, "hi": true, "team": true, "sincerely": true, "bye": true, "welcome": true, "spasibo": true,
		"danke": true, "gracias": true, "merci": true, "saludos": true, "cordialement": true, "grüße": true}
)

// lineShape classifies a whole line as a code: digits (grouped or not) and letters with digits count next to a
// context word, and so do upper-case and mixed-case letters ("KQX-RTW", "QmZtRw") unless they read as a name
// ("Alice", "GitHub"). Lower-case letters count only next to a strong keyword, never common words.
func lineShape(t string) int {
	switch {
	case lineDigits.MatchString(t):
		n := len(strings.ReplaceAll(t, " ", ""))
		if n >= 4 && n <= 8 {
			return lineContext
		}
		return lineNone
	case lineToken.MatchString(t), lineDashed.MatchString(t):
	default:
		return lineNone
	}
	a := strings.ReplaceAll(t, "-", "")
	if len(a) < 4 || len(a) > 12 {
		return lineNone
	}
	switch {
	case allDigits(a):
		if strings.Contains(t, "-") && len(t) == 10 && t[4] == '-' {
			return lineNone // 2026-01-15
		}
		if len(a) > 8 {
			return lineNone
		}
		return lineContext
	case hasDigit(a):
		return lineContext
	case allUpperLetters(a):
		if len(a) >= 6 {
			return lineContext
		}
		return lineStrong
	case strings.ToLower(a) == a:
		if commonWords[a] {
			return lineNone
		}
		return lineStrong
	}
	// mixed case
	if brandCamel.MatchString(a) {
		return lineNone // a name: "Alice", "GitHub", "iCloud"
	}
	return lineContext
}

// contextWords are sign-in words that make a line code count (stems, matched at a word start, any case).
var contextWords = []string{
	"code", "passcode", "otp", "login", "log in", "log-in", "sign in", "sign-in", "signin", "verif", "confirm",
	"password", "pin",
	"код", "войти", "вход", "подтвер", "пароль", "верифик",
	"anmeld", "bestätig", "verifizier", "passwort", "einloggen",
	"código", "codigo", "iniciar sesión", "inicia sesión", "contraseña",
	"connexion", "connecter", "vérifi", "mot de passe",
}

var contextSet = literal.NewSet(contextWords)

// contextSpans returns the context word occurrences of text that start a word.
func contextSpans(text string) [][2]int {
	var out [][2]int
	for i, at := range contextSet.All(lowerSameLen(text)) {
		w := contextWords[i]
		for _, s := range at {
			if s > 0 {
				r, _ := utf8.DecodeLastRuneInString(text[:s])
				if unicode.IsLetter(r) || unicode.IsDigit(r) {
					continue
				}
			}
			if negativeWords[precedingWord(text, s)] {
				continue // "promo code", "order code"
			}
			out = append(out, [2]int{s, s + len(w)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// lineContextWindow is how many non-space characters may separate a line code from a context word.
const lineContextWindow = 2 * OTPWindow

func contextNear(ns []int32, ctx [][2]int, c candidate) bool {
	// ctx is sorted by start; ends are not sorted, but a context word never spans a line code, so the closest
	// word before the code is among those starting before it: check the last few.
	i := sort.Search(len(ctx), func(i int) bool { return ctx[i][0] >= c.s })
	for k := i - 1; k >= 0 && k >= i-len(contextWords); k-- {
		if e := ctx[k][1]; e <= c.s && c.s-e <= maxOTPGap && ns[c.s]-ns[e] <= lineContextWindow {
			return true
		}
	}
	j := sort.Search(len(ctx), func(i int) bool { return ctx[i][0] >= c.e })
	return j < len(ctx) && ctx[j][0]-c.e <= maxOTPGap && ns[ctx[j][0]]-ns[c.e] <= OTPWindow
}

// strongNear reports whether a keyword is near the code. Keywords are sorted and don't overlap, so only the
// closest one ending before the code and the closest one starting after it need checking: a farther one has at
// least as many characters in between. A keyword overlapping the code (the code is part of it) doesn't count.
func strongNear(ns []int32, kws [][2]int, c candidate) bool {
	if len(kws) == 0 {
		return false
	}
	if i := sort.Search(len(kws), func(i int) bool { return kws[i][1] > c.s }) - 1; i >= 0 && near(ns, kws[i][1], c.s) {
		return true
	}
	j := sort.Search(len(kws), func(i int) bool { return kws[i][0] >= c.e })
	return j < len(kws) && near(ns, c.e, kws[j][0])
}

func weakNear(text string, c candidate) bool {
	start := max(0, c.s-weakWindow)
	for start > 0 && start < c.s && !utf8.RuneStart(text[start]) {
		start++ // don't start inside a rune
	}
	if start > 0 { // nor inside a word: "supercode is 482913" isn't "code is 482913"
		for start < c.s {
			r, n := utf8.DecodeRuneInString(text[start:])
			if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				break
			}
			start += n
		}
	}
	before := text[start:c.s]
	if i := weakBefore(before); i >= 0 && !negativeWords[precedingWord(before, i)] {
		return true
	}
	end := min(len(text), c.e+weakWindow)
	for end < len(text) && end > c.e && !utf8.RuneStart(text[end]) {
		end--
	}
	after := text[c.e:end]
	if m := weakAfterCode.FindStringSubmatchIndex(after); m != nil && !negativeWords[precedingWord(after, m[2])] {
		return true
	}
	return false
}
