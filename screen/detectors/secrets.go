package detectors

import (
	"regexp"
	"slices"
	"strings"
	"unicode"

	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/internal/literal"
)

// secretRule is one secret pattern, derived from gitleaks' default rule set (MIT, see THIRD_PARTY_NOTICES.md):
// provider token formats with a fixed prefix, private key blocks, and keyword-anchored generic assignments with an
// entropy floor.
type secretRule struct {
	label      string
	re         *regexp.Regexp
	group      int     // capture group that is the secret; 0 = whole match
	notWord    bool    // the value must hold a non-letter or be at least bareValueMin long, so prose is not a password
	sepGroup   int     // capture group of an optional assignment; without one the value must be long and random
	minEntropy float64 // for the captured value; 0 = no floor
	needDigit  bool
	score      float32
	pre        []string                        // literals inside every match; the rule runs on a window around each occurrence
	back       int                             // bytes a match can start before its literal (default: the literal starts the token)
	win        int                             // bytes a match can extend after its literal (default secretWindow; -1: to the end)
	gate       func(text string, pos int) bool // optional cheap test at an occurrence before the regex runs
	anchors    []string                        // lower-case words the rule's pattern starts with; it runs anchored at each occurrence
}

// anchorWindow bounds an anchored match; maxAnchorHits bounds the anchored attempts per rule and text.
const (
	anchorWindow  = 320
	maxAnchorHits = 1 << 14
	bareValueMin  = 16
	bareValueBits = 3.5
	secretWindow  = 512
)

var secretRules = []secretRule{
	{label: "private-key", re: regexp.MustCompile(`-----BEGIN[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]*?-----END[ A-Z0-9]*PRIVATE KEY(?: BLOCK)?-----|[\s\S]*)`), score: 1, pre: []string{"-----BEGIN"}, win: -1},
	{label: "github-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})`), group: 1, score: 1, pre: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}},
	{label: "github-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(github_pat_[A-Za-z0-9_]{22,255})`), group: 1, score: 1, pre: []string{"github_pat_"}},
	{label: "gitlab-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(glpat-[A-Za-z0-9_-]{20,})`), group: 1, score: 1, pre: []string{"glpat-"}},
	{label: "slack-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(xox[abposre]-[A-Za-z0-9-]{10,})`), group: 1, score: 1, pre: []string{"xox"}},
	{label: "slack-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(xapp-[0-9]+-[A-Za-z0-9-]{10,})`), group: 1, score: 1, pre: []string{"xapp-"}},
	{label: "slack-webhook", re: regexp.MustCompile(`https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9+/_-]{20,}`), score: 1, pre: []string{"hooks.slack.com"}},
	{label: "aws-access-key", re: regexp.MustCompile(`(?:^|[^A-Z0-9])((?:AKIA|ASIA|ABIA|ACCA|A3T[A-Z0-9])[A-Z0-9]{16})(?:$|[^A-Z0-9])`), group: 1, score: 0.95, pre: []string{"AKIA", "ASIA", "ABIA", "ACCA", "A3T"}},
	{label: "google-api-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(AIza[0-9A-Za-z_-]{35})`), group: 1, score: 1, pre: []string{"AIza"}},
	{label: "google-oauth-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(ya29\.[0-9A-Za-z_-]{20,})`), group: 1, score: 1, pre: []string{"ya29."}},
	{label: "stripe-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])((?:sk|rk|pk)_(?:live|test)_[0-9A-Za-z]{16,})`), group: 1, score: 1, pre: []string{"_live_", "_test_"}},
	{label: "anthropic-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(sk-ant-[A-Za-z0-9_-]{20,})`), group: 1, score: 1, pre: []string{"sk-ant-"}},
	{label: "openai-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,})`), group: 1, score: 0.95, pre: []string{"sk-"}},
	{label: "npm-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(npm_[A-Za-z0-9]{36})`), group: 1, score: 1, pre: []string{"npm_"}},
	{label: "pypi-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})`), group: 1, score: 1, pre: []string{"pypi-"}},
	{label: "huggingface-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(hf_[A-Za-z]{30,40})(?:$|[^A-Za-z0-9])`), group: 1, score: 1, pre: []string{"hf_"}},
	{label: "digitalocean-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(do[opr]_v1_[a-f0-9]{64})`), group: 1, score: 1, pre: []string{"_v1_"}},
	{label: "shopify-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(shp(?:at|ss|ca|pa)_[a-fA-F0-9]{32})`), group: 1, score: 1, pre: []string{"shp"}},
	{label: "linear-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(lin_(?:api|oauth)_[A-Za-z0-9]{40})`), group: 1, score: 1, pre: []string{"lin_"}},
	{label: "vault-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(hv[sbr]\.[A-Za-z0-9_-]{24,})`), group: 1, score: 1, pre: []string{"hvs.", "hvb.", "hvr."}},
	{label: "docker-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,})`), group: 1, score: 1, pre: []string{"dckr_"}},
	{label: "grafana-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(glsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}|glc_[A-Za-z0-9+/]{32,}={0,2})`), group: 1, score: 1, pre: []string{"glsa_", "glc_"}},
	{label: "azure-storage-key", re: regexp.MustCompile(`(?i)AccountKey=([A-Za-z0-9+/]{86,88}={0,2})`), group: 1, score: 1, pre: []string{"ccountKey="}, back: 2},
	{label: "mailgun-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(key-[0-9a-f]{32})(?:$|[^A-Za-z0-9])`), group: 1, score: 0.9, pre: []string{"key-"}},
	{label: "google-oauth-secret", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(GOCSPX-[A-Za-z0-9_-]{28})`), group: 1, score: 1, pre: []string{"GOCSPX-"}},
	{label: "discord-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])([MNO][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})`), group: 1, score: 0.9, pre: []string{"."}, back: 27, win: 48, gate: discordDots},
	{label: "telegram-bot-token", re: regexp.MustCompile(`(?:^|[^0-9])([0-9]{8,10}:AA[A-Za-z0-9_-]{32,33})`), group: 1, score: 1, pre: []string{":AA"}, back: 11},
	{label: "atlassian-token", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(ATATT3[A-Za-z0-9_=-]{180,})`), group: 1, score: 1, pre: []string{"ATATT3"}},
	{label: "postman-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(PMAK-[a-f0-9]{24}-[a-f0-9]{34})`), group: 1, score: 1, pre: []string{"PMAK-"}},
	{label: "sendgrid-key", re: regexp.MustCompile(`SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}`), score: 1, pre: []string{"SG."}},
	{label: "twilio-key", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9])(SK[0-9a-fA-F]{32})(?:$|[^A-Za-z0-9])`), group: 1, score: 0.9, pre: []string{"SK"}},
	{label: "jwt", re: regexp.MustCompile(`(?:^|[^A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})`), group: 1, score: 0.95, pre: []string{"eyJ"}, win: 1 << 14},
	{label: "url-password", re: regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]{1,20}://[^\s:/@]{1,64}:([^\s/@]{3,128})@`), group: 1, score: 0.95, pre: []string{"://"}, back: 22, win: 200, gate: userinfo},
	{label: "authorization", re: regexp.MustCompile(`(?i)^(?:bearer|basic|token)\s+([A-Za-z0-9._~+/=-]{16,})`), group: 1, minEntropy: 3, needDigit: true, score: 0.85, anchors: []string{"bearer", "basic", "token"}},
	{label: "generic", re: regexp.MustCompile(`(?i)^(?:api[_\s-]?key|apikey|api[_-]?token|secret[_-]?key|secret|token|credential|access[_-]?key|private[_-]?key|auth[_-]?key|auth[_-]?token|client[_-]?secret)[A-Za-z0-9_-]{0,20}["']?\s{0,3}(=>|:=|[:=]|is\b)?\s{0,3}["']?([A-Za-z0-9_\-+/=.~]{8,256})`), group: 2, sepGroup: 1, minEntropy: 3, needDigit: true, score: 0.8, anchors: []string{"api", "secret", "token", "credential", "access", "private", "auth", "client"}},
	{label: "password", re: regexp.MustCompile(`(?i)^(?:password|passwd|passwort|pwd|pass|contraseña|senha|пароль|mot de passe|wachtwoord|hasło)\s{0,3}(?:=>|:=|[:=]|is\b|ist\b|lautet\b|es\b|é\b)\s{0,3}["']?([^\s"'\x60<>]{8,128})`), group: 1, minEntropy: 2.5, notWord: true, score: 0.8, anchors: []string{"passw", "pwd", "pass", "contraseña", "senha", "пароль", "mot de passe", "wachtwoord", "hasło"}},
}

// ruleSet looks for the literals of all rules at once; those of the rule i are the strings of set from from[i] on. from[i]
// is -1 for a rule with a literal of one byte: set can't hold it, and the rule is looked for by itself.
type ruleSet struct {
	set  *literal.Set
	from []int
}

// secretPre and secretAnchors hold the pre and the anchors of secretRules.
var (
	secretPre     = newRuleSet(secretRules, func(r secretRule) []string { return r.pre })
	secretAnchors = newRuleSet(secretRules, func(r secretRule) []string { return r.anchors })
)

func newRuleSet(rules []secretRule, of func(r secretRule) []string) ruleSet {
	rs := ruleSet{}
	var lits []string
	for _, r := range rules {
		l := of(r)
		if slices.ContainsFunc(l, func(s string) bool { return len(s) < 2 }) {
			rs.from = append(rs.from, -1)
			continue
		}
		rs.from = append(rs.from, len(lits))
		lits = append(lits, l...)
	}
	rs.set = literal.NewSet(lits)
	return rs
}

// positions is anchorPositions(text, lits) for lits, the literals of the rule i; found is what set.All gives for text.
func (rs ruleSet) positions(text string, found [][]int, i int, lits []string) []int {
	if rs.from[i] < 0 {
		return anchorPositions(text, lits)
	}
	if found == nil {
		return nil
	}
	var out []int
	for k, l := range lits {
		next := 0
		for _, at := range found[rs.from[i]+k] {
			if at >= next { // those of one literal don't overlap
				out = append(out, at)
				next = at + len(l)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Secrets finds secrets in text.
func Secrets(text string) []Span {
	var out []Span
	lower := lowerSameLen(text)
	pre, anchors := secretPre.set.All(text), secretAnchors.set.All(lower)
	add := func(r secretRule, base int, m []int) {
		s, e := m[2*r.group], m[2*r.group+1]
		if s < 0 || e <= s {
			return
		}
		v := text[base+s : base+e]
		if r.minEntropy > 0 && Entropy(v) < r.minEntropy {
			return
		}
		if r.needDigit && !hasDigit(v) {
			return
		}
		if r.notWord && len(v) < bareValueMin && !strings.ContainsFunc(v, func(c rune) bool { return !unicode.IsLetter(c) }) {
			return
		}
		out = append(out, Span{Start: base + s, End: base + e, Kind: screen.KindSecret, Label: r.label, Score: r.score, Detector: "secret." + r.label})
	}
	for i, r := range secretRules {
		hits, done := 0, 0
		if len(r.anchors) > 0 {
			for _, pos := range secretAnchors.positions(lower, anchors, i, r.anchors) {
				if hits++; hits > maxAnchorHits {
					break
				}
				if pos < done || (r.label == "authorization" && pos > 0 && isWordByte(text[pos-1])) {
					continue // inside the last attempt's match: every anchor is tried at most once per region
				}
				m := r.re.FindStringSubmatchIndex(text[pos:min(len(text), pos+anchorWindow)])
				if m == nil {
					continue
				}
				done = pos + m[1]
				if r.sepGroup > 0 && m[2*r.sepGroup] < 0 {
					v := text[pos+m[2*r.group] : pos+m[2*r.group+1]]
					if len(v) < bareValueMin || Entropy(v) < bareValueBits {
						continue
					}
				}
				add(r, pos, m)
			}
			continue
		}
		if len(r.pre) == 0 {
			continue
		}
		// Run the regex on a window around each literal occurrence, skipping occurrences inside the last match;
		// past a linear budget (many occurrences that don't match), one scan over the whole text takes over.
		first := len(out)
		budget := 8*len(text) + 1<<16
		win := r.win
		if win == 0 {
			win = secretWindow
		}
		for _, pos := range secretPre.positions(text, pre, i, r.pre) {
			if pos < done || (r.gate != nil && !r.gate(text, pos)) {
				continue
			}
			ws, we := max(0, pos-r.back-1), len(text)
			if win > 0 {
				we = min(len(text), pos+win)
			}
			if budget -= we - ws; budget < 0 {
				out = out[:first]
				for _, m := range r.re.FindAllStringSubmatchIndex(text, -1) {
					add(r, 0, m)
				}
				break
			}
			m := r.re.FindStringSubmatchIndex(text[ws:we])
			if m == nil {
				continue
			}
			done = ws + m[1]
			add(r, ws, m)
		}
	}
	return out
}

// discordDots reports whether the '.' at pos is the first of the two dots of a Discord token, which are
// seven bytes apart.
func discordDots(text string, pos int) bool {
	return pos+7 < len(text) && text[pos+7] == '.' && pos >= 24
}

// userinfo reports whether the URL whose "://" is at pos has an '@' before its first '/', whitespace or end:
// only then can it carry user:password.
func userinfo(text string, pos int) bool {
	for i := pos + 3; i < len(text) && i < pos+200; i++ {
		switch text[i] {
		case '@':
			return true
		case '/', ' ', '\t', '\n', '\r':
			return false
		}
	}
	return false
}

// anchorPositions returns the sorted, distinct offsets of the anchors in lower.
func anchorPositions(lower string, anchors []string) []int {
	var out []int
	for _, a := range anchors {
		for i := 0; ; {
			j := strings.Index(lower[i:], a)
			if j < 0 {
				break
			}
			out = append(out, i+j)
			i += j + len(a)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}
