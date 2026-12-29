package detectors

import (
	"net/netip"
	"regexp"
	"strings"

	"viakelso.com/kelso/screen"
)

var (
	emailRE = regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}`)
	phoneRE = regexp.MustCompile(`\+?\(?\d[\d\s().-]{5,20}\d`)
	cardRE  = regexp.MustCompile(`\d(?:[ -]?\d){12,18}`)
	ibanRE  = regexp.MustCompile(`[A-Z]{2}\d{2}(?: ?[A-Z0-9]){11,30}`)
	ipv4RE  = regexp.MustCompile(`\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}`)
	ipv6RE  = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){2,7}`)
)

// bounded reports whether text[s:e] is not glued to more letters or digits.
func bounded(text string, s, e int) bool {
	return (s == 0 || !isWordByte(text[s-1])) && (e == len(text) || !isWordByte(text[e]))
}

func emailLocal(c byte) bool { return isWordByte(c) || strings.IndexByte("._%+-", c) >= 0 }
func emailHost(c byte) bool  { return isWordByte(c) || c == '.' || c == '-' }

// Emails finds email addresses. It expands around each '@' and checks the candidate with the address pattern, so
// the cost is linear in the text.
func Emails(text string) []Span {
	var out []Span
	last := 0
	for i := 0; i < len(text); {
		j := strings.IndexByte(text[i:], '@')
		if j < 0 {
			break
		}
		at := i + j
		i = at + 1
		l := at
		for l > max(last, at-64) && emailLocal(text[l-1]) {
			l--
		}
		r := at + 1
		for r < len(text) && r < at+254 && emailHost(text[r]) {
			r++
		}
		if m := emailRE.FindStringIndex(text[l:r]); m != nil {
			out = append(out, Span{Start: l + m[0], End: l + m[1], Kind: screen.KindEmail, Score: 0.95, Detector: "email.regex"})
			last = l + m[1]
			i = max(i, last)
		}
	}
	return out
}

func digitsOf(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] >= '0' && s[i] <= '9' {
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// Phones finds phone numbers: international form "+CC …" with 8–15 digits, or national numbers of 10–11 digits
// written with separators. A plausibility check in the spirit of libphonenumber, without per-country tables.
func Phones(text string) []Span {
	var out []Span
	for _, m := range phoneRE.FindAllStringIndex(text, -1) {
		s, e := m[0], m[1]
		if !bounded(text, s, e) {
			continue
		}
		v := text[s:e]
		d := digitsOf(v)
		switch {
		case strings.HasPrefix(v, "+"):
			if len(d) < 8 || len(d) > 15 || d[0] == '0' {
				continue
			}
		default:
			if len(d) < 10 || len(d) > 11 || !strings.ContainsAny(v, " ().-") {
				continue
			}
		}
		if strings.Count(d, d[:1]) == len(d) || strings.Contains(v, "..") {
			continue
		}
		out = append(out, Span{Start: s, End: e, Kind: screen.KindPhone, Score: 0.7, Detector: "phone.regex"})
	}
	return out
}

// Luhn reports whether the digit string passes the Luhn check.
func Luhn(d string) bool {
	sum, alt := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return len(d) > 0 && sum%10 == 0
}

// Cards finds payment card numbers (13–19 digits, Luhn, a known leading digit).
func Cards(text string) []Span {
	var out []Span
	for _, m := range cardRE.FindAllStringIndex(text, -1) {
		s, e := m[0], m[1]
		if !bounded(text, s, e) {
			continue
		}
		d := digitsOf(text[s:e])
		if len(d) < 13 || len(d) > 19 || !strings.ContainsAny(d[:1], "23456") || !Luhn(d) {
			continue
		}
		out = append(out, Span{Start: s, End: e, Kind: screen.KindCard, Label: "", Score: 0.95, Detector: "card.luhn"})
	}
	return out
}

// ibanLengths are the IBAN lengths of common countries; other countries accept 15–34.
var ibanLengths = map[string]int{"DE": 22, "FR": 27, "GB": 22, "ES": 24, "IT": 27, "NL": 18, "BE": 16, "AT": 20,
	"CH": 21, "PL": 28, "SE": 24, "DK": 18, "FI": 18, "NO": 15, "IE": 22, "PT": 25, "LU": 20, "CZ": 24, "GE": 22,
	"TR": 26, "UA": 29, "KZ": 20, "LT": 20, "LV": 21, "EE": 20}

// IBANValid checks length and the mod-97 checksum of a compact IBAN.
func IBANValid(iban string) bool {
	if len(iban) < 15 || len(iban) > 34 {
		return false
	}
	if n, ok := ibanLengths[iban[:2]]; ok && n != len(iban) {
		return false
	}
	rem := 0
	for _, c := range iban[4:] + iban[:4] {
		switch {
		case c >= '0' && c <= '9':
			rem = (rem*10 + int(c-'0')) % 97
		case c >= 'A' && c <= 'Z':
			rem = (rem*100 + int(c-'A'+10)) % 97
		default:
			return false
		}
	}
	return rem == 1
}

// IBANs finds IBANs (mod-97).
func IBANs(text string) []Span {
	var out []Span
	for _, m := range ibanRE.FindAllStringIndex(text, -1) {
		s, e := m[0], m[1]
		// the regex is greedy: shrink from the right until it validates
		for ; e-s >= 15; e-- {
			if text[e-1] == ' ' {
				continue
			}
			if bounded(text, s, e) && IBANValid(strings.ReplaceAll(text[s:e], " ", "")) {
				out = append(out, Span{Start: s, End: e, Kind: screen.KindIBAN, Score: 0.95, Detector: "iban.mod97"})
				break
			}
		}
	}
	return out
}

// IPs finds IPv4 and IPv6 addresses.
func IPs(text string) []Span {
	var out []Span
	for _, re := range []*regexp.Regexp{ipv4RE, ipv6RE} {
		for _, m := range re.FindAllStringIndex(text, -1) {
			s, e := m[0], m[1]
			if !bounded(text, s, e) || (e < len(text) && text[e] == '.' && e+1 < len(text) && isWordByte(text[e+1])) {
				continue
			}
			a, err := netip.ParseAddr(text[s:e])
			if err != nil || (a.Is6() && strings.Count(text[s:e], ":") < 2) {
				continue
			}
			out = append(out, Span{Start: s, End: e, Kind: screen.KindIP, Score: 0.9, Detector: "ip.parse"})
		}
	}
	return out
}
