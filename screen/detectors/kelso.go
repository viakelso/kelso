package detectors

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strings"

	"viakelso.com/kelso/screen"
)

// kelsoToken is the whole shape of kelso's own opaque tokens (05 Refresh tokens, PATs and other opaque secrets), so that
// text that only names the format, or holds an op or a tool called kelso_…, is no match.
var kelsoToken = regexp.MustCompile(`kelso_(?:rt|pat|join|inv)_(?:[a-z]{2,8}_)?[a-z2-7]{26}_[A-Za-z0-9]{43}`)

// KelsoTokens finds kelso's own tokens: refresh, personal access, broker join and invitation tokens by their shape, and the
// JWTs of this gateway, its access tokens, by their issuer. issuer is the gateway's; where it isn't known ("") every access
// token (typ at+jwt) counts as kelso's.
func KelsoTokens(text, issuer string) []Span {
	out := kelsoJWTs(text, issuer)
	if strings.Contains(text, "kelso_") {
		for _, m := range kelsoToken.FindAllStringIndex(text, -1) {
			out = append(out, kelsoSpan(m[0], m[1]))
		}
	}
	return out
}

// HasKelsoJWT reports whether text holds an access token of kelso's own, as KelsoTokens finds it.
func HasKelsoJWT(text, issuer string) bool { return len(kelsoJWTs(text, issuer)) > 0 }

func kelsoJWTs(text, issuer string) []Span {
	var out []Span
	// Each JWT is looked for around the dot before its claims, and not with a pattern: a pattern's matches don't overlap, so
	// one that begins in the text before a token could swallow half of it.
	for at := 0; ; {
		i := strings.Index(text[at:], ".eyJ")
		if i < 0 {
			return out
		}
		dot := at + i
		at = dot + 1
		claims := dot + 1 + tokenRun(text[dot+1:])
		if claims == len(text) || text[claims] != '.' {
			continue
		}
		end := claims + 1 + tokenRun(text[claims+1:])
		start := dot
		for start > 0 && tokenByte(text[start-1]) {
			start--
		}
		head := strings.Index(text[start:dot], "eyJ")
		if head < 0 || end-claims <= 8 {
			continue
		}
		if ownJWT(text[start+head:dot], text[dot+1:claims], issuer) {
			out = append(out, kelsoSpan(start+head, end))
		}
	}
}

func kelsoSpan(start, end int) Span {
	return Span{Start: start, End: end, Kind: screen.KindKelsoToken, Score: 1, Detector: "kelso_token"}
}

// ownJWT reports whether a JWT with these encoded parts is this gateway's. Only the compact form that the gateway signs is
// meant, where both parts begin with {" (eyJ): written in any other way a token has no valid signature. The
// signature isn't checked: what claims to be kelso's is taken out, whether or not it would open anything.
func ownJWT(header, claims, issuer string) bool {
	if issuer != "" {
		var c struct {
			Iss string `json:"iss"`
		}
		b, err := base64.RawURLEncoding.DecodeString(claims)
		return err == nil && json.Unmarshal(b, &c) == nil && strings.TrimSuffix(c.Iss, "/") == strings.TrimSuffix(issuer, "/")
	}
	// Text right before the token may stand in front of its header, which then begins at one of the last places that look like
	// a beginning. A header that can't be read keeps the lock.
	read := false
	for end, try := len(header), 0; try < 8; try++ {
		i := strings.LastIndex(header[:end], "eyJ")
		if i < 0 {
			break
		}
		end = i
		var h struct {
			Typ string `json:"typ"`
		}
		if b, err := base64.RawURLEncoding.DecodeString(header[i:]); err != nil || json.Unmarshal(b, &h) != nil {
			continue
		}
		if t := strings.TrimPrefix(strings.ToLower(h.Typ), "application/"); t == "at+jwt" || t == "kelso-app+jwt" {
			return true
		}
		read = true
	}
	return !read
}

// tokenRun is the length of the base64url characters s begins with.
func tokenRun(s string) int {
	n := 0
	for n < len(s) && tokenByte(s[n]) {
		n++
	}
	return n
}

func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_'
}
