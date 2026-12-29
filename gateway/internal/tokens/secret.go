package tokens

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"strings"

	"viakelso.com/kelso/gateway/internal/core/ids"
)

// Opaque secrets (05 Refresh tokens, PATs and other opaque secrets): "kelso_<kind>_<id>_<secret>". The id gives an
// O(1) lookup and lets logs name the token without the secret; the secret is 256 bits in base62 (43 characters).
// Only SHA-256(secret) is stored. A 256-bit random secret needs no slow hash, and the comparison is constant-time.
// The fixed prefixes are published for secret scanners.

// Secret kinds.
const (
	KindRefresh = "rt"
	KindPAT     = "pat"
)

// SecretLen is the length of the secret part: ceil(256 / log2(62)) = 43 base62 characters.
const SecretLen = 43

const base62 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// ErrSecretFormat is returned for a string that isn't a well-formed opaque secret. It never echoes the input.
var ErrSecretFormat = errors.New("tokens: malformed secret")

// prefixOf maps a secret kind to its id prefix.
var prefixOf = map[string]ids.Prefix{KindRefresh: ids.PrefixRefreshToken, KindPAT: ids.PrefixPAT}

// NewSecret returns a fresh random base62 secret of SecretLen characters (rejection sampling: no modulo bias).
func NewSecret() string {
	var out [SecretLen]byte
	var buf [64]byte
	n := 0
	for n < SecretLen {
		_, _ = rand.Read(buf[:]) // crypto/rand.Read never fails (Go 1.24+)
		for _, b := range buf {
			if b >= 248 { // 248 = 4 × 62: keep values whose residue is uniform
				continue
			}
			out[n] = base62[b%62]
			n++
			if n == SecretLen {
				break
			}
		}
	}
	return string(out[:])
}

// FormatSecret builds "kelso_<kind>_<id>_<secret>".
func FormatSecret(kind, id, secret string) string {
	return "kelso_" + kind + "_" + id + "_" + secret
}

// ParseSecret splits an opaque secret of the given kind into its id (e.g. rt_…) and secret part. It checks the
// shape only.
func ParseSecret(kind, s string) (id, secret string, err error) {
	p, ok := prefixOf[kind]
	if !ok {
		return "", "", ErrSecretFormat
	}
	rest, ok := strings.CutPrefix(s, "kelso_"+kind+"_")
	if !ok {
		return "", "", ErrSecretFormat
	}
	idLen := len(p) + ids.RandomLen
	if len(rest) != idLen+1+SecretLen || rest[idLen] != '_' {
		return "", "", ErrSecretFormat
	}
	id, secret = rest[:idLen], rest[idLen+1:]
	if ids.Check(p, id) != nil {
		return "", "", ErrSecretFormat
	}
	for i := 0; i < len(secret); i++ {
		if strings.IndexByte(base62, secret[i]) < 0 {
			return "", "", ErrSecretFormat
		}
	}
	return id, secret, nil
}

// HashSecret is what is stored for a secret.
func HashSecret(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// SecretMatches compares a presented secret with a stored hash in constant time.
func SecretMatches(secret string, stored []byte) bool {
	h := sha256.Sum256([]byte(secret))
	return len(stored) == sha256.Size && subtle.ConstantTimeCompare(h[:], stored) == 1
}

// User codes (RFC 8628 §6.1): eight letters from an alphabet without vowels (no words) and without characters that
// look alike, shown as XXXX-XXXX and compared case- and dash-insensitively. 20^8 ≈ 2^34.6; guessing is bounded by
// the 10-minute lifetime, the few codes open at once and the passkey the approver needs.
const userAlphabet = "BCDFGHJKLMNPQRSTVWXZ"

// NewUserCode returns a fresh user code in display form.
func NewUserCode() string { return userCodeFrom(randByte) }

func randByte() byte {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return b[0]
}

// userCodeFrom draws a user code from a byte source. Bytes ≥ 240 (= 12 × 20) are skipped rather than folded, so
// every letter is equally likely.
func userCodeFrom(next func() byte) string {
	var out [9]byte
	for n := 0; n < 8; {
		b := next()
		if b >= 240 {
			continue
		}
		pos := n
		if n >= 4 {
			pos++
		}
		out[pos] = userAlphabet[b%20]
		n++
	}
	out[4] = '-'
	return string(out[:])
}

// NormalizeUserCode returns the stored form of a user code (upper case, no separators), or "" if it can't be one.
func NormalizeUserCode(s string) string {
	if len(s) > 32 {
		return ""
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '-' || c == ' ':
			continue
		case c >= 'a' && c <= 'z':
			c -= 'a' - 'A'
		}
		if strings.IndexByte(userAlphabet, c) < 0 {
			return ""
		}
		b.WriteByte(c)
	}
	if b.Len() != 8 {
		return ""
	}
	return b.String()
}

// displayUserCode formats a stored user code as XXXX-XXXX.
func displayUserCode(stored string) string {
	if len(stored) != 8 {
		return stored
	}
	return stored[:4] + "-" + stored[4:]
}

// hmacEqual compares two strings in constant time (for thumbprints and other values derived from secrets).
func hmacEqual(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
