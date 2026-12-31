// Package canary provides the only secret values tests may use. Every canary contains
// Marker, so a test can assert that no secret reached a log, an audit entry, a database row, a response or an
// approval preview by searching for one string.
//
// Values are deterministic (derived from a name), so golden files stay stable, and they are computed at run time, so
// no token-shaped literal is committed. The service-shaped variants (GitHubPAT, SlackBot, …) have the prefix of the
// real format, so secret detectors and the broker's leak scan treat them like real tokens; their checksums are not
// valid, so no provider would accept them.
package canary

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
)

// Marker is contained in every canary value.
const Marker = "KELSOCANARY"

// tail returns n lower-case hex characters derived from name.
func tail(name string, n int) string {
	h := sha256.Sum256([]byte("kelso-canary\x00" + name))
	s := hex.EncodeToString(h[:])
	for len(s) < n {
		h = sha256.Sum256(h[:])
		s += hex.EncodeToString(h[:])
	}
	return s[:n]
}

// New returns a generic canary secret for name: "KELSOCANARY_<name>_<24 hex>".
func New(name string) string { return Marker + "_" + name + "_" + tail(name, 24) }

// GitHubPAT returns a canary shaped like a GitHub classic token ("ghp_" and 36 characters).
func GitHubPAT(name string) string { return "ghp_" + Marker + tail("gh:"+name, 36-len(Marker)) }

// GitHubOAuth returns a canary shaped like a GitHub OAuth access token ("gho_").
func GitHubOAuth(name string) string { return "gho_" + Marker + tail("gho:"+name, 36-len(Marker)) }

// SlackBot returns a canary shaped like a Slack bot token ("xoxb-").
func SlackBot(name string) string { return "xoxb-" + Marker + "-" + tail("xoxb:"+name, 32) }

// SlackUser returns a canary shaped like a Slack user token ("xoxp-").
func SlackUser(name string) string { return "xoxp-" + Marker + "-" + tail("xoxp:"+name, 32) }

// GoogleAccess returns a canary shaped like a Google OAuth access token ("ya29.").
func GoogleAccess(name string) string { return "ya29." + Marker + tail("ya29:"+name, 48) }

// Refresh returns a canary refresh token.
func Refresh(name string) string { return "rt_" + Marker + "_" + tail("rt:"+name, 32) }

// TelegramBot returns a canary Telegram bot token: "<bot id>:KELSOCANARY_<24 hex>", in the Bot API's shape.
func TelegramBot(name string) string { return "4242424242:" + Marker + "_" + tail("tg:"+name, 24) }

// ClientSecret returns a canary OAuth client secret.
func ClientSecret(name string) string { return "cs_" + Marker + "_" + tail("cs:"+name, 32) }

// JWT returns a JWT of type typ from issuer; its signature is a canary and verifies nowhere.
func JWT(name, typ, issuer string) string {
	part := func(m map[string]string) string {
		b, _ := json.Marshal(m) // strings always marshal
		return base64.RawURLEncoding.EncodeToString(b)
	}
	return part(map[string]string{"alg": "ES256", "kid": name, "typ": typ}) + "." +
		part(map[string]string{"iss": issuer, "sub": name}) + "." + Marker + "_" + tail("jwt:"+name, 64)
}

// Contains reports whether b contains any canary.
func Contains(b []byte) bool { return bytes.Contains(b, []byte(Marker)) }

// Find returns the canary-bearing tokens in s (maximal runs of token characters around each Marker).
func Find(s string) []string {
	var out []string
	for i := 0; ; {
		j := strings.Index(s[i:], Marker)
		if j < 0 {
			return out
		}
		start, end := i+j, i+j+len(Marker)
		for start > 0 && tokenChar(s[start-1]) {
			start--
		}
		for end < len(s) && tokenChar(s[end]) {
			end++
		}
		for end > start && (s[end-1] == '.' || s[end-1] == '-') {
			end--
		}
		out = append(out, s[start:end])
		i = end
	}
}

func tokenChar(c byte) bool {
	return c == '_' || c == '-' || c == '.' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

// AssertAbsent fails t if b contains any canary. what names the thing checked ("audit entry", "log").
func AssertAbsent(t testing.TB, what string, b []byte) {
	t.Helper()
	if found := Find(string(b)); len(found) > 0 {
		t.Errorf("%s contains canary secrets: %q", what, found)
	}
}
