package leakscan_test

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/conformance/testkit/canary"
)

// encodings is every way the tests echo a secret, as a hostile or careless service might.
func encodings(s string) map[string]string {
	b := []byte(s)
	return map[string]string{
		"raw":          s,
		"base64":       base64.StdEncoding.EncodeToString(b),
		"base64-raw":   base64.RawStdEncoding.EncodeToString(b),
		"base64url":    base64.URLEncoding.EncodeToString(b),
		"base64url-np": base64.RawURLEncoding.EncodeToString(b),
		"hex":          hex.EncodeToString(b),
		"HEX":          strings.ToUpper(hex.EncodeToString(b)),
		"query":        url.QueryEscape(s),
		"path":         url.PathEscape(s),
		"json":         mustJSON(s),
	}
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b[1 : len(b)-1])
}

// Raw, base64, base64url and URL-encoded forms are found and replaced, in
// values, in keys and inside a Basic credential; short values are not secrets.
func TestScanReplacesEveryForm(t *testing.T) {
	secret := "tok+/=" + canary.New("leak") // characters that encode differently in each scheme
	basic := "me@acme.test:" + secret
	var body bytes.Buffer
	body.WriteString(`{"echo":[`)
	for name, f := range encodings(secret) {
		body.WriteString(`"` + name + `=` + f + `",`)
	}
	body.WriteString(`"Basic ` + base64.StdEncoding.EncodeToString([]byte(basic)) + `"],"` + secret + `":1}`)
	h := http.Header{"X-Echo": {secret, base64.RawURLEncoding.EncodeToString([]byte(secret))}, secret: {"k"}}
	sc := leakscan.Scanner{}
	oh, ob, n := sc.Scan([][]byte{[]byte(secret), []byte("short")}, h, body.Bytes())
	for name, f := range encodings(secret) {
		if bytes.Contains(ob, []byte(f)) {
			t.Errorf("body still holds the %s form", name)
		}
	}
	if canary.Contains(ob) {
		t.Fatalf("body still holds the canary: %s", ob)
	}
	for k, vs := range oh {
		if strings.Contains(k, canary.Marker) || canary.Contains([]byte(strings.Join(vs, ","))) {
			t.Fatalf("header still holds the canary")
		}
	}
	if n < len(encodings(secret))+4 {
		t.Fatalf("replacements = %d", n)
	}
	if !bytes.Contains(ob, []byte(leakscan.Redacted)) {
		t.Fatal("no redaction marker")
	}
	if h.Get("X-Echo") != secret {
		t.Fatal("Scan modified its input header")
	}
	if !strings.Contains(body.String(), secret) {
		t.Fatal("Scan modified its input body")
	}
	if _, nb, n := sc.Scan([][]byte{[]byte("short")}, nil, []byte("a short body")); n != 0 || string(nb) != "a short body" {
		t.Fatal("a short value counted as a secret")
	}
}

// A secret inside a longer base64 value is encoded differently at each byte offset; all three are found.
func TestScanBase64AtEveryOffset(t *testing.T) {
	secret := canary.GitHubPAT("offset")
	for k := range 6 {
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			prefix := strings.Repeat("p", k)
			wrapped := enc.EncodeToString([]byte(prefix + secret + "suffix-bytes"))
			_, out, n := leakscan.Scanner{}.Scan([][]byte{[]byte(secret)}, nil, []byte("v="+wrapped))
			if n == 0 || bytes.Contains(out, []byte(wrapped)) {
				t.Fatalf("offset %d: base64 not found (n=%d)", k, n)
			}
		}
	}
}

func TestScanTable(t *testing.T) {
	secret := canary.SlackBot("table")
	tests := []struct {
		name string
		body string
		want int
	}{
		{"none", `{"ok":true}`, 0},
		{"once", `{"token":"` + secret + `"}`, 1},
		{"twice", secret + " and " + secret, 2},
		{"json escaped slash", strings.ReplaceAll(mustJSON(secret+"/x"), "/", `\/`), 1},
		{"percent all", strings.ToLower(percentAll(secret)), 1},
		{"nil", "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var body []byte
			if tc.body != "" {
				body = []byte(tc.body)
			}
			_, out, n := leakscan.Scanner{}.Scan([][]byte{[]byte(secret)}, nil, body)
			if n < tc.want || (tc.want == 0 && n != 0) {
				t.Fatalf("n = %d, want %d", n, tc.want)
			}
			if canary.Contains(out) {
				t.Fatalf("canary left: %s", out)
			}
			if tc.body == "" && out != nil {
				t.Fatal("nil body became non-nil")
			}
		})
	}
}

func percentAll(s string) string {
	var sb strings.Builder
	for _, c := range []byte(s) {
		sb.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
	}
	return sb.String()
}

func TestFormsShape(t *testing.T) {
	if leakscan.Forms([]byte("1234567")) != nil {
		t.Fatal("a short secret has forms")
	}
	fs := leakscan.Forms([]byte(canary.New("forms")))
	seen := map[string]bool{}
	for _, f := range fs {
		if len(f) < leakscan.MinSecretLen || seen[string(f)] {
			t.Fatalf("bad form %q", f)
		}
		seen[string(f)] = true
	}
}

// FuzzScan: the scan never panics, and no raw secret survives it (for secrets that share no character with the
// marker, which could otherwise re-form one across a replacement).
func FuzzScan(f *testing.F) {
	f.Add([]byte("secret-value-1234"), []byte("x secret-value-1234 y"), "X-Key")
	f.Add([]byte(canary.GitHubPAT("fuzz")), []byte(base64.StdEncoding.EncodeToString([]byte(canary.GitHubPAT("fuzz")))), "")
	f.Fuzz(func(t *testing.T, secret, body []byte, hv string) {
		h := http.Header{"X-V": {hv}}
		oh, out, n := leakscan.Scanner{}.Scan([][]byte{secret}, h, body)
		if n < 0 {
			t.Fatal("negative count")
		}
		if len(secret) < leakscan.MinSecretLen || bytes.ContainsAny(secret, leakscan.Redacted) {
			return
		}
		if bytes.Contains(out, secret) {
			t.Fatalf("secret survived in the body")
		}
		for _, vs := range oh {
			for _, v := range vs {
				if strings.Contains(v, string(secret)) {
					t.Fatalf("secret survived in a header")
				}
			}
		}
	})
}

// TestScanBeyondMaxSecrets: more secrets than leakscan.MaxSecrets are all looked for; the last one is not dropped.
func TestScanBeyondMaxSecrets(t *testing.T) {
	var secrets [][]byte
	var body []byte
	for i := 0; i <= leakscan.MaxSecrets; i++ {
		s := []byte(fmt.Sprintf("secret-value-%04d", i))
		secrets = append(secrets, s)
		body = append(append(body, s...), ' ')
	}
	_, out, n := leakscan.Scanner{}.Scan(secrets, nil, body)
	last := secrets[leakscan.MaxSecrets]
	if n != leakscan.MaxSecrets+1 || bytes.Contains(out, last) {
		t.Errorf("%d replacements of %d; the last secret left: %v", n, leakscan.MaxSecrets+1, bytes.Contains(out, last))
	}
}

// A body cut inside a secret, in any form, loses the secret's start and keeps everything before it; a body that
// ends without one is unchanged.
func TestTrimPartial(t *testing.T) {
	secret := []byte("xoxb-1234567890-abcdefghijkl")
	head := []byte(`[{"id":"D1"},{"id":"D2","note":"`)
	for _, f := range leakscan.Forms(secret) {
		for k := 1; k < len(f); k++ {
			got := leakscan.TrimPartial([][]byte{secret}, append(append([]byte{}, head...), f[:k]...))
			if !bytes.Equal(got, head) {
				t.Fatalf("form %q cut at %d: got %q, want the body before the secret", f, k, got)
			}
		}
	}
	whole := append(append([]byte{}, head...), `x"}]`...)
	if got := leakscan.TrimPartial([][]byte{secret}, whole); !bytes.Equal(got, whole) {
		t.Errorf("a body without a secret's start became %q", got)
	}
	if got := leakscan.TrimPartial(nil, head); !bytes.Equal(got, head) {
		t.Errorf("no secrets: %q", got)
	}
}
