package files_test

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/files"
)

func TestBudget(t *testing.T) {
	b := files.NewBudget(100)
	rel, err := b.Reserve("wsp_1", 60)
	if err != nil {
		t.Fatal(err)
	}
	// Doesn't fit now: rate_limited with a retry.
	_, err = b.Reserve("wsp_1", 50)
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.RateLimited || ke.RetryAfter != files.BudgetRetryAfter {
		t.Fatalf("over the budget now: %v", err)
	}
	// Never fits: file_too_large.
	if _, err := b.Reserve("wsp_1", 101); kelso.CodeOf(err) != problem.FileTooLarge {
		t.Fatalf("over the whole budget: %v", err)
	}
	rel()
	rel() // idempotent
	if b.Used() != 0 {
		t.Fatalf("used %d after release", b.Used())
	}
	if _, err := b.Reserve("wsp_1", 100); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Reserve("wsp_1", -1); err == nil {
		t.Fatal("negative reservation accepted")
	}
}

// Clients of one workspace that never take their files don't stop another workspace's: alone a workspace has the whole
// budget, and once it is spent each has its part.
func TestBudgetHasFairParts(t *testing.T) {
	const file = 10
	b := files.NewBudget(10 * file)
	for i := range 10 {
		if _, err := b.Reserve("wsp_a", file); err != nil {
			t.Fatalf("file %d of a workspace alone: %v", i, err)
		}
	}
	refused := func(wsp core.WorkspaceID) {
		t.Helper()
		if _, err := b.Reserve(wsp, file); kelso.CodeOf(err) != problem.RateLimited {
			t.Fatalf("%s is over its part: %v", wsp, err)
		}
	}
	refused("wsp_a")
	var give []func()
	for i := range 5 {
		rel, err := b.Reserve("wsp_b", file)
		if err != nil {
			t.Fatalf("file %d of the second workspace: %v", i, err)
		}
		give = append(give, rel)
	}
	refused("wsp_b")
	// A file larger than a part still gets through for a workspace that holds nothing, one at a time.
	rel, err := b.Reserve("wsp_c", 9*file)
	if err != nil {
		t.Fatalf("the first file of a third workspace: %v", err)
	}
	refused("wsp_c")
	rel()
	for _, g := range give {
		g()
	}
	refused("wsp_a")
	if b.Used() != 10*file {
		t.Fatalf("%d bytes held", b.Used())
	}
}

func TestBudgetConcurrent(t *testing.T) {
	b := files.NewBudget(1000)
	var wg sync.WaitGroup
	for range 50 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				if rel, err := b.Reserve("wsp_1", 30); err == nil {
					if u := b.Used(); u > 1000 {
						t.Errorf("used %d over the limit", u)
					}
					rel()
				}
			}
		}()
	}
	wg.Wait()
	if b.Used() != 0 {
		t.Fatalf("used %d", b.Used())
	}
}

func TestSetHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Content-Length", "42")
	files.SetHeaders(h, "application/octet-stream", "report.html", 42, "fh_x")
	want := map[string]string{
		"Content-Type":            "application/octet-stream",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'",
		"Cache-Control":           "no-store",
		"Trailer":                 files.HeaderReprDigest,
		files.HeaderFileSize:      "42",
	}
	for k, v := range want {
		if got := h.Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	if cd := h.Get("Content-Disposition"); !strings.HasPrefix(cd, "attachment") || !strings.Contains(cd, "report.html") {
		t.Errorf("Content-Disposition %q", cd)
	}
	if h.Get("Content-Length") != "" {
		t.Error("Content-Length kept beside the Repr-Digest trailer")
	}
	files.SetHeaders(h, "text/plain", "a", -1, "fh_x")
	if h.Get(files.HeaderFileSize) != "" {
		t.Error("a file size for an unknown size")
	}
}

func TestReprDigestRoundTrip(t *testing.T) {
	sum := sha256.Sum256([]byte("hello"))
	v := files.ReprDigest(sum)
	if !strings.HasPrefix(v, "sha-256=:") || !strings.HasSuffix(v, ":") {
		t.Fatalf("Repr-Digest %q", v)
	}
	got, err := files.ParseReprDigest(v)
	if err != nil || got != sum {
		t.Fatalf("parse: %v", err)
	}
	for _, bad := range []string{"", "sha-256=abc", "md5=:AAAA:", "sha-256=:AAAA:", "sha-256=:!!:"} {
		if _, err := files.ParseReprDigest(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSanitizeName(t *testing.T) {
	cases := []struct{ in, want string }{
		{"report.pdf", "report.pdf"},
		{"../../etc/passwd", "passwd"},
		{`C:\Users\x\evil.exe`, "evil.exe"},
		{"a\u202egnp.exe", "agnp.exe"},
		{"con.txt", "_con.txt"},
		{"LPT1", "_LPT1"},
		{"  .hidden. ", "hidden"},
		{`a:b*c?.txt`, "a_b_c_.txt"},
		{"", "download-fh_1"},
		{"...", "download-fh_1"},
		{"line\nbreak.txt", "linebreak.txt"},
		{"a\r\nSet-Cookie: x.txt", "aSet-Cookie_ x.txt"},
		{"tab\there\u0085.txt", "tabhere.txt"},
		{"\u2066evil\u2069\u200e.txt", "evil.txt"},
		{"x\u2028y\u2029z.txt", "xyz.txt"},
	}
	for _, c := range cases {
		if got := files.SanitizeName(c.in, "fh_1"); got != c.want {
			t.Errorf("SanitizeName(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	long := strings.Repeat("é", 300) + ".pdf"
	got := files.SanitizeName(long, "fh_1")
	if len(got) > 255 || !strings.HasSuffix(got, ".pdf") || !utf8.ValidString(got) {
		t.Errorf("long name: %d bytes %q", len(got), got[len(got)-8:])
	}
}

func FuzzSanitizeName(f *testing.F) {
	for _, s := range []string{"a.txt", "../x", "con", "\x00\x01", strings.Repeat("ü", 200)} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got := files.SanitizeName(s, "fh_1")
		if got == "" || len(got) > 255 || strings.ContainsAny(got, "/\\\x00\r\n\"*:<>?|") {
			t.Fatalf("SanitizeName(%q) = %q", s, got)
		}
		for _, r := range got {
			if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
				t.Fatalf("SanitizeName(%q) = %q: keeps %U", s, got, r)
			}
		}
		if strings.HasPrefix(got, ".") || strings.HasSuffix(got, ".") || strings.HasSuffix(got, " ") {
			t.Fatalf("SanitizeName(%q) = %q: leading or trailing dot or space", s, got)
		}
		cd := files.ContentDisposition(got)
		if strings.ContainsAny(cd, "\r\n") {
			t.Fatalf("Content-Disposition %q", cd)
		}
	})
}

const canary = "https://files.example.test/f/abc?X-Amz-Signature=CANARYSIGNATURE123&X-Amz-Credential=AKIACANARY"

func TestScrub(t *testing.T) {
	cases := []struct{ in, want string }{
		{"get " + canary + " failed", "get https://files.example.test" + files.Redacted + " failed"},
		{"see https://api.example.test/v1/items", "see https://api.example.test/v1/items"},
		{"https://user:pw@h.example.test/x", "https://h.example.test" + files.Redacted},
		{"https://cdn.example.test/secret/path", "https://cdn.example.test" + files.Redacted},
		{"no url here", "no url here"},
		{"HTTPS://Files.Example.Test/a?b=c", "https://files.example.test" + files.Redacted},
	}
	hosts := map[string]bool{"cdn.example.test": true}
	for _, c := range cases {
		if got := files.Scrub(c.in, hosts); got != c.want {
			t.Errorf("Scrub(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

type stringer struct{ s string }

func (s stringer) String() string { return s.s }

func TestHandlerKeepsSecretsOutOfLogs(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(files.Handler(slog.NewJSONHandler(&buf, nil), "cdn.example.test"))
	log = log.With("url", canary)
	log.Info("fetch "+canary, "err", errors.New("Get "+canary+": EOF"), "s", stringer{canary},
		slog.Group("g", "u", canary, "b", []byte(canary)), "plain", "https://cdn.example.test/p")
	log.WithGroup("x").Warn("w", "u", canary)
	out := buf.String()
	for _, secret := range []string{"CANARYSIGNATURE123", "AKIACANARY", "/f/abc", "/p\""} {
		if strings.Contains(out, secret) {
			t.Fatalf("log carries %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "files.example.test") {
		t.Fatalf("the host should remain:\n%s", out)
	}
}

func FuzzScrub(f *testing.F) {
	f.Add("x " + canary)
	f.Add("https://a.test/?q")
	f.Add("http://[::1]:80/a?b")
	f.Fuzz(func(t *testing.T, s string) {
		got := files.Scrub(s, nil)
		// No URL with a query survives.
		if m := regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]*\?`).FindString(got); m != "" {
			t.Fatalf("Scrub(%q) = %q keeps %q", s, got, m)
		}
	})
}
