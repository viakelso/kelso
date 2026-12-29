package netguard_test

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/netguard"
)

func TestParseSignedURL(t *testing.T) {
	ok := []struct{ in, canon string }{
		{"https://b.s3.example/k/a%2Bb.pdf?X-Amz-Signature=x", "/k/a+b.pdf"},
		{"https://b.s3.example/k/a%3Db%24c%26d%3Ae%40f", "/k/a=b$c&d:e@f"},
		{"https://b.s3.example/k/a%2bb", "/k/a+b"},                           // lower-case hex
		{"https://b.s3.example/k/caf%C3%A9%20x.png", "/k/caf%C3%A9%20x.png"}, // already canonical
		{"https://b.s3.example/k/a+b", "/k/a+b"},
		{"https://b.s3.example/k/%2Egithub", "/k/.github"}, // a segment that only starts with a dot
		{"https://b.s3.example/k/", "/k/"},
	}
	for _, c := range ok {
		got, err := netguard.ParseSignedURL(c.in)
		if err != nil {
			t.Errorf("%s: %v", c.in, err)
			continue
		}
		if got.Path != c.canon || netguard.CheckPath(got.Path) != nil {
			t.Errorf("%s: canonical %q, want %q", c.in, got.Path, c.canon)
		}
		if got.SendURL() != c.in {
			t.Errorf("%s: sent %q, not the input byte-exact", c.in, got.SendURL())
		}
		if plain, err := netguard.ParseURL(c.in); err == nil && plain != got {
			t.Errorf("%s: %+v, ParseURL gives %+v", c.in, got, plain)
		}
	}
	bad := []string{
		"https://b.s3.example/k/%2E%2E/admin", "https://b.s3.example/k/%2e/x", "https://b.s3.example/k/../x",
		"https://b.s3.example/k/a%2Fb", "https://b.s3.example/k/a%2fb", "https://b.s3.example/k/a%5Cb",
		"https://b.s3.example/k/a%3Bb", "https://b.s3.example/k/a%00b", "https://b.s3.example/k/a%0Ab",
		"https://b.s3.example/k/a%252Eb", "https://b.s3.example/k/a%2", "https://b.s3.example/k/a%zz",
		"https://b.s3.example/k//x", "https://b.s3.example/k/a;b", "https://b.s3.example/k/%FF",
		"http://b.s3.example/k/a", "https://u@b.s3.example/k/a", "https://b.s3.example/k/a\\b",
		"https://b.s3.example/k/a b", "https://b.s3.example?x=1",
		"https://b.s3.example/k/" + strings.Repeat("%61", netguard.MaxURLLen/3), // shrinks, but the input is too long
	}
	for _, in := range bad {
		if _, err := netguard.ParseSignedURL(in); err == nil {
			t.Errorf("%s accepted", in)
		} else if !errors.Is(err, netguard.ErrInvalidURL) && !errors.Is(err, netguard.ErrInvalidPath) {
			t.Errorf("%s: %v", in, err)
		}
	}
}

// segments decodes an escaped path segment by segment.
func segments(t *testing.T, p string) []string {
	t.Helper()
	parts := strings.Split(p, "/")
	for i, seg := range parts {
		d, err := url.PathUnescape(seg)
		if err != nil {
			t.Fatalf("%q: %v", p, err)
		}
		parts[i] = d
	}
	return parts
}

func FuzzParseSignedURL(f *testing.F) {
	f.Add("https://b.s3.example/k/a%2Bb?sig=1")
	f.Add("https://b.s3.example/k/a%3db%40c")
	f.Add("https://b.s3.example/k/%2E%2E/x")
	f.Add("https://b.s3.example:8443/k/caf%c3%a9")
	f.Fuzz(func(t *testing.T, s string) {
		got, err := netguard.ParseSignedURL(s)
		if err != nil {
			return
		}
		if len(s) > netguard.MaxURLLen {
			t.Fatal("input longer than MaxURLLen accepted")
		}
		// The Target keeps its invariant: Path is canonical, ParseURL takes it back.
		if netguard.CheckPath(got.Path) != nil {
			t.Fatalf("canonical path %q fails CheckPath", got.Path)
		}
		back, err := netguard.ParseURL(got.String())
		if err != nil {
			t.Fatalf("canonical %q does not parse: %v", got.String(), err)
		}
		canon := got
		canon.SendPath = ""
		if back != canon {
			t.Fatalf("ParseURL(String()) = %+v, want %+v", back, canon)
		}
		sendPath := got.Path
		if got.SendPath != "" {
			sendPath = got.SendPath
			if got.SendPath == got.Path {
				t.Fatal("SendPath set to the canonical path")
			}
		}
		// What is matched and what is sent are the same segments.
		if a, b := segments(t, got.Path), segments(t, sendPath); !slices.Equal(a, b) {
			t.Fatalf("canonical %q and sent %q decode differently", got.Path, sendPath)
		}
		// The request line carries the sent path byte-exact.
		req, err := http.NewRequest(http.MethodGet, got.SendURL(), nil)
		if err != nil {
			t.Fatalf("%q: %v", got.SendURL(), err)
		}
		want := sendPath
		if got.RawQuery != "" {
			want += "?" + got.RawQuery
		}
		if req.URL.RequestURI() != want {
			t.Fatalf("request URI %q, want %q", req.URL.RequestURI(), want)
		}
		// Step 7 hashes NormalizeURL of the request URL, which keeps the spelling sent.
		if n, err := grant.NormalizeURL(got.SendURL()); err != nil || n != got.SendURL() {
			t.Fatalf("NormalizeURL(%q) = %q, %v", got.SendURL(), n, err)
		}
	})
}
