package netguard

import (
	"errors"
	"net/url"
	"strings"
	"testing"
)

func TestParseURLAccepts(t *testing.T) {
	cases := []struct {
		in   string
		want Target
		norm string
	}{
		{"https://api.github.com/user", Target{Host: "api.github.com", Path: "/user"}, ""},
		{"https://API.GitHub.com:443/repos/a/b?per_page=10&page=2", Target{Host: "api.github.com", Path: "/repos/a/b", RawQuery: "per_page=10&page=2"}, "https://api.github.com/repos/a/b?per_page=10&page=2"},
		{"https://jira.internal:8443/rest/", Target{Host: "jira.internal", Port: 8443, Path: "/rest/"}, ""},
		{"https://127.0.0.1:9/x", Target{Host: "127.0.0.1", Port: 9, Path: "/x"}, ""},
		{"https://[2001:db8::1]/x", Target{Host: "2001:db8::1", Path: "/x"}, ""},
		{"https://[2001:DB8::1]:8443/x", Target{Host: "2001:db8::1", Port: 8443, Path: "/x"}, "https://[2001:db8::1]:8443/x"},
		{"https://h.example/", Target{Host: "h.example", Path: "/"}, ""},
		{"https://h.example/a%20b/%C3%A9/x:y@z", Target{Host: "h.example", Path: "/a%20b/%C3%A9/x:y@z"}, ""},
		{"https://h.example/q?a=1;b=2&c=/x?y", Target{Host: "h.example", Path: "/q", RawQuery: "a=1;b=2&c=/x?y"}, ""},
	}
	for _, c := range cases {
		got, err := ParseURL(c.in)
		if err != nil {
			t.Errorf("ParseURL(%q): %v", c.in, err)
			continue
		}
		if got != c.want {
			t.Errorf("ParseURL(%q) = %+v, want %+v", c.in, got, c.want)
		}
		norm := c.norm
		if norm == "" {
			norm = c.in
		}
		if got.String() != norm {
			t.Errorf("String(%q) = %q, want %q", c.in, got.String(), norm)
		}
	}
}

func TestParseURLRefuses(t *testing.T) {
	for _, in := range []string{
		"", "http://h.example/", "HTTPS://h.example/", "file:///etc/passwd", "https:/h.example/", "//h.example/x",
		"https://h.example", "https://h.example?x=1", "https://user@h.example/", "https://u:p@h.example/",
		"https://h.example/#frag", "https://h.example/a#b", "https://h.example\\@evil.example/",
		"https://h.example/a b", "https://h.example/a\tb", "https://h.example/é", "https://h.example/x?",
		"https://h.example:/x", "https://h.example:0/x", "https://h.example:65536/x", "https://h.example:0443/x",
		"https://h.example:x/x", "https://[::1/x", "https://[fe80::1%25eth0]/x", "https://[::ffff:1.2.3.4]x/",
		"https://[2001:db8:0::1]/x", "https://h.example./x", "https://-h.example/x", "https://h_x.example/x",
		"https://127.1/x", "https://0x7f.1/x", "https://2130706433/x", "https://127.000.000.001/x",
		"https://h.example/a/../b", "https://h.example/a/%2e%2e/b", "https://h.example/a%2Fb",
		"https://h.example/a%5Cb", "https://h.example/a;x=1", "https://h.example//evil.example/x",
		"https://h.example/%70ulls", "https://h.example/%zz", "https://h.example/%e0%a4%a", "https://h.example/a?b=%z",
		"https://h.example/" + strings.Repeat("a", MaxURLLen),
	} {
		if _, err := ParseURL(in); !errors.Is(err, ErrInvalidURL) {
			t.Errorf("ParseURL(%q): err = %v, want ErrInvalidURL", in, err)
		}
	}
}

func TestParseURLErrorsHideQuery(t *testing.T) {
	_, err := ParseURL("https://h.example/x?access_token=KELSOCANARY%zz")
	if err == nil || strings.Contains(err.Error(), "KELSOCANARY") {
		t.Fatalf("error must not echo the query: %v", err)
	}
	tg, _ := ParseURL("https://h.example/x?access_token=KELSOCANARY")
	if strings.Contains(tg.Redacted(), "KELSOCANARY") {
		t.Fatal("Redacted leaks the query")
	}
}

// CheckPath refuses what the transport and the fence refuse in a path, path parameters and dot-led segments included.
func TestCheckPath(t *testing.T) {
	for _, p := range []string{
		"/rest/../admin", "/rest/%2e%2e/admin", "/rest/a%2Fb", "//evil.example/x",
		"/rest/api/3/issue/..;/..;/secure/Dashboard.jspa", "/rest/api/3/%2e%2e;/x", "/rest/api/3/.;/myself",
		"/rest/api/3/issue/ABC-1;jsessionid=1", "/rest/api/3/a\\b",
		"/api/v4/teams/%E0%A4%A/posts/search", "/api/v4/teams//posts/search", "rest/api/3/x", "",
		"/a%00b", "/a%7Fb", "/a%2eb", "/%67raphql", "/a%41", "/a%7e", "/a%2d", "/a%5f", "/a%3B",
		"/a%C3", "/a?b", "/a#b",
		// One spelling per segment, the url.PathEscape one. No escapes of literal bytes, no lower-case hex, no
		// literal bytes PathEscape escapes, no escape that survives one decoding.
		"/%252e%252e/x", "/a%252F", "/a%2541", "/x%c3%a9", "/x%C3%a9", "/a%2a", "/a%24", "/a%26", "/a%2B", "/a%3D",
		"/a%3A", "/a%40", "/a!", "/a,b", "/a'b", "/a(b)", "/a*",
		// Dot segments in any spelling. A dot can't be escaped at all.
		"/.", "/..", "/a/./b", "/a/../b", "/%2E", "/%2E%2E/x", "/.%2E/x", "/%2E./x", "/a/%2Egithub",
	} {
		if err := CheckPath(p); err == nil {
			t.Errorf("CheckPath(%q) accepted", p)
		}
	}
	for _, p := range []string{"/rest/api/3/issue/CAM-1", "/", "/repos/", "/a%20b", "/x:y@z", "/a%3Fb", "/a%C3%A9",
		"/a%21$&%27%28%29%2A+%2C=", "/a%25", "/50%25off",
		// Segments that merely start with a dot are resources (GitHub's ".github").
		"/repos/acme/.github", "/repos/acme/.github/contents/x", "/.well-known/x", "/...", "/a/.x."} {
		if err := CheckPath(p); err != nil {
			t.Errorf("CheckPath(%q): %v", p, err)
		}
	}
}

func TestPathWithin(t *testing.T) {
	cases := []struct {
		entry, path string
		want        bool
	}{
		{"/repos/", "/repos/acme", true},
		{"/repos/", "/repos/", true},
		{"/repos/", "/repos", false},
		{"/repos/", "/reposX", false},
		{"/repos", "/repos", true},
		{"/repos", "/repos/acme", false},
		{"/repos", "/reposX", false},
		{"/login/oauth/access_token", "/login/oauth/access_token", true},
		{"/login/oauth/access_token", "/login/oauth/access_token/", false},
		{"/login/oauth/access_token", "/login/oauth/access_token/revoke", false},
		{"/", "/anything/at/all", true},
	}
	for _, c := range cases {
		if got := PathWithin(c.entry, c.path); got != c.want {
			t.Errorf("PathWithin(%q, %q) = %v, want %v", c.entry, c.path, got, c.want)
		}
	}
}

func FuzzParseURL(f *testing.F) {
	for _, s := range []string{
		"https://api.github.com/repos/a/b?x=1", "https://[::1]:8443/x", "https://h.example/a/%2e%2e/b",
		"https://u@h/x", "https://H.EXAMPLE:443/a%C3%A9?q", "https://h.example/a;b",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		tg, err := ParseURL(s)
		if err != nil {
			return
		}
		again, err := ParseURL(tg.String())
		if err != nil || again != tg {
			t.Fatalf("not idempotent: %q -> %q -> %+v, %v", s, tg.String(), again, err)
		}
		if CheckPath(tg.Path) != nil {
			t.Fatalf("accepted path fails CheckPath: %q", tg.Path)
		}
		if _, err := CheckHost(tg.Host); err != nil {
			t.Fatalf("accepted host fails CheckHost: %q", tg.Host)
		}
		for _, seg := range strings.Split(tg.Path, "/") {
			if seg == "." || seg == ".." || strings.ContainsAny(seg, ";\\") {
				t.Fatalf("dangerous segment accepted: %q", tg.Path)
			}
		}
		if tg.Port == DefaultPort {
			t.Fatal("default port stored")
		}
		// One spelling: every segment is url.PathEscape of its decoded value, and never a dot segment.
		for _, seg := range strings.Split(tg.Path, "/") {
			dec, err := url.PathUnescape(seg)
			if err != nil || url.PathEscape(dec) != seg || dec == "." || dec == ".." {
				t.Fatalf("non-canonical segment %q accepted in %q", seg, tg.Path)
			}
		}
	})
}

func FuzzCheckPath(f *testing.F) {
	for _, s := range []string{"/a/b", "/a/%2e%2e", "/a;b", "/a%2fb", "/%C3%A9", "/a/"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if CheckPath(p) != nil {
			return
		}
		lower := strings.ToLower(p)
		for _, bad := range []string{"//", "%2f", "%5c", "%2e", "%00", ";", "\\", "/./", "/../"} {
			if strings.Contains(lower, bad) {
				t.Fatalf("accepted %q containing %q", p, bad)
			}
		}
		if !strings.HasPrefix(p, "/") {
			t.Fatalf("accepted relative %q", p)
		}
	})
}
