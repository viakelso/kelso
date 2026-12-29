package conformance

import (
	"strings"
	"testing"

	"viakelso.com/kelso/pkg/manifest"
)

// The conformance kit restates the broker's matchers (InFence, MatchTemplate); these differential tests hold the
// restatements equal to the broker's own (manifest.FenceHolds, manifest.MatchTemplate).

var diffTemplates = []string{
	"/repos/{owner}/{repo}",
	"/repos/{owner}/{repo}/issues/{number}",
	"/user",
	"/api/v4/teams/{team_id}/posts/search",
	"/a/",
	"/{x}",
}

var diffPaths = []string{
	"/repos/o/r", "/repos/.github/r", "/repos/a%20b/r", "/repos/../r", "/repos/%2e%2e/r", "/repos/%2E/r",
	"/repos/a%2Fb/r", "/repos/a;b/r", "/repos/%61/r", "/repos/a%2fb/r", "/repos//r", "/repos/o/r/", "/user",
	"/User", "/user/", "/a/", "/a", "/x", "/%252e", "/%E2%80%AE", "/%C3%BC", "/%FF", "/a%00", "/~a", "/a!b",
	"/a%21b", "/a+b", "/a%2Bb", "/a:b@c", "/repos/o/r/issues/1", "/api/v4/teams/t/posts/search", "",
}

func FuzzMatchTemplateDifferential(f *testing.F) {
	for i, p := range diffPaths {
		f.Add(uint8(i), p)
	}
	f.Fuzz(func(t *testing.T, which uint8, path string) {
		tpl := diffTemplates[int(which)%len(diffTemplates)]
		if got, want := MatchTemplate(tpl, path), manifest.MatchTemplate(tpl, path); got != want {
			t.Fatalf("MatchTemplate(%q, %q) = %v, broker %v", tpl, path, got, want)
		}
	})
}

func TestMatchTemplateDifferential(t *testing.T) {
	yes := 0
	for _, tpl := range diffTemplates {
		for _, p := range diffPaths {
			got, want := MatchTemplate(tpl, p), manifest.MatchTemplate(tpl, p)
			if got {
				yes++
			}
			if got != want {
				t.Errorf("MatchTemplate(%q, %q) = %v, broker %v", tpl, p, got, want)
			}
		}
	}
	if yes < 5 {
		t.Fatalf("only %d seeds accepted: the table no longer tests acceptance", yes)
	}
}

var diffFences = [][]string{
	{"https://api.github.com/"},
	{"https://gmail.googleapis.com/gmail/v1/", "https://openidconnect.googleapis.com/v1/userinfo"},
	{"https://github.com/login/oauth/access_token"},
	{"https://api.example:8443/v2/"},
	{"https://[2001:db8::1]/api/"},
}

var diffURLs = []string{
	"https://api.github.com/repos/o/r", "https://API.GitHub.com/repos/o/r", "https://api.github.com:443/x",
	"https://api.github.com:0443/x", "https://api.github.com:444/x", "https://api.github.com", "https://api.github.com/",
	"https://api.github.com/?", "https://api.github.com/?a=1&b=%20", "https://api.github.com/?a=<", "http://api.github.com/x",
	"HTTPS://api.github.com/x", "https://user@api.github.com/x", "https://api.github.com/x#f", "https://api.github.com/a\\b",
	"https://api.github.com/../x", "https://api.github.com/%2e%2e/x", "https://api.github.com/.github",
	"https://api.github.com.evil/x", "https://evil/api.github.com/x", "https://gmail.googleapis.com/gmail/v1/users/me",
	"https://gmail.googleapis.com/gmail/v1", "https://gmail.googleapis.com/gmail/v10/x",
	"https://openidconnect.googleapis.com/v1/userinfo", "https://openidconnect.googleapis.com/v1/userinfo/x",
	"https://openidconnect.googleapis.com/v1/userinfo?x=1", "https://github.com/login/oauth/access_token",
	"https://api.example:8443/v2/x", "https://api.example/v2/x", "https://[2001:db8::1]/api/x",
	"https://[2001:DB8::1]/api/x", "https://[2001:db8:0::1]/api/x", "https://api.github.com/a%2Fb",
	"https://api.github.com/a b", "https://api.github.com/ü", "https://api.github.com/%61",
}

func FuzzInFenceDifferential(f *testing.F) {
	for i, u := range diffURLs {
		f.Add(uint8(i), u)
	}
	f.Fuzz(func(t *testing.T, which uint8, raw string) {
		fence := diffFences[int(which)%len(diffFences)]
		if got, want := InFence(fence, raw), manifest.FenceHolds(fence, raw); got != want {
			t.Fatalf("InFence(%v, %q) = %v, broker %v", fence, raw, got, want)
		}
		// Every URL the broker accepts under some entry, with its host's case changed, is still held the same way.
		if up := strings.Replace(raw, "https://a", "https://A", 1); up != raw {
			if got, want := InFence(fence, up), manifest.FenceHolds(fence, up); got != want {
				t.Fatalf("InFence(%v, %q) = %v, broker %v", fence, up, got, want)
			}
		}
	})
}

func TestInFenceDifferential(t *testing.T) {
	yes := 0
	for _, fence := range diffFences {
		for _, u := range diffURLs {
			got, want := InFence(fence, u), manifest.FenceHolds(fence, u)
			if got {
				yes++
			}
			if got != want {
				t.Errorf("InFence(%v, %q) = %v, broker %v", fence, u, got, want)
			}
		}
	}
	if yes < 5 {
		t.Fatalf("only %d seeds accepted: the table no longer tests acceptance", yes)
	}
}
