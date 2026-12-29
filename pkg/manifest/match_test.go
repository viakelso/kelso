package manifest

import "testing"

func TestMatchTemplate(t *testing.T) {
	tpl := "/api/v4/teams/{team}/posts/search"
	for _, p := range []string{"/api/v4/teams/abc123/posts/search", "/api/v4/teams/a%20b/posts/search", "/api/v4/teams/.github/posts/search"} {
		if !MatchTemplate(tpl, p) {
			t.Errorf("%s: no match", p)
		}
	}
	for _, p := range []string{
		"/api/v4/teams/a/b/posts/search", "/api/v4/teams//posts/search", "/api/v4/teams/../posts/search",
		"/api/v4/teams/%2E%2E/posts/search", "/api/v4/teams/a%2Fb/posts/search", "/api/v4/teams/a;x/posts/search",
		"/API/v4/teams/abc/posts/search", "/api/v4/teams/abc/posts", "/api/v4/teams/a,b/posts/search",
	} {
		if MatchTemplate(tpl, p) {
			t.Errorf("%s: matched", p)
		}
	}
	if MatchTemplate("no/leading/slash", "/no/leading/slash") {
		t.Error("invalid template matched")
	}
}

func TestFenceHolds(t *testing.T) {
	fence := []string{"https://api.github.com/repos/", "https://github.com/login/oauth/access_token"}
	for _, u := range []string{
		"https://api.github.com/repos/acme/x?per_page=1", "https://API.github.com:443/repos/acme/.github",
		"https://github.com/login/oauth/access_token",
	} {
		if !FenceHolds(fence, u) {
			t.Errorf("%s: outside", u)
		}
	}
	for _, u := range []string{
		"https://api.github.com/reposx", "https://api.github.com/repos", "https://api.github.com/repos/../user",
		"https://github.com/login/oauth/access_token/x", "http://api.github.com/repos/a", "https://api.github.com:8443/repos/a",
		"https://evil.example/repos/a", "https://u@api.github.com/repos/a",
	} {
		if FenceHolds(fence, u) {
			t.Errorf("%s: inside", u)
		}
	}
	if FenceHolds([]string{"https://{config.host}/"}, "https://h.example/x") {
		t.Error("an unresolved template holds nothing")
	}
}
