package canary

import (
	"strings"
	"testing"
)

func TestShapes(t *testing.T) {
	for _, c := range []struct {
		v, prefix string
		n         int
	}{
		{GitHubPAT("a"), "ghp_", 40},
		{GitHubOAuth("a"), "gho_", 40},
		{SlackBot("a"), "xoxb-", 0},
		{SlackUser("a"), "xoxp-", 0},
		{GoogleAccess("a"), "ya29.", 0},
		{New("x"), Marker, 0},
		{Refresh("x"), "rt_", 0},
		{ClientSecret("x"), "cs_", 0},
		{TelegramBot("x"), "4242424242:", 0},
		{JWT("x", "at+jwt", "https://gw.example"), "eyJ", 0},
	} {
		if !strings.HasPrefix(c.v, c.prefix) || !strings.Contains(c.v, Marker) {
			t.Errorf("%q: want prefix %q and marker", c.v, c.prefix)
		}
		if c.n != 0 && len(c.v) != c.n {
			t.Errorf("%q: len %d, want %d", c.v, len(c.v), c.n)
		}
	}
	if a1, a2, b := GitHubPAT("a"), GitHubPAT("a"), GitHubPAT("b"); a1 != a2 || a1 == b {
		t.Error("canaries must be deterministic and distinct per name")
	}
}

func TestFind(t *testing.T) {
	tok := SlackBot("bot")
	got := Find(`{"auth":"Bearer ` + tok + `","x":1} and ` + New("y") + ".")
	if len(got) != 2 || got[0] != tok || got[1] != New("y") {
		t.Fatalf("Find = %q", got)
	}
	if Find("nothing here") != nil || Contains([]byte("clean")) {
		t.Fatal("false positive")
	}
}
