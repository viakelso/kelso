package slack

import "testing"

func TestWorkspaceURL(t *testing.T) {
	for in, want := range map[string]string{
		"https://kelso-test.slack.com/":         "https://kelso-test.slack.com/",
		"https://Acme.Enterprise.slack.com":     "https://acme.enterprise.slack.com/",
		"http://kelso-test.slack.com/":          "",
		"https://evil.example/":                 "",
		"https://slack.com.evil.example/":       "",
		"https://user@kelso-test.slack.com/":    "",
		"https://kelso-test.slack.com/x":        "",
		"https://kelso-test.slack.com/?q=1":     "",
		"https://kelso-test.slack.com:8443/":    "",
		"https://a.b.c.slack.com/":              "",
		"https://.slack.com/":                   "",
		"javascript:alert(1)//kelso.slack.com/": "",
		"":                                      "",
	} {
		if got := workspaceURL(in); got != want {
			t.Errorf("workspaceURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestMentions(t *testing.T) {
	for text, want := range map[string]bool{
		"<@U0KELSOUSR> look":           true,
		"hi <@U0KELSOUSR|alice>":       true,
		"alice, look":                  false,
		"<@U0KELSOUSRX> look":          false,
		"<@U0OUTSIDER> and U0KELSOUSR": false,
	} {
		if got := mentions(text, "U0KELSOUSR"); got != want {
			t.Errorf("mentions(%q) = %v", text, got)
		}
	}
}

func TestMatchLink(t *testing.T) {
	const ch, ts = "C0KELSOGEN", "1768469460.000200"
	cases := []struct{ raw, link, thread string }{
		{"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200", "https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200", ""},
		{"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200?thread_ts=1768469400.000100&cid=C0KELSOGEN",
			"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200?thread_ts=1768469400.000100&cid=C0KELSOGEN", "1768469400.000100"},
		{"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200?thread_ts=x&evil=1", "https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200", ""},
		{"https://kelso-test.slack.com/archives/C0OTHER00/p1768469460000200?thread_ts=1768469400.000100", "", ""},
		{"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000201", "", ""},
		{"https://evil.example/archives/C0KELSOGEN/p1768469460000200", "", ""},
		{"http://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200", "", ""},
		{"", "", ""},
		// A Slack host that isn't a workspace's, a cid naming another conversation, a thread_ts after the reply's own
		// ts.
		{"https://slack.com/archives/C0KELSOGEN/p1768469460000200", "", ""},
		{"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200?thread_ts=1768469400.000100&cid=C0OTHER00", "", ""},
		{"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200?thread_ts=1768469460.000201&cid=C0KELSOGEN", "", ""},
		{"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200?thread_ts=1768469460.000200&cid=C0KELSOGEN",
			"https://kelso-test.slack.com/archives/C0KELSOGEN/p1768469460000200?thread_ts=1768469460.000200&cid=C0KELSOGEN", "1768469460.000200"},
	}
	for _, c := range cases {
		if link, thread := matchLink(c.raw, ch, ts); link != c.link || thread != c.thread {
			t.Errorf("matchLink(%q) = %q, %q", c.raw, link, thread)
		}
	}
	for _, c := range []struct {
		a, b string
		ok   bool
	}{{"1768469400.000100", "1768469460.000200", true}, {"1768469460.000200", "1768469460.000200", true},
		{"1768469460.000201", "1768469460.000200", false}, {"999999999.000000", "1768469460.000200", true},
		{"1768469460.000200", "999999999.999999", false}} {
		if got := tsNotAfter(c.a, c.b); got != c.ok {
			t.Errorf("tsNotAfter(%s, %s) = %v", c.a, c.b, got)
		}
	}
}
