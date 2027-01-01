package slack

import (
	"net/http"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// What a link says is taken apart as Slack's own links write it. An item that can't be read from it is never guessed, and a
// link whose parts name two conversations or a thread that begins after its reply is refused.
func TestParseLink(t *testing.T) {
	const (
		base   = "https://Kelso-Test.slack.com/archives/C0KELSOGEN"
		client = "https://app.slack.com/client/T0KELSO01/C0KELSOGEN"
		msg    = "/p1768469460000200"
		ts, th = "1768469460.000200", "1768469400.000100"
	)
	for link, want := range map[string]linkTarget{
		base:                             {kind: linkChannel},
		base + "/":                       {kind: linkChannel},
		base + "?thread_ts=" + th + "#x": {kind: linkChannel},
		base + msg:                       {kind: linkMessage, ts: ts},
		base + msg + "?thread_ts=" + th + "&cid=C0KELSOGEN": {kind: linkReply, ts: ts, threadTS: th},
		base + msg + "?thread_ts=" + ts + "&cid=C0KELSOGEN": {kind: linkMessage, ts: ts, threadTS: ts},
		base + "/p1":                  {kind: linkOther},
		base + "/p000000":             {kind: linkOther},
		base + "/p0768469460000200":   {kind: linkOther},
		base + "/x1768469460000200":   {kind: linkOther},
		base + "/p%31768469460000200": {kind: linkOther},

		" <" + base + msg + "#:~:text=plan>\n": {kind: linkMessage, ts: ts},

		client:                                                     {kind: linkChannel},
		client + msg:                                               {kind: linkMessage, ts: ts},
		client + "/thread/C0KELSOGEN-" + th:                        {kind: linkMessage, ts: th},
		client + "/thread/C0KELSOGEN":                              {kind: linkOther},
		client + "/user_profile/U0KELSOUSR":                        {kind: linkOther},
		client + "/thread/C0KELSOFIN-" + th:                        {kind: linkMessage, ts: th, unfit: linkContradicts},
		base + msg + "?thread_ts=" + th + "&cid=C0KELSOFIN":        {kind: linkReply, ts: ts, threadTS: th, unfit: linkContradicts},
		base + msg + "?thread_ts=1768469460.000201&cid=C0KELSOGEN": {kind: linkReply, ts: ts, threadTS: "1768469460.000201", unfit: linkContradicts},
		base + msg + "?thread_ts=x":                                {kind: linkReply, ts: ts, threadTS: "x", unfit: linkContradicts},
	} {
		want.channel = "C0KELSOGEN"
		if link[:len("https://app")] == "https://app" {
			want.team = "T0KELSO01"
		} else {
			want.url = "https://kelso-test.slack.com/"
		}
		if got := parseLink(link); got != want {
			t.Errorf("%s: %+v, want %+v", link, got, want)
		}
	}
}

// A browser opens something else for these than what their text says, so they are refused, and the rules are asked about the
// conversation that the text names.
func TestLinksWhosePathMoves(t *testing.T) {
	for _, link := range []string{
		"https://kelso-test.slack.com/archives/C0KELSOGEN/../C0KELSOFIN", "https://kelso-test.slack.com/archives/C0KELSOGEN/%2E%2e/C0KELSOFIN",
		"https://kelso-test.slack.com/archives/C0KELSOGEN//p1768469460000200", `https://kelso-test.slack.com/archives/C0KELSOGEN/..\C0KELSOFIN`,
		"https://app.slack.com/client/T0KELSO01/C0KELSOGEN/./thread", "https://app.slack.com/client/T0KELSO01/C0KELSOGEN/..\t/x",
	} {
		if got := parseLink(link); got.unfit != linkBadPath || got.channel != "C0KELSOGEN" {
			t.Errorf("%q: %+v", link, got)
		}
	}
}

// The input schema bounds the id only from below. One longer than a conversation's is refused before anything is sent.
func TestALinksOverlongIDIsNoConversation(t *testing.T) {
	const longest = "C0KELSOGEN00000000000000"
	if got := parseLink("https://kelso-test.slack.com/archives/" + longest); got.unfit != "" || got.channel != longest {
		t.Errorf("the longest id: %+v", got)
	}
	for _, link := range []string{
		"https://kelso-test.slack.com/archives/" + longest + "0/p1768469460000200", "https://app.slack.com/client/T0KELSO01/" + longest + "0",
	} {
		if got := parseLink(link); got.unfit != linkNoChannel {
			t.Errorf("%q: %+v", link, got)
		}
		ctx := &stubCtx{Context: t.Context()}
		if _, err := LinkResolve.Run(ctx, LinkIn{Link: link}); err == nil {
			t.Errorf("%q passed", link)
		}
	}
}

// Where neither the link nor Slack names a workspace's address, the two aren't equal: the link is refused.
func TestLinkWithoutAWorkspaceIsNotOurs(t *testing.T) {
	ctx := &stubCtx{Context: t.Context(), resp: &kit.Response{Status: 200, Header: http.Header{},
		Body: []byte(`{"ok":true,"team_id":"T0KELSO01","user_id":"U0KELSOUSR"}`)}}
	if err := parseLink("https://a.b.c.slack.com/archives/C0KELSOGEN").ours(ctx); err == nil {
		t.Error("a link without a workspace passed")
	}
}
