package slack

import (
	"net/http"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// linkPattern is the input's pattern, which refuses a link before parseLink sees it.
var linkPattern = regexp.MustCompile(func() string {
	_, p, _ := strings.Cut(reflect.TypeFor[LinkIn]().Field(0).Tag.Get("jsonschema"), "pattern=")
	return p
}())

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
		base + "/p1":                  {kind: linkOther, unfit: linkNoMessage},
		base + "/p000000":             {kind: linkOther, unfit: linkNoMessage},
		base + "/p0768469460000200":   {kind: linkOther, unfit: linkNoMessage},
		base + msg + "x":              {kind: linkOther, unfit: linkNoMessage},
		base + "/pins":                {kind: linkOther},
		base + "/x1768469460000200":   {kind: linkOther},
		base + "/p%31768469460000200": {kind: linkOther},

		" <" + base + msg + "#:~:text=plan>\n": {kind: linkMessage, ts: ts},

		"<" + base + "|general>":                           {kind: linkChannel},
		"<" + base + msg + "|the | message>":               {kind: linkMessage, ts: ts},
		base + msg + ").":                                  {kind: linkMessage, ts: ts},
		"<" + base + msg + ">.":                            {kind: linkMessage, ts: ts},
		base + ").":                                        {kind: linkChannel},
		base + msg + "?thread_ts=" + th + ".":              {kind: linkReply, ts: ts, threadTS: th},
		base + msg + "?cid=C0KELSOGEN&amp;thread_ts=" + th: {kind: linkReply, ts: ts, threadTS: th},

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
		if !linkPattern.MatchString(link) {
			t.Errorf("%s doesn't fit the input's pattern", link)
		}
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
		"https://kelso-test.slack.com/archives/C0KELSOGEN/..", "https://kelso-test.slack.com/archives/C0KELSOGEN/%2e.",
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

// countCtx counts what is sent.
type countCtx struct {
	*stubCtx
	sent int
}

func (c *countCtx) Do(req *kit.Request, out any) error {
	c.sent++
	return c.stubCtx.Do(req, out)
}

func (c *countCtx) DoRaw(req *kit.Request) (*kit.Response, error) {
	c.sent++
	return c.stubCtx.DoRaw(req)
}

// An organisation's address or id stands for every workspace in it, and Slack may not give the connection's own address. The
// refusal then says that kelso doesn't know, not that the link is of another workspace.
func TestALinkWhoseWorkspaceIsNotKnown(t *testing.T) {
	const own, org = "https://kelso-test.slack.com/", "https://acme.enterprise.slack.com/"
	for _, c := range []struct{ link, url, want string }{
		{own + "archives/C0KELSOGEN", own, ""},
		{org + "archives/C0KELSOGEN", org, ""},
		{"https://other.slack.com/archives/C0KELSOGEN", own, linkOtherTeam},
		{org + "archives/C0KELSOGEN", own, linkUnknownTeam},
		{own + "archives/C0KELSOGEN", org, linkUnknownTeam},
		{own + "archives/C0KELSOGEN", "", linkUnknownTeam},
		{browserURL + "archives/C0KELSOGEN", own, linkUnknownTeam},
		{browserURL + "client/E0KELSOORG/C0KELSOGEN", own, linkUnknownTeam},
		{browserURL + "client/T0OTHERWS1/C0KELSOGEN", own, linkOtherTeam},
		{browserURL + "client/T0KELSO01/C0KELSOGEN", "", ""},
	} {
		if !linkPattern.MatchString(c.link) {
			t.Errorf("%s doesn't fit the input's pattern", c.link)
		}
		ctx := &countCtx{stubCtx: &stubCtx{Context: t.Context(), resp: &kit.Response{Status: 200, Header: http.Header{},
			Body: []byte(`{"ok":true,"team_id":"T0KELSO01","user_id":"U0KELSOUSR","url":"` + c.url + `"}`)}}}
		switch err := parseLink(c.link).ours(ctx); {
		case c.want == "" && err != nil, c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
			t.Errorf("%s with the connection at %q: %v, want %q", c.link, c.url, err, c.want)
		}
	}
}

// When Slack doesn't say who the connection is, the caller gets that error, and the conversation isn't asked for.
func TestALinkWhenAuthTestFails(t *testing.T) {
	ctx := &countCtx{stubCtx: &stubCtx{Context: t.Context(), resp: &kit.Response{Status: 200, Header: http.Header{},
		Body: []byte(`{"ok":false,"error":"invalid_auth"}`)}}}
	_, want := AuthGet.Run(ctx.stubCtx, AuthIn{})
	_, err := LinkResolve.Run(ctx, LinkIn{Link: "https://kelso-test.slack.com/archives/C0KELSOGEN"})
	if want == nil || err == nil || err.Error() != want.Error() || ctx.sent != 1 {
		t.Errorf("%v after %d requests, want %v after 1", err, ctx.sent, want)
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
