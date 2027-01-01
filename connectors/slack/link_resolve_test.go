package slack_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
)

// TestLinkOfAnotherWorkspaceSendsNothingOfIt: where the link names its workspace by id, the connection's account decides and
// nothing is sent; where it names an address, only the question who the connection is goes out.
func TestLinkOfAnotherWorkspaceSendsNothingOfIt(t *testing.T) {
	w := newWorld(t, fakes.SlackUserToken)
	for _, c := range []struct {
		name, link string
		class      string
		sent       int // requests
	}{
		{"another team", "https://app.slack.com/client/T0OTHERWS1/" + general, "invalid_input", 0},
		{"another address", "https://other.slack.com/archives/" + general, "invalid_input", 1},
		{"the browser's own address as a workspace", "https://app.slack.com/archives/" + general, "invalid_input", 0},
		{"an organisation's address", "https://acme.enterprise.slack.com/archives/" + general, "invalid_input", 1},
		{"an organisation in the browser", "https://app.slack.com/client/E0KELSOORG/" + general, "invalid_input", 0},
		{"a path that a browser changes", "https://kelso-test.slack.com/archives/" + general + "/../C0KELSOFIN", "invalid_input", 0},
		{"its own team", "https://app.slack.com/client/T0KELSO01/" + general, "", 1},
		{"its own address", "https://kelso-test.slack.com/archives/" + general, "", 2},
	} {
		ctx := w.ctx("slack.link.resolve")
		ctx.Conn.Account = "T0KELSO01:" + fakes.SlackUserID
		_, err := w.op("slack.link.resolve").Invoke(ctx, json.RawMessage(`{"link":"`+c.link+`"}`))
		if class(err) != c.class {
			t.Errorf("%s: %v", c.name, err)
		}
		if len(ctx.Sent) != c.sent {
			t.Errorf("%s: %d requests, want %d", c.name, len(ctx.Sent), c.sent)
		}
		for _, r := range ctx.Sent {
			if c.class != "" && strings.Contains(r.URL, general) {
				t.Errorf("%s: sent %s", c.name, r.URL)
			}
		}
	}
}

// Who approves the call, and the log, see which conversation it is about, and never the link, whose query can hold more.
func TestALinksSummaryNamesItsConversationAlone(t *testing.T) {
	w := newWorld(t, fakes.SlackUserToken)
	d, err := w.op("slack.link.resolve").Describe(w.ctx("slack.link.resolve"), json.RawMessage(`{"link":"https://kelso-test.slack.com/archives/`+general+`?x=private"}`))
	if err != nil || d.Summary != "Find what a link into "+general+" points to" {
		t.Errorf("%q, %v", d.Summary, err)
	}
}
