package slack_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/pkg/manifest"
)

type reactionsRT struct{ body string }

func (rt reactionsRT) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(rt.body)), Request: r}, nil
}

// max_items: declared as the connector applies it, and it bounds the users slack.reaction.list lists per reaction
// (50 by default, any count the owner sets); count still says how many reacted, a reaction listing fewer names users
// in truncated with the count, and a bad value refuses the op.
func TestSettingMaxItems(t *testing.T) {
	m := loadManifest(t)
	conformance.CountSettings(t, slack.ID, slack.Major, m, nil, map[string]int{"max_items": slack.DefaultMaxItems})
	users := make([]string, 80)
	for i := range users {
		users[i] = fmt.Sprintf(`"U%08d"`, i)
	}
	body := `{"ok":true,"items":[{"type":"message","channel":"C0KELSOGEN","message":{"type":"message","ts":"1700000000.000100","text":"hi",` +
		`"reactions":[{"name":"tada","count":80,"users":[` + strings.Join(users, ",") + `]}]}}]}`
	var op manifest.Op
	for _, o := range m.Ops {
		if o.ID == "slack.reaction.list" {
			op = o
		}
	}
	b := &conformance.Backend{Client: &http.Client{Transport: reactionsRT{body}}, Credential: fakes.SlackUserViewToken, Variant: "token"}
	run := func(v string) ([]string, error) {
		conn := kit.Connection{ID: "con_test", Label: "work", Connector: "slack"}
		if v != "" {
			conn.Config = map[string]string{"max_items": v}
		}
		ctx := conformance.NewCtx(t.Context(), m, op, conn, b, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
		out, err := slack.ReactionList.Invoke(ctx, json.RawMessage(`{}`))
		if err != nil {
			return nil, err
		}
		page := out.(kit.Page[slack.ReactedMessage])
		if len(page.Items) != 1 || len(page.Items[0].Reactions) != 1 || page.Items[0].Reactions[0].Count != 80 {
			t.Fatalf("%s: %+v", v, page)
		}
		r := page.Items[0].Reactions[0]
		if n := r.Truncated["users"]; (len(r.Users) < r.Count) != (n != nil && *n == r.Count) || len(r.Users) == r.Count && r.Truncated != nil {
			t.Errorf("max_items %q: %d of %d users, truncated %v", v, len(r.Users), r.Count, r.Truncated)
		}
		return r.Users, nil
	}
	for v, want := range map[string]int{"": 50, "3": 3, "100": 80, "99999999999999999999999": 80} {
		if got, err := run(v); err != nil || len(got) != want {
			t.Errorf("max_items %q: %d users, %v; want %d", v, len(got), err, want)
		}
	}
	if _, err := run("0"); !conformance.CountRefused(err, "max_items") {
		t.Errorf("a bad max_items: %v", err)
	}
}
