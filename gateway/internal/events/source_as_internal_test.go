package events

import (
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
)

// source.as says who the watch's connection acts as, in full and thin events alike: an app tells a
// mention or a DM of the person from one of its bot. A connector that doesn't tell people from bots leaves it out.
func TestEventSourceAs(t *testing.T) {
	n := normalized{id: "evt_aaaaaaaaaaaaaaaaaaaaaaaaaa", ev: kit.Event{Type: "message.created",
		Subject: kit.Subject{Type: "slack.message", ID: "C1:1.2"}, Time: time.Unix(1, 0)}}
	for _, c := range []struct {
		con  core.ConnectionRef
		want string
	}{
		{core.ConnectionRef{ID: "con_a", AccountKind: "person", AsPerson: true}, "person"},
		{core.ConnectionRef{ID: "con_a", AsPerson: true}, "person"}, // a kind not reported yet counts as a person
		{core.ConnectionRef{ID: "con_a", AccountKind: "bot"}, "bot"},
		{core.ConnectionRef{ID: "con_a"}, ""},
	} {
		for _, thin := range []bool{false, true} {
			b, err := eventBody(n, c.con, "slack.mention.created", "wat_a", time.Unix(2, 0), thin, nil, nil, core.TaintNone,
				surface{}, eventAttribution{})
			if err != nil {
				t.Fatal(err)
			}
			var body struct {
				Source map[string]any `json:"source"`
			}
			if err := json.Unmarshal(b, &body); err != nil {
				t.Fatal(err)
			}
			got, has := body.Source["as"]
			if c.want == "" && has || c.want != "" && got != c.want {
				t.Errorf("%+v thin=%v: source %v", c.con, thin, body.Source)
			}
			if body.Source["connection"] != "con_a" {
				t.Errorf("connection: %v", body.Source)
			}
		}
	}
}
