package google_test

import (
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/conformance"
	"viakelso.com/kelso/connectors/google"
)

// A calendar without a usable id and a history record without a usable id or message are withheld and counted: the
// page is not complete, never a whole listing without them.
func TestPagesWithholdUnusableIDs(t *testing.T) {
	m := loadManifest(t)
	conn := conformance.CannedConn{Credential: fakes.GoogleToken}
	out, err := conformance.InvokeCanned(t, google.Connector(), m, conn, "google.calendar.list", `{}`,
		conformance.Canned{"/users/me/calendarList": `{"items":[{"id":"primary","summary":"me","accessRole":"owner"},{"id":"no-at-sign","summary":"x"}]}`})
	if err != nil || out["complete"] != false || out["omitted"] != float64(1) || len(out["items"].([]any)) != 1 {
		t.Errorf("calendars: %v %v", err, out)
	}
	msg := `{"message":{"id":"18c0a1b2c3d4e5f6","threadId":"18c0a1b2c3d4e5f6","labelIds":["INBOX"]}}`
	out, err = conformance.InvokeCanned(t, google.Connector(), m, conn, "google.history.list", `{"start_history_id":"100"}`,
		conformance.Canned{"/users/me/history": `{"historyId":"200","history":[{"id":"101","messagesAdded":[` + msg + `]},` +
			`{"id":"not a history id","messagesAdded":[` + msg + `]},{"id":"102","messagesAdded":[{"message":{"id":"../x","threadId":"y"}}]},` +
			`{"id":"103","labelsAdded":[]}]}`})
	if err != nil || out["complete"] != false || out["omitted"] != float64(2) || len(out["items"].([]any)) != 1 {
		t.Errorf("history: %v %v", err, out)
	}
	if r, _ := out["incomplete"].([]any); len(r) != 1 || r[0] != "withheld" {
		t.Errorf("history: %v", out["incomplete"])
	}
}

// Objects name what they left out: a label list with an id that can't be passed back cuts items, a history record
// cuts the messages and labels it couldn't keep; an event without a usable id is withheld from its page.
func TestObjectsNameTheirCuts(t *testing.T) {
	m := loadManifest(t)
	conn := conformance.CannedConn{Credential: fakes.GoogleToken}
	cut := func(v any, field string) any {
		o, _ := v.(map[string]any)
		c, _ := o["truncated"].(map[string]any)
		return c[field]
	}
	out, err := conformance.InvokeCanned(t, google.Connector(), m, conn, "google.label.list", `{}`,
		conformance.Canned{"/users/me/labels": `{"labels":[{"id":"INBOX","name":"INBOX","type":"system"},{"id":"bad label","name":"x"}]}`})
	if err != nil || cut(out, "items") != float64(2) || len(out["items"].([]any)) != 1 {
		t.Errorf("labels: %v %v", err, out)
	}
	out, err = conformance.InvokeCanned(t, google.Connector(), m, conn, "google.history.list", `{"start_history_id":"100"}`,
		conformance.Canned{"/users/me/history": `{"historyId":"200","history":[{"id":"101","messagesAdded":[` +
			`{"message":{"id":"18c0a1b2c3d4e5f6","threadId":"18c0a1b2c3d4e5f6","labelIds":["INBOX","bad label"]}},` +
			`{"message":{"id":"../x","threadId":"y"}}]}]}`})
	if err != nil {
		t.Fatal(err)
	}
	items, _ := out["items"].([]any)
	if len(items) != 1 || cut(items[0], "messages") != float64(2) {
		t.Fatalf("history: %v", out)
	}
	msgs, _ := items[0].(map[string]any)["messages"].([]any)
	if len(msgs) != 1 || cut(msgs[0], "labels") != float64(2) {
		t.Errorf("history message: %v", items[0])
	}
	out, err = conformance.InvokeCanned(t, google.Connector(), m, conn, "google.calendar.event.list", `{"calendar":"me@example.com"}`,
		conformance.Canned{"/calendars/me@example.com/events": `{"items":[{"id":"evt1","summary":"a"},{"id":"bad/id","summary":"b"}]}`})
	if err != nil || out["complete"] != false || out["omitted"] != float64(1) || len(out["items"].([]any)) != 1 {
		t.Errorf("events: %v %v", err, out)
	}
}
