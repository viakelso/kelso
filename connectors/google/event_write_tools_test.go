package google_test

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

const sameMoment = "in that same moment isn't noticed"

// The same input makes the same event both ways, and who gets mail is always said: unasked, Google's tools mail people.
func TestCreateEventByTool(t *testing.T) {
	for name, input := range map[string]string{
		"timed": `{"calendar":"primary","summary":"Plan","description":"One.\r\nTwo.","location":"Room 1","start":"2026-03-02T10:00:00+01:00","end":"2026-03-02T11:00:00+01:00",` +
			`"time_zone":"Europe/Berlin","attendees":["Ann <ann@example.com>"],"send_updates":"external_only"}`,
		"whole days": `{"calendar":"primary","summary":"Away","start":"2026-03-02","end":"2026-03-04"}`,
	} {
		e, api := newEnv(t, fakes.GoogleToken), newEnv(t, fakes.GoogleToken)
		out, calls, err := e.byTool(google.EventCreate, input, false)
		if err != nil || !slices.Equal(calls, []string{"create_event"}) {
			t.Errorf("%s: %q, %v", name, calls, err)
			continue
		}
		want := api.byAPI(google.EventCreate, input).(google.Event)
		want.ETag = ""
		if !sameJSON(out, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, out, want)
		}
		if got, want := e.fakes.Calendar.SendUpdates(), api.fakes.Calendar.SendUpdates(); !slices.Equal(got, want) || len(got) != 1 {
			t.Errorf("%s: mails %q, by the API %q", name, got, want)
		}
	}
}

// An event changes by the tool as by the API, after the same check of whom it mails. A refusal comes before
// anything is written, and the preview says what the tool can't notice.
func TestUpdateEventByTool(t *testing.T) {
	const at = `{"calendar":"primary","event":"`
	for _, c := range []struct{ name, input, refused string }{
		{"another person", at + fakes.CalendarStandup + `","attendees":["Zoe <zoe@example.com>"],"removed_attendees":["bob@example.com"]}`, ""},
		{"one more", at + fakes.CalendarStandup + `","attendees":["Bob Colleague <bob@example.com>","zoe@example.com"],"send_updates":"external_only"}`, ""},
		{"texts", at + fakes.CalendarReview + `","summary":"Review","description":"Later.","send_updates":"none"}`, ""},
		{"a time", at + fakes.CalendarHoliday + `","start":"2026-01-20T09:00:00Z","end":"2026-01-20T10:00:00Z"}`, ""},
		{"whole days", at + fakes.CalendarReview + `","start":"2026-01-20","end":"2026-01-21","send_updates":"none"}`, ""},
		{"an empty text that is empty", at + fakes.CalendarHoliday + `","summary":"Away","location":""}`, ""},
		{"no description", at + fakes.CalendarReview + `","description":"","send_updates":"none"}`, ""},
		{"no location", at + fakes.CalendarStandup + `","location":"","send_updates":"none"}`, ""},
		{"mails people it doesn't name", at + fakes.CalendarStandup + `","summary":"Standup"}`, "list them in attendees"},
		{"drops people it doesn't name", at + fakes.CalendarStandup + `","attendees":["zoe@example.com"]}`, "bob@example.com"},
	} {
		e, api := newEnv(t, fakes.GoogleToken), newEnv(t, fakes.GoogleToken)
		pv, perr := e.previewByTool(google.EventUpdate, c.input)
		if perr != nil || !strings.Contains(notes(pv), sameMoment) || strings.Contains(notes(pv), c.refused) == (c.refused == "") && c.refused != "" {
			t.Errorf("%s: preview %q, %v", c.name, notes(pv), perr)
		}
		out, calls, err := e.byTool(google.EventUpdate, c.input, false)
		if c.refused != "" {
			if classOf(err) != "conflict" || !strings.Contains(err.Error(), c.refused) || !slices.Equal(calls, []string{"get_event"}) {
				t.Errorf("%s: %q, %v", c.name, calls, err)
			}
			continue
		}
		if err != nil || !slices.Equal(calls, []string{"get_event", "update_event"}) {
			t.Errorf("%s: %q, %v", c.name, calls, err)
			continue
		}
		got, want := out.(google.Event), api.byAPI(google.EventUpdate, c.input).(google.Event)
		// By the API a new list replaces the old one whole, the account's own entry included; the tool leaves that one and the answers.
		got.Attendees, want.Attendees = others(got.Attendees), others(want.Attendees)
		want.ETag = ""
		if !sameJSON(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", c.name, got, want)
		}
		if got, want := e.fakes.Calendar.SendUpdates(), api.fakes.Calendar.SendUpdates(); !slices.Equal(got, want) || len(got) != 1 {
			t.Errorf("%s: mails %q, by the API %q", c.name, got, want)
		}
	}
}

func others(as []google.Attendee) (out []google.Attendee) {
	for _, a := range as {
		if !a.Self {
			a.Response = ""
			out = append(out, a)
		}
	}
	return out
}

// An answer and a deletion go by the same checks as by the API, and mail whom the input says.
func TestAnswerAndDeleteEventByTool(t *testing.T) {
	const review, standup = `{"calendar":"primary","event":"` + fakes.CalendarReview + `"`, `{"calendar":"primary","event":"` + fakes.CalendarStandup + `"`
	for _, c := range []struct {
		name, input   string
		op            kit.AnyOp
		tool, refused string
		mails         string
	}{
		{"accept", review + `,"response":"accepted","organizer":"partner@outside.example.net"}`, google.EventRespond, "respond_to_event", "", "all"},
		{"decline quietly", review + `,"response":"declined","organizer":"partner@outside.example.net","send_updates":"none"}`, google.EventRespond, "respond_to_event", "", "none"},
		{"answer somebody else", review + `,"response":"accepted","organizer":"bob@example.com"}`, google.EventRespond, "", "not the event's organizer", ""},
		{"delete", standup + `}`, google.EventDelete, "delete_event", "", "none"},
		{"delete and say so", standup + `,"send_updates":"all","attendees":["bob@example.com"]}`, google.EventDelete, "delete_event", "", "all"},
		{"delete and mail others", standup + `,"send_updates":"all","attendees":["zoe@example.com"]}`, google.EventDelete, "", "bob@example.com", ""},
	} {
		e := newEnv(t, fakes.GoogleToken)
		if pv, err := e.previewByTool(c.op, c.input); err != nil || !strings.Contains(notes(pv), sameMoment) {
			t.Errorf("%s: preview %q, %v", c.name, notes(pv), err)
		}
		out, calls, err := e.byTool(c.op, c.input, false)
		if c.refused != "" {
			if classOf(err) != "conflict" || !strings.Contains(err.Error(), c.refused) || !slices.Equal(calls, []string{"get_event"}) || len(e.fakes.Calendar.SendUpdates()) > 0 {
				t.Errorf("%s: %q, %v", c.name, calls, err)
			}
			continue
		}
		if err != nil || !slices.Equal(calls, []string{"get_event", c.tool}) || !slices.Equal(e.fakes.Calendar.SendUpdates(), []string{c.mails}) {
			t.Errorf("%s: %q, mails %q, %v", c.name, calls, e.fakes.Calendar.SendUpdates(), err)
			continue
		}
		if c.tool != "delete_event" {
			if ev := out.(google.Event); !slices.ContainsFunc(ev.Attendees, func(a google.Attendee) bool { return a.Self && strings.Contains(c.input, a.Response) }) {
				t.Errorf("%s: %+v", c.name, ev)
			}
			continue
		}
		again, calls, err := e.byTool(c.op, c.input, false)
		if !out.(google.Deleted).Deleted || err != nil || !again.(google.Deleted).AlreadyGone || len(calls) != 1 {
			t.Errorf("%s: %+v, and again %q, %+v, %v", c.name, out, calls, again, err)
		}
	}
}

// An event with more people than kelso reads is never changed by the tool: whom it would mail can't be checked.
func TestEventWithMorePeopleThanRead(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	old := conn
	conn.Config = map[string]string{"max_attendees": "1"}
	defer func() { conn = old }()
	_, calls, err := e.byTool(google.EventUpdate, `{"calendar":"primary","event":"`+fakes.CalendarStandup+`","summary":"x","send_updates":"none"}`, false)
	if classOf(err) != "conflict" || !strings.Contains(err.Error(), "max_attendees") || !slices.Equal(calls, []string{"get_event"}) {
		t.Errorf("%q, %v", calls, err)
	}
}
