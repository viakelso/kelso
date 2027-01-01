package google_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
)

// Google's tools give an event without its version and a calendar without the access role. All else is as by the API.
func TestCalendarByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	for _, id := range []string{fakes.CalendarStandup, fakes.CalendarReview, fakes.CalendarHoliday} {
		input := `{"calendar":"primary","event":"` + id + `"}`
		out, _, err := e.byTool(google.EventGet, input, false)
		if err != nil {
			t.Errorf("%s: %v", id, err)
			continue
		}
		want := e.byAPI(google.EventGet, input).(google.Event)
		want.ETag = ""
		if !reflect.DeepEqual(out, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", id, out, want)
		}
	}
	if _, _, err := e.byTool(google.EventGet, `{"calendar":"primary","event":"nosuchevent"}`, false); classOf(err) != string(kit.ErrInvalidInput) {
		t.Errorf("an event that isn't there: %v", err)
	}
	out, _, err := e.byTool(google.CalendarList, `{}`, false)
	if err != nil {
		t.Fatal(err)
	}
	want := e.byAPI(google.CalendarList, `{}`).(kit.Page[google.Calendar])
	for i := range want.Items {
		want.Items[i].Access = ""
	}
	if !want.Items[0].Primary || !reflect.DeepEqual(out, want) {
		t.Errorf("calendars:\n got %+v\nwant %+v", out, want)
	}
}

// Google's tool covers seven days when it is told no end, and says nothing of it. The list therefore always names both ends, says
// which they were, and isn't complete when the end was kelso's own choice.
func TestEventsByTool(t *testing.T) {
	e := newEnv(t, fakes.GoogleToken)
	list := func(input string) google.EventPage {
		t.Helper()
		out, _, err := e.byTool(google.EventList, input, false)
		if err != nil {
			t.Fatalf("%s: %v", input, err)
		}
		return out.(google.EventPage)
	}
	const window = `"time_min":"2026-01-15T00:00:00Z","time_max":"2026-01-18T00:00:00Z"`
	got := list(`{"calendar":"primary",` + window + `}`)
	want := e.byAPI(google.EventList, `{"calendar":"primary",`+window+`}`).(google.EventPage)
	for i := range want.Items {
		want.Items[i].ETag = ""
	}
	want.Occurrences, want.Range = true, &google.EventRange{From: "2026-01-15T00:00:00Z", To: "2026-01-18T00:00:00Z"}
	if len(want.Items) != 3 || !reflect.DeepEqual(got, want) {
		t.Errorf("a window:\n got %+v\nwant %+v", got, want)
	}

	// Without an end: all that was, and a year ahead of a later start.
	if got = list(`{"calendar":"primary"}`); len(got.Items) != 4 || got.Range.From != "1970-01-01T00:00:00Z" || got.Complete || !got.Incomplete.Has(kit.IncompleteServiceCap) {
		t.Errorf("no times: %+v", got)
	}
	series := `{"calendar":"` + fakes.CalendarTeam + `","time_min":"2126-02-04T00:00:00Z","limit":30`
	first := list(series + `}`)
	if len(first.Items) != 30 || first.Range.To != "2127-02-04T00:00:00Z" || first.Items[0].Recurring != fakes.CalendarSeries || first.Next == "" {
		t.Fatalf("a series: %d events, %+v, next %q", len(first.Items), first.Range, first.Next)
	}
	cursor, _ := json.Marshal(first.Next)
	rest := list(series + `,"cursor":` + string(cursor) + `}`)
	if len(rest.Items) != 22 && len(rest.Items) != 23 || rest.Next != "" || rest.Complete || *rest.Range != *first.Range || rest.Items[0].ID == first.Items[0].ID {
		t.Errorf("the second page: %d events, %+v, next %q", len(rest.Items), rest.Range, rest.Next)
	}
	if _, _, err := e.byTool(google.EventList, `{"calendar":"other@example.com"}`, false); classOf(err) != string(kit.ErrInvalidInput) {
		t.Errorf("a calendar that isn't there: %v", err)
	}
}
