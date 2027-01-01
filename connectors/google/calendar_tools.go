package google

import (
	"strings"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// Reading calendars through the tools of Google's Calendar MCP server, for callers a provider's rule keeps off the API
// (kit.ByTool). The outputs are the API's, without what the tools don't give: a calendar's access role and an event's version.

const (
	toolListCalendars = "calendar/list_calendars"
	toolGetEvent      = "calendar/get_event"
	toolListEvents    = "calendar/list_events"

	maxToolEventPage = 250 // list_events' own largest page
	firstTime        = "1970-01-01T00:00:00Z"
)

// toolEventTypes are all of Google's, as the API lists them: unasked, the tool leaves out the last two.
var toolEventTypes = []string{"DEFAULT", "OUT_OF_OFFICE", "FOCUS_TIME", "FROM_GMAIL", "WORKING_LOCATION", "BIRTHDAY"}

// toolEvent is an event as the tools return it: the API's, but for these fields.
type toolEvent struct {
	gcalEvent
	Attendees []struct {
		gcalPerson
		Optional bool `json:"optionalAttendee"`
	} `json:"attendees"`
	Conference struct {
		Video struct {
			URI string `json:"uri"`
		} `json:"videoEntryPoint"`
	} `json:"conferenceData"`
}

func (e *toolEvent) api() *gcalEvent {
	out := e.gcalEvent
	out.ETag = "" // the tool has no event version
	out.HangoutLink = e.Conference.Video.URI
	for _, a := range e.Attendees {
		p := a.gcalPerson
		p.Optional = a.Optional
		out.Attendees = append(out.Attendees, p)
	}
	return &out
}

func eventByTool(ctx kit.Ctx, calendar, event string) (*gcalEvent, error) {
	var e toolEvent
	if err := kit.CallTool(ctx, toolGetEvent, map[string]any{"calendarId": calendar, "eventId": event}, &e); err != nil {
		return nil, err
	}
	return e.api(), nil
}

// eventsByTool lists events between two times. The tool always takes both and says nothing of its own: without an end it
// covers seven days, without a start it begins now. It lists a series as its occurrences, of which an endless one has no last,
// so a list without an end stops after a year and says so. The cursor carries that end, which has to stay the same from page to
// page.
func eventsByTool(ctx kit.Ctx, cal string, in EventListIn, sz eventSizes) (EventPage, error) {
	r := EventRange{From: in.TimeMin, To: in.TimeMax}
	if r.From == "" {
		r.From = firstTime
	}
	cursor := in.Cursor
	if open := in.TimeMax == ""; open && cursor != "" {
		end, rest, ok := strings.Cut(cursor, " ")
		if _, err := time.Parse(time.RFC3339, end); err != nil || !ok || rest == "" {
			return EventPage{}, invalidInput("input.cursor: not a cursor of this list")
		}
		r.To, cursor = end, rest
	} else if open {
		from := now(ctx)
		if t, err := time.Parse(time.RFC3339, r.From); err == nil && t.After(from) {
			from = t
		}
		end := from.UTC().AddDate(1, 0, 0)
		if end.Year() > 9999 {
			return EventPage{}, invalidInput("input.time_min: too late for the default one-year range; name time_max")
		}
		r.To = end.Truncate(time.Second).Format(time.RFC3339)
	}
	args := map[string]any{"calendarId": cal, "startTime": r.From, "endTime": r.To, "orderBy": "startTime", "eventType": toolEventTypes,
		"pageSize": kit.Limit(in.Limit, defaultEventPage, maxToolEventPage)}
	if in.Query != "" {
		args["fullText"] = in.Query
	}
	if cursor != "" {
		args["pageToken"] = cursor
	}
	var found struct {
		Events []toolEvent `json:"events"`
		Next   string      `json:"nextPageToken"`
	}
	if err := kit.CallTool(ctx, toolListEvents, args, &found); err != nil {
		return EventPage{}, err
	}
	events := make([]gcalEvent, len(found.Events))
	for i := range found.Events {
		events[i] = *found.Events[i].api()
	}
	next := found.Next
	if next != "" && in.TimeMax == "" {
		next = r.To + " " + next
	}
	out := EventPage{Page: eventPage(events, next, sz), Occurrences: true, Range: &r}
	if in.TimeMax == "" {
		out.Short(kit.IncompleteServiceCap) // later events weren't asked for
	}
	return out, nil
}

func calendarsByTool(ctx kit.Ctx, page kit.PageInput) (raw gcalCalendars, err error) {
	args := map[string]any{"pageSize": kit.Limit(page.Limit, defaultEventPage, maxCalendarPage)}
	if page.Cursor != "" {
		args["pageToken"] = page.Cursor
	}
	var found struct {
		Calendars []gcalCalendar `json:"calendars"`
		Next      string         `json:"nextPageToken"`
	}
	if err := kit.CallTool(ctx, toolListCalendars, args, &found); err != nil {
		return raw, err
	}
	// The account's own calendar has the account's address as its id.
	own := strings.TrimSpace(ctx.Connection().Account)
	for i := range found.Calendars {
		c := &found.Calendars[i]
		c.AccessRole = "" // the tool has no access role
		c.Primary = own != "" && strings.EqualFold(c.ID, own)
	}
	return gcalCalendars{Items: found.Calendars, NextPageToken: found.Next}, nil
}
