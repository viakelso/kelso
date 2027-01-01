package google

import (
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf16"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Google Calendar. Calendar is a second API root of the same account and credential: its routes name the
// fence base CalendarBase (manifest.Route.Base). Event outputs are projections; attendee and organizer addresses
// are PII fields, and the texts anyone invited can write (title, description, location, display names) are free
// text authored by the organizer.

// CalendarBase is the fence base the calendar routes are relative to.
const CalendarBase = "https://www.googleapis.com/calendar/v3/"

const (
	routeCalendars = "/users/me/calendarList"
	routeEvents    = "/calendars/{calendar}/events"
	routeEvent     = "/calendars/{calendar}/events/{event}"

	defaultEventPage = 50
	maxEventPage     = 2500 // events.list's own largest page
	maxCalendarPage  = 250  // calendarList.list's own largest page
)

// eventSizes are the settings an event projection applies: the attendees it lists (max_attendees) and the
// characters of its description (max_body_chars).
type eventSizes struct{ attendees, text int }

func eventSizesOf(ctx kit.Ctx) (eventSizes, error) {
	a, err := maxAttendees(ctx)
	if err != nil {
		return eventSizes{}, err
	}
	t, err := maxBodyChars(ctx)
	if err != nil {
		return eventSizes{}, err
	}
	return eventSizes{attendees: a, text: t}, nil
}

// --- wire shapes ---

type gcalTime struct {
	Date     string `json:"date,omitempty"`
	DateTime string `json:"dateTime,omitempty"`
	TimeZone string `json:"timeZone,omitempty"`
}

type gcalPerson struct {
	Email          string `json:"email,omitempty"`
	DisplayName    string `json:"displayName,omitempty"`
	Self           bool   `json:"self,omitempty"`
	Organizer      bool   `json:"organizer,omitempty"`
	Optional       bool   `json:"optional,omitempty"`
	ResponseStatus string `json:"responseStatus,omitempty"`
}

type gcalEvent struct {
	ID               string       `json:"id"`
	ETag             string       `json:"etag"`
	Status           string       `json:"status"`
	HTMLLink         string       `json:"htmlLink"`
	Created          string       `json:"created"`
	Updated          string       `json:"updated"`
	Summary          string       `json:"summary"`
	Description      string       `json:"description"`
	Location         string       `json:"location"`
	Start            *gcalTime    `json:"start"`
	End              *gcalTime    `json:"end"`
	Organizer        *gcalPerson  `json:"organizer"`
	Creator          *gcalPerson  `json:"creator"`
	Attendees        []gcalPerson `json:"attendees"`
	RecurringEventID string       `json:"recurringEventId"`
	Recurrence       []string     `json:"recurrence"`
	HangoutLink      string       `json:"hangoutLink"`
}

type gcalEvents struct {
	Items         []gcalEvent `json:"items"`
	NextPageToken string      `json:"nextPageToken"`
	NextSyncToken string      `json:"nextSyncToken"`
}

type gcalCalendar struct {
	ID         string `json:"id"`
	Summary    string `json:"summary"`
	Primary    bool   `json:"primary"`
	AccessRole string `json:"accessRole"`
	TimeZone   string `json:"timeZone"`
}

type gcalCalendars struct {
	Items         []gcalCalendar `json:"items"`
	NextPageToken string         `json:"nextPageToken"`
}

// --- projections ---

// EventTime is an event's start or end: a time for timed events, a date for all-day ones.
type EventTime struct {
	DateTime string `json:"date_time,omitempty" doc:"RFC 3339 time, for timed events."`
	Date     string `json:"date,omitempty" doc:"YYYY-MM-DD, for all-day events (the end date is exclusive)."`
	TimeZone string `json:"time_zone,omitempty" doc:"IANA time zone the event was created in."`
}

// Person is an organizer, creator or attendee.
type Person struct {
	Email string `json:"email,omitempty" doc:"Mail address (lower case)."`
	Name  string `json:"name,omitempty" doc:"Display name; not proof of identity."`
	Self  bool   `json:"self,omitempty" doc:"True when Google identifies this as the connection's own account. Absence does not establish that it is another account."`
}

// Attendee is one invited person and their answer.
type Attendee struct {
	Email    string `json:"email,omitempty" doc:"Mail address (lower case)."`
	Name     string `json:"name,omitempty" doc:"Display name; not proof of identity."`
	Self     bool   `json:"self,omitempty" doc:"True when Google identifies this as the connection's own account. Absence does not establish that it is another account."`
	Response string `json:"response" doc:"needs_action, accepted, declined or tentative."`
	Optional bool   `json:"optional,omitempty" doc:"True when Google says attendance is optional. Absence does not establish that attendance is required."`
}

// Event is a calendar entry as the calendar event ops return it.
type Event struct {
	ID          string     `json:"id" doc:"Event id within the calendar."`
	Status      string     `json:"status" doc:"confirmed, tentative or cancelled."`
	Summary     string     `json:"summary" doc:"Title, as the organizer wrote it."`
	Description string     `json:"description,omitempty" kelso:"view=standard" doc:"Description, as the organizer wrote it."`
	Location    string     `json:"location,omitempty" doc:"Location, as the organizer wrote it."`
	Start       EventTime  `json:"start" doc:"Start."`
	End         EventTime  `json:"end" doc:"End."`
	Organizer   Person     `json:"organizer" doc:"Organizer."`
	Attendees   []Attendee `json:"attendees,omitempty" kelso:"view=standard" doc:"Invited people and their answers."`
	Recurring   string     `json:"recurring_event_id,omitempty" doc:"For one occurrence of a series: the series' event id."`
	Recurrence  []string   `json:"recurrence,omitempty" kelso:"view=full" doc:"RRULE lines of a series."`
	MeetingLink string     `json:"meeting_link,omitempty" kelso:"view=standard" doc:"Video meeting link, if any."`
	Link        string     `json:"link,omitempty" doc:"The event's page in the calendar."`
	Created     string     `json:"created,omitempty" doc:"Creation time (RFC 3339, UTC)."`
	Updated     string     `json:"updated,omitempty" doc:"Last change (RFC 3339, UTC)."`
	ETag        string     `json:"etag,omitempty" doc:"The event version."`
	// Truncated: attendees past max_attendees, a description past max_body_chars, a text as long as Calendar saves
	// (savedUnits), recurrence past 10 lines.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// savedUnits is how much of an event's texts Google Calendar saves, in UTF-16 units. It cuts a longer one without a word, HTML
// tags included, and drops an emoji of two units that would be cut in the middle. Measured with a test account in December
// 2026, by the API and by Google's MCP server alike; Google documents no length.
var savedUnits = map[string]int{"summary": 1024, "description": 8192, "location": 1024}

func units(s string) int {
	n := 0
	for _, r := range s {
		n += utf16.RuneLen(r)
	}
	return n
}

// maxRecurrence bounds the RRULE, EXRULE, RDATE and EXDATE lines an event read lists: how much of one item's
// structure a projection carries (09 Google: fixed bounds); past it, truncated.recurrence counts them.
const maxRecurrence = 10

var responses = map[string]string{"needsAction": "needs_action", "accepted": "accepted", "declined": "declined", "tentative": "tentative"}

func person(p *gcalPerson) Person {
	if p == nil {
		return Person{}
	}
	return Person{Email: calendarEmail(p.Email), Name: oneLine(p.DisplayName), Self: p.Self}
}

// calendarEmail keeps an address only if it parses as one (lower case); anything else is dropped, so no free text
// rides in a PII field.
func calendarEmail(s string) string {
	a, err := parseAddress(s)
	if err != nil || a.Name != "" {
		return ""
	}
	return a.canonical()
}

func eventTime(t *gcalTime) EventTime {
	if t == nil {
		return EventTime{}
	}
	out := EventTime{TimeZone: validTimeZone(t.TimeZone)}
	if d, err := time.Parse(time.DateOnly, t.Date); err == nil {
		out.Date = d.Format(time.DateOnly)
	}
	if d, err := time.Parse(time.RFC3339, t.DateTime); err == nil {
		out.DateTime = d.Format(time.RFC3339)
	}
	return out
}

func validTimeZone(s string) string {
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !alnum(c) && !strings.ContainsRune("/_+-", rune(c)) {
			return ""
		}
	}
	return s
}

// utc renders a service timestamp as RFC 3339 in UTC, or "".
func utc(s string) string {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return ""
	}
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}

// httpsLink keeps a service link only if it is an https URL.
func httpsLink(s string) string {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || len(s) > 2048 {
		return ""
	}
	return s
}

// projectEvent projects a calendar event. Ids are checked by the caller.
func projectEvent(e *gcalEvent, sz eventSizes) Event {
	out := Event{ID: e.ID, Status: e.Status, Summary: oneLine(e.Summary), Location: oneLine(e.Location),
		Start: eventTime(e.Start), End: eventTime(e.End), Organizer: person(e.Organizer),
		Recurring: e.RecurringEventID, Link: httpsLink(e.HTMLLink), MeetingLink: httpsLink(e.HangoutLink),
		Created: utc(e.Created), Updated: utc(e.Updated), ETag: oneLine(e.ETag)}
	if !validEventID(out.Recurring) {
		out.Recurring = ""
	}
	if !slices.Contains([]string{"confirmed", "tentative", "cancelled"}, e.Status) {
		out.Status = "confirmed"
	}
	out.Description = cutText(cleanText(htmlToTextIfHTML(e.Description)), sz.text, "description", &out.Truncated)
	for field, text := range map[string]string{"summary": e.Summary, "description": e.Description, "location": e.Location} {
		if units(text) >= savedUnits[field]-1 { // one less where an emoji was dropped
			out.Truncated.CutUnknown(field)
		}
	}
	for _, r := range e.Recurrence {
		if len(out.Recurrence) < maxRecurrence {
			out.Recurrence = append(out.Recurrence, oneLine(r))
		}
	}
	if len(e.Recurrence) > len(out.Recurrence) {
		out.Truncated.Cut("recurrence", len(e.Recurrence))
	}
	if len(e.Attendees) > sz.attendees {
		out.Truncated.Cut("attendees", len(e.Attendees))
	}
	for _, a := range e.Attendees {
		if len(out.Attendees) >= sz.attendees {
			break
		}
		resp, ok := responses[a.ResponseStatus]
		if !ok {
			resp = "needs_action"
		}
		out.Attendees = append(out.Attendees, Attendee{Email: calendarEmail(a.Email), Name: oneLine(a.DisplayName),
			Self: a.Self, Response: resp, Optional: a.Optional})
	}
	return out
}

// htmlToTextIfHTML converts a description the calendar stored as HTML to text, so hidden markup can't carry text
// past the screening of what a reader sees.
func htmlToTextIfHTML(s string) string {
	if strings.ContainsAny(s, "<&") {
		return htmlToText(s)
	}
	return s
}

// validEventID reports whether s is a calendar event id (letters, digits, "_" and "-", up to 1024; recurring
// instances add "_<time>").
func validEventID(s string) bool {
	if s == "" || len(s) > 1024 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !alnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// canonicalCalendar canonicalises a calendar id: addresses are case-insensitive, and "primary" is the account's
// own calendar, whose id is the account's address, so both spellings are one target (09 Targets). "primary"
// resolves through the connection's pinned account (kit.Connection.Account): without it (a connection whose
// account isn't reported yet, or a policy rule compiled offline) "primary" has no canonical form and is refused,
// never guessed, so a rule must name the address.
func canonicalCalendar(ctx kit.Ctx, v string) (string, error) {
	v = strings.TrimSpace(v)
	if v == "primary" {
		acct := strings.ToLower(strings.TrimSpace(ctx.Connection().Account))
		if acct == "primary" || !validCalendarID(acct) {
			return "", &kit.CallError{Code: problem.TargetUnresolved,
				Reason: "calendar primary: the connection's account isn't known yet; name the calendar by its address"}
		}
		return acct, nil
	}
	if !validCalendarID(v) {
		return "", invalidInput("input.calendar: not a calendar id")
	}
	return strings.ToLower(v), nil
}

// validCalendarID reports whether s is "primary" or an address-shaped calendar id.
func validCalendarID(s string) bool {
	if s == "primary" {
		return true
	}
	if len(s) > 320 || strings.Count(s, "@") != 1 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !alnum(c) && !strings.ContainsRune("@._-+#", rune(c)) {
			return false
		}
	}
	return !strings.HasPrefix(s, "@") && !strings.HasSuffix(s, "@")
}

// --- google.calendar.list ---

// CalendarListIn lists the account's calendars.
type CalendarListIn struct {
	kit.PageInput
}

// Calendar is one calendar in the account's list.
type Calendar struct {
	ID       string `json:"id" doc:"Calendar id; pass it as calendar."`
	Summary  string `json:"summary" doc:"Calendar name, as its owner wrote it."`
	Primary  bool   `json:"primary,omitempty" doc:"The account's main calendar."`
	Access   string `json:"access,omitempty" doc:"Access role: owner, writer, reader or freeBusyReader. Absent where Google doesn't say it."`
	TimeZone string `json:"time_zone,omitempty" doc:"The calendar's time zone."`
}

// CalendarList lists the calendars in the account's calendar list.
var CalendarList = kit.Op[CalendarListIn, kit.Page[Calendar]]{
	ID: "google.calendar.list", Version: 1, Title: "List calendars",
	Summary: "List calendars in {connection}",
	Run: func(ctx kit.Ctx, in CalendarListIn) (kit.Page[Calendar], error) {
		var raw gcalCalendars
		var err error
		if kit.ByTool(ctx) {
			raw, err = calendarsByTool(ctx, in.PageInput)
		} else {
			err = do(ctx, ctx.Request("GET", routeCalendars, kit.Query("maxResults", kit.Limit(in.Limit, defaultEventPage, maxCalendarPage)),
				kit.QueryIf("pageToken", in.Cursor)), &raw)
		}
		if err != nil {
			return kit.Page[Calendar]{}, err
		}
		out := kit.Page[Calendar]{Items: []Calendar{}, Complete: true}
		out.Next = out.Rest(raw.NextPageToken != "", raw.NextPageToken)
		for _, c := range raw.Items {
			if !validCalendarID(c.ID) || len(out.Items) == maxCalendarPage {
				out.Withhold() // an id that can't go into a path, or past the page Google was asked for
				continue
			}
			access := c.AccessRole
			if access != "" && !slices.Contains([]string{"owner", "writer", "reader", "freeBusyReader"}, access) {
				access = "reader"
			}
			out.Items = append(out.Items, Calendar{ID: c.ID, Summary: oneLine(c.Summary), Primary: c.Primary,
				Access: access, TimeZone: validTimeZone(c.TimeZone)})
		}
		return out, nil
	},
}

// --- google.calendar.event.list ---

// EventListIn lists events of one calendar.
type EventListIn struct {
	kit.PageInput
	Calendar     string `json:"calendar" kelso:"summary,target" doc:"Calendar id: primary or one from google.calendar.list." jsonschema:"minLength=1,maxLength=320,pattern=^(primary|[A-Za-z0-9._+#-]+@[A-Za-z0-9._-]+)$"`
	TimeMin      string `json:"time_min,omitempty" kelso:"summary" doc:"Only events ending after this time (RFC 3339)." jsonschema:"maxLength=40,format=date-time"`
	TimeMax      string `json:"time_max,omitempty" kelso:"summary" doc:"Only events starting before this time (RFC 3339)." jsonschema:"maxLength=40,format=date-time"`
	Query        string `json:"q,omitempty" kelso:"summary_trim=60" doc:"Free-text search in titles, descriptions, locations and attendees." jsonschema:"maxLength=500"`
	SingleEvents bool   `json:"single_events,omitempty" kelso:"summary" doc:"Expand series into their occurrences, ordered by start time."`
	kit.View
}

// EventPage is a page of events.
type EventPage struct {
	kit.Page[Event]
	Occurrences bool        `json:"occurrences,omitempty" doc:"Series are listed as their occurrences, whatever single_events says: Google's tools list them in no other way."`
	Range       *EventRange `json:"range,omitempty" doc:"With occurrences: the time that was listed. Without a time_max it ends a year from now, or a year after a later time_min; for later events name a time_max."`
}

// EventRange is the time a list of events covers.
type EventRange struct {
	From string `json:"from" doc:"Events that end after this time (RFC 3339)."`
	To   string `json:"to" doc:"Events that start before this time (RFC 3339)."`
}

// EventList lists a calendar's events.
var EventList = kit.Op[EventListIn, EventPage]{
	ID: "google.calendar.event.list", Version: 1, Title: "List calendar events",
	Summary: "List events of calendar {calendar} in {connection} from {time_min} to {time_max}",
	Targets: kit.Targets{"calendar": canonicalCalendar},
	Run: func(ctx kit.Ctx, in EventListIn) (EventPage, error) {
		cal, err := canonicalCalendar(ctx, in.Calendar)
		if err != nil {
			return EventPage{}, err
		}
		for _, t := range []struct{ name, v string }{{"time_min", in.TimeMin}, {"time_max", in.TimeMax}} {
			if _, err := time.Parse(time.RFC3339, t.v); t.v != "" && err != nil {
				return EventPage{}, invalidInput("input." + t.name + ": not an RFC 3339 time")
			}
		}
		sz, err := eventSizesOf(ctx)
		if err != nil {
			return EventPage{}, err
		}
		if kit.ByTool(ctx) {
			return eventsByTool(ctx, cal, in, sz)
		}
		opts := []kit.RequestOption{kit.Path(cal), kit.Query("maxResults", kit.Limit(in.Limit, defaultEventPage, maxEventPage)),
			kit.QueryIf("pageToken", in.Cursor), kit.QueryIf("timeMin", in.TimeMin), kit.QueryIf("timeMax", in.TimeMax),
			kit.QueryIf("q", in.Query)}
		if in.SingleEvents {
			opts = append(opts, kit.Query("singleEvents", true), kit.Query("orderBy", "startTime"))
		}
		var raw gcalEvents
		if err := do(ctx, ctx.Request("GET", routeEvents, opts...), &raw); err != nil {
			return EventPage{}, err
		}
		return EventPage{Page: eventPage(raw.Items, raw.NextPageToken, sz)}, nil
	},
}

func eventPage(events []gcalEvent, next string, sz eventSizes) kit.Page[Event] {
	out := kit.Page[Event]{Items: []Event{}, Complete: true}
	out.Next = out.Rest(next != "", next)
	for i := range events {
		if !validEventID(events[i].ID) || len(out.Items) == maxEventPage {
			out.Withhold() // an id that can't go into a path, or past the page Google was asked for
			continue
		}
		out.Items = append(out.Items, projectEvent(&events[i], sz))
	}
	return out
}

// --- google.calendar.event.get ---

// EventGetIn names one event.
type EventGetIn struct {
	Calendar string `json:"calendar" kelso:"summary,target" doc:"Calendar id: primary or one from google.calendar.list." jsonschema:"minLength=1,maxLength=320,pattern=^(primary|[A-Za-z0-9._+#-]+@[A-Za-z0-9._-]+)$"`
	Event    string `json:"event" kelso:"summary" doc:"Event id." jsonschema:"minLength=1,maxLength=1024,pattern=^[A-Za-z0-9_-]+$"`
	kit.View
}

// getEvent reads one event.
func getEvent(ctx kit.Ctx, calendar, event string) (*gcalEvent, error) {
	cal, err := canonicalCalendar(ctx, calendar)
	if err != nil {
		return nil, err
	}
	if !validEventID(event) {
		return nil, invalidInput("input.event: not an event id")
	}
	raw := &gcalEvent{}
	if kit.ByTool(ctx) {
		raw, err = eventByTool(ctx, cal, event)
	} else {
		err = do(ctx, ctx.Request("GET", routeEvent, kit.Path(cal, event)), raw)
	}
	if err != nil {
		return nil, err
	}
	if !validEventID(raw.ID) {
		return nil, kit.ErrUpstreamBody
	}
	return raw, nil
}

// EventGet reads one calendar event.
var EventGet = kit.Op[EventGetIn, Event]{
	ID: "google.calendar.event.get", Version: 1, Title: "Read a calendar event",
	Summary: "Read event {event} of calendar {calendar} in {connection}",
	Targets: kit.Targets{"calendar": canonicalCalendar},
	Run: func(ctx kit.Ctx, in EventGetIn) (Event, error) {
		sz, err := eventSizesOf(ctx)
		if err != nil {
			return Event{}, err
		}
		raw, err := getEvent(ctx, in.Calendar, in.Event)
		if err != nil {
			return Event{}, err
		}
		return projectEvent(raw, sz), nil
	},
}
