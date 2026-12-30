package google

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// CalendarChanged is the watch kind google.calendar.event.changed: events created, changed or cancelled in one
// calendar, from events.list with a sync token as the token cursor (23 Per connector). A missing token is a full
// listing; an expired one (410) restarts with a full listing, which the broker marks as a gap. With a sync token the
// service returns deleted events as cancelled, so a cancellation is the kind's deletion.
var CalendarChanged kit.WatchKind = calendarChanged{}

type calendarChanged struct{}

// CalendarWatchArgs are the kind's arguments.
type CalendarWatchArgs struct {
	Calendar string `json:"calendar,omitempty" doc:"Calendar id to watch: primary (default) or one from google.calendar.list." jsonschema:"maxLength=320,pattern=^(primary|[A-Za-z0-9._+#-]+@[A-Za-z0-9._-]+)$"`
}

func (calendarChanged) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: "google.calendar.event.changed", Op: "google.calendar.event.list@1", Item: ItemCalendarEvent,
		Args:   argsSchema(reflect.TypeFor[CalendarWatchArgs]()),
		Events: []string{EventCalendarCreated, EventCalendarUpdated, EventCalendarCancelled}}
}

// Canonicalize fills the default calendar (primary) and canonicalises it as the calendar ops do: "primary" is the
// account's own address (canonicalCalendar), so a watch on either spelling is one source. Without a pinned account
// "primary" is unresolved (target_unresolved), not an invalid argument.
func (calendarChanged) Canonicalize(ctx kit.Ctx, args map[string]any) (map[string]any, error) {
	raw := "primary"
	for k, v := range args {
		if k != "calendar" {
			return nil, invalidInput("args: unknown argument; the only one is calendar")
		}
		s, ok := v.(string)
		if !ok {
			return nil, invalidInput("args.calendar: not a calendar id")
		}
		raw = s
	}
	cal, err := canonicalCalendar(ctx, raw)
	var ce *kit.CallError
	switch {
	case errors.As(err, &ce) && ce.Code == problem.TargetUnresolved:
		return nil, err
	case err != nil:
		return nil, invalidInput("args.calendar: not a calendar id")
	}
	return map[string]any{"calendar": cal}, nil
}

// createdWithin is how close created and updated must be for a change to count as the creation.
const createdWithin = 2 * time.Second

// knownStatuses are the event statuses the kind maps; another status is an update with "status" in changes.
var knownStatuses = []string{"confirmed", "tentative", "cancelled"}

// watchEventSizes are the sizes a watch projects an event with: the connection's settings, as the read op's; a
// stored setting that isn't a count projects with the defaults instead, since a refused batch would be skipped with
// a gap and its changes lost while an op can simply be refused and retried.
func watchEventSizes(ctx kit.Ctx) eventSizes {
	if ctx != nil {
		if sz, err := eventSizesOf(ctx); err == nil {
			return sz
		}
	}
	return eventSizes{attendees: defaultMaxAttendees, text: defaultMaxBodyChars}
}

// Normalize turns an events.list page into events in the service's order. The item is the event as
// google.calendar.event.list projects it, with the connection's settings; the version is the event's etag.
func (calendarChanged) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	body, err := pageBody(page)
	if err != nil || body == nil {
		return nil, err
	}
	sz := watchEventSizes(ctx)
	var raw gcalEvents
	if json.Unmarshal(body, &raw) != nil {
		return nil, errPage
	}
	events := []kit.Event{}
	for i := range raw.Items {
		e := &raw.Items[i]
		version := oneLine(e.ETag)
		if !validEventID(e.ID) || version == "" || len(version) > 256 {
			events = append(events, kit.UnusableItem()) // no usable id or version: never guessed at
			continue
		}
		p := projectEvent(e, sz)
		ev := kit.Event{Subject: kit.Subject{Type: ItemCalendarEvent, ID: e.ID, URL: p.Link, Title: p.Summary}, Version: version}
		created, cerr := time.Parse(time.RFC3339Nano, e.Created)
		updated, uerr := time.Parse(time.RFC3339Nano, e.Updated)
		if uerr == nil {
			ev.Time = updated.UTC()
		}
		switch {
		case e.Status == "cancelled":
			ev.Type, ev.Deleted = EventCalendarCancelled, true
		case !slices.Contains(knownStatuses, e.Status):
			ev.Type, ev.Changes = EventCalendarUpdated, []string{"status"}
		case cerr == nil && uerr == nil && updated.Sub(created).Abs() <= createdWithin:
			ev.Type = EventCalendarCreated
		default:
			ev.Type = EventCalendarUpdated
		}
		item, err := json.Marshal(p)
		if err != nil {
			return nil, err
		}
		ev.Item = item
		events = append(events, ev)
	}
	return events, nil
}
