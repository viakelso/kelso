package google

import (
	"slices"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Event writes through the tools of Google's Calendar MCP server, for callers a provider's rule keeps off the API (kit.ByTool). The
// checks are the API's, on the event read just before. The tools take no event version, so a change by someone else between that
// read and the write isn't noticed, which the previews say (gapNote).

const (
	toolCreateEvent = "calendar/create_event"
	toolUpdateEvent = "calendar/update_event"
	toolDeleteEvent = "calendar/delete_event"
	toolRespond     = "calendar/respond_to_event"
)

// notificationLevels maps the API's sendUpdates to the tools' own. It is always sent: unasked, they mail people.
var notificationLevels = map[string]string{"all": "ALL", "externalOnly": "EXTERNAL_ONLY", "none": "NONE"}

const gapNote = "kelso reads the event again just before. Google's MCP server can't tie the change to what was read, so a change that somebody " +
	"makes in that same moment isn't noticed."

// toolTime is a start or end as the tools take it. A day is its midnight without an offset, which the tools read in the calendar's
// own time zone; allDay goes with it.
func (w when) toolTime() string {
	if w.date != "" {
		return w.date + "T00:00:00"
	}
	return w.dateTime
}

func timeArgs(args map[string]any, s, e when, tz string) {
	args["startTime"], args["endTime"], args["allDay"] = s.toolTime(), e.toolTime(), s.date != ""
	if tz != "" {
		args["timeZone"] = tz
	}
}

// eventWriteByTool calls a tool that answers with the event.
func eventWriteByTool(ctx kit.Ctx, tool string, args map[string]any, sz eventSizes) (Event, error) {
	var e toolEvent
	if err := callTool(ctx, tool, args, &e); err != nil {
		return Event{}, err
	}
	if !validEventID(e.ID) {
		return Event{}, kit.ErrUpstreamBody
	}
	return projectEvent(e.api(), sz), nil
}

func createEventByTool(ctx kit.Ctx, in EventCreateIn, p createPlan, sz eventSizes) (Event, error) {
	args := map[string]any{"calendarId": p.cal, "summary": in.Summary, "notificationLevel": notificationLevels[p.send]}
	timeArgs(args, p.start, p.end, in.TimeZone)
	for _, f := range []string{"description", "location", "attendees"} {
		if v, ok := p.body[f]; ok {
			args[f] = v
		}
	}
	return eventWriteByTool(ctx, toolCreateEvent, args, sz)
}

// readEventByTool is readEvent by the read op, whose output lists at most max_attendees people: a write that can't see them all is
// refused.
func readEventByTool(ctx kit.Ctx, cal, event string) (eventNow, error) {
	e, err := previewEvent(ctx, cal, event)
	if err != nil {
		return eventNow{}, err
	}
	if n, cut := e.Truncated["attendees"]; cut {
		more := ""
		if n != nil {
			more = strconv.Itoa(*n) + " attendees, "
		}
		return eventNow{}, &kit.CallError{Code: problem.Conflict, Reason: "the event has " + more +
			"more than kelso reads here (the connection's max_attendees); raise that, or change the event in the calendar"}
	}
	return eventNow{Status: e.Status, Organizer: e.Organizer.Email, Attendees: e.Attendees}, nil
}

// updateEventByTool changes the fields given; an empty text empties its field. The tool takes the people who are added and removed, not the new list.
func updateEventByTool(ctx kit.Ctx, in EventUpdateIn, p updatePlan, cur eventNow, sz eventSizes) (Event, error) {
	args := map[string]any{"calendarId": p.cal, "eventId": in.Event, "notificationLevel": notificationLevels[p.send]}
	for _, f := range []string{"summary", "description", "location"} {
		if v, ok := p.body[f]; ok {
			args[f] = v
		}
	}
	if in.Start != "" {
		s, e, err := span(in.Start, in.End)
		if err != nil {
			return Event{}, err
		}
		timeArgs(args, s, e, in.TimeZone)
	}
	var added []address
	for _, a := range p.attendees {
		if !slices.ContainsFunc(cur.Attendees, func(c Attendee) bool { return c.Email == a.canonical() }) {
			added = append(added, a)
		}
	}
	if len(added) > 0 {
		args["addedAttendees"] = attendeesWire(added)
	}
	if len(p.removed) > 0 {
		args["removedAttendeeEmails"] = p.removed
	}
	return eventWriteByTool(ctx, toolUpdateEvent, args, sz)
}
