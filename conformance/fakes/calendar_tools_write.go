package fakes

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// toolSendUpdates are the tools' notification levels as the API's sendUpdates, in which SendUpdates reports both ways.
var toolSendUpdates = map[string]string{"ALL": "all", "EXTERNAL_ONLY": "externalOnly", "NONE": "none"}

// toolWrite changes events by the tools. They take no version, tell a whole day by allDay, and take the people added and removed.
// A text that they are given empty empties its field.
func (c *Calendar) toolWrite(tool string, args json.RawMessage) json.RawMessage {
	var in struct {
		CalendarID, EventID, NotificationLevel, ResponseStatus string
		Summary, Description, Location                         *string
		StartTime, EndTime, TimeZone                           string
		AllDay                                                 bool
		Attendees, AddedAttendees                              []map[string]any
		RemovedAttendeeEmails                                  []string
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return toolError(err.Error())
	}
	send, ok := toolSendUpdates[in.NotificationLevel]
	if !ok {
		return toolError("the fake wants to be told who gets mail: unasked, the tools mail people")
	}
	at := func(s string) map[string]string {
		out := map[string]string{"dateTime": s}
		if in.AllDay {
			day, rest, _ := strings.Cut(s, "T")
			if rest != "00:00:00" {
				return nil
			}
			out = map[string]string{"date": day}
		} else if _, err := time.Parse(time.RFC3339, s); err != nil {
			return nil
		}
		if in.TimeZone != "" {
			out["timeZone"] = in.TimeZone
		}
		return out
	}
	start, end := at(in.StartTime), at(in.EndTime)
	if tool == "create_event" || tool == "update_event" && in.StartTime+in.EndTime != "" {
		if start == nil || end == nil {
			return toolError("Invalid start or end time.")
		}
	}
	invited := func(as []map[string]any) (out []map[string]any) {
		for _, a := range as {
			a = maps.Clone(a)
			a["responseStatus"] = "needsAction"
			out = append(out, a)
		}
		return out
	}

	now := c.Script.Clock().Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	cal := calID(in.CalendarID)
	if !c.known(cal) {
		return toolError("The requested calendar could not be found or has been deleted.")
	}
	e := c.find(cal, in.EventID)
	if tool == "create_event" {
		e = &calEvent{ID: "evnew" + strconv.FormatUint(c.seq+1, 10), Status: "confirmed", Start: start, End: end, Created: now,
			Organizer: map[string]any{"email": strings.ToLower(GmailAddress), "self": true}, Attendees: invited(in.Attendees)}
		c.events[cal] = append(c.events[cal], e)
	}
	if e == nil || e.Status == "cancelled" {
		return toolError("The requested event could not be found or has been deleted.")
	}
	email := func(a map[string]any) string { return strings.ToLower(fmt.Sprint(a["email"])) }
	switch tool {
	case "respond_to_event":
		i := slices.IndexFunc(e.Attendees, func(a map[string]any) bool { return a["self"] == true })
		if i < 0 {
			return toolError("You are not an attendee of this event.")
		}
		e.Attendees[i]["responseStatus"] = in.ResponseStatus
	case "delete_event":
		e.Status = "cancelled"
	default:
		for _, t := range []struct {
			now *string
			to  *string
			max int
		}{{&e.Summary, in.Summary, 1024}, {&e.Description, in.Description, 8192}, {&e.Location, in.Location, 1024}} {
			if t.to != nil {
				*t.now = saved(*t.to, t.max)
			}
		}
		if start != nil && in.StartTime != "" {
			e.Start, e.End = start, end
		}
		e.Attendees = append(slices.DeleteFunc(e.Attendees, func(a map[string]any) bool {
			return slices.Contains(in.RemovedAttendeeEmails, email(a))
		}), invited(in.AddedAttendees)...)
	}
	c.sent = append(c.sent, send)
	c.seq++
	e.Seq, e.Updated = c.seq, now
	if tool == "delete_event" {
		return toolResult(map[string]any{})
	}
	return toolResult(e.toolWire())
}
