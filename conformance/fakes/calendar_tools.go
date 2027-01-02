package fakes

import (
	_ "embed"
	"encoding/json"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The Calendar fake's MCP side: the tools of Google's Calendar MCP server over the same calendars, by the definitions
// the real one lists (without their descriptions). An event has no etag there, and a calendar no access role. A list has
// the occurrences of a series, no cancelled event, and seven days where the call names no end.

//go:embed calendar_tools.json
var calendarToolDefs []byte

// ListTools returns the tools' definitions.
func (c *Calendar) ListTools(string) []json.RawMessage { return toolDefs(calendarToolDefs) }

// CallTool answers a call of a tool.
func (c *Calendar) CallTool(_, tool string, args json.RawMessage) json.RawMessage {
	var in struct {
		CalendarID, EventID, StartTime, EndTime, FullText, PageToken string
		PageSize                                                     int
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return toolError(err.Error())
	}
	switch tool {
	case "list_calendars":
		var out []map[string]any
		for _, cal := range calendarListItems() {
			out = append(out, map[string]any{"id": cal["id"], "summary": cal["summary"], "timeZone": cal["timeZone"]})
		}
		return toolResult(map[string]any{"calendars": out})
	case "get_event":
		c.mu.Lock()
		defer c.mu.Unlock()
		if e := c.find(calID(in.CalendarID), in.EventID); e != nil && e.Status != "cancelled" {
			return toolResult(e.toolWire())
		}
		return toolError("The requested event could not be found or has been deleted.")
	case "list_events":
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.known(calID(in.CalendarID)) {
			return toolError("The requested calendar could not be found or has been deleted.")
		}
		from, err := time.Parse(time.RFC3339, in.StartTime)
		if in.StartTime == "" {
			from, err = c.Script.Clock().Now(), nil
		}
		to := from.AddDate(0, 0, 7)
		if err == nil && in.EndTime != "" {
			to, err = time.Parse(time.RFC3339, in.EndTime)
		}
		off, bad := strconv.Atoi("0" + in.PageToken)
		if err != nil || bad != nil {
			return toolError("Request contains an invalid argument.")
		}
		evs := c.occurrences(calID(in.CalendarID), in.FullText, from, to)
		size := in.PageSize
		if size <= 0 || size > 250 {
			size = 100
		}
		out, end := map[string]any{"accessRole": "owner", "timeZone": "Europe/Berlin"}, min(off+size, len(evs))
		if off < end {
			out["events"] = evs[off:end]
		}
		if end < len(evs) {
			out["nextPageToken"] = strconv.Itoa(end)
		}
		return toolResult(out)
	case "create_event", "update_event", "delete_event", "respond_to_event":
		return c.toolWrite(tool, args)
	}
	return toolError("Unknown tool " + tool)
}

// occurrences returns the events of a calendar that run between from and to, in the order of their start. A series is taken to
// repeat weekly without an end.
func (c *Calendar) occurrences(cal, text string, from, to time.Time) []map[string]any {
	at := func(t map[string]string) time.Time {
		if d, err := time.Parse(time.DateOnly, t["date"]); err == nil {
			return d
		}
		d, _ := time.Parse(time.RFC3339, t["dateTime"])
		return d
	}
	var out []map[string]any
	var starts []time.Time
	for _, e := range c.events[cal] {
		if e.Status == "cancelled" || !strings.Contains(strings.ToLower(e.Summary+" "+e.Description+" "+e.Location), strings.ToLower(text)) {
			continue
		}
		for start, end := at(e.Start), at(e.End); start.Before(to); start, end = start.AddDate(0, 0, 7), end.AddDate(0, 0, 7) {
			if end.After(from) {
				w := e.toolWire()
				if len(e.Recurrence) > 0 {
					delete(w, "recurrence")
					w["id"], w["recurringEventId"] = e.ID+"_"+start.UTC().Format("20060102T150405Z"), e.ID
					w["start"] = map[string]string{"dateTime": start.Format(time.RFC3339), "timeZone": e.Start["timeZone"]}
					w["end"] = map[string]string{"dateTime": end.Format(time.RFC3339), "timeZone": e.End["timeZone"]}
				}
				i, _ := slices.BinarySearchFunc(starts, start, afterEqual)
				starts, out = slices.Insert(starts, i, start), slices.Insert(out, i, w)
			}
			if len(e.Recurrence) == 0 {
				break
			}
		}
	}
	return out
}

func (e *calEvent) toolWire() map[string]any {
	out := e.wire()
	delete(out, "kind")
	delete(out, "etag")
	if as, ok := out["attendees"].([]map[string]any); ok {
		var named []map[string]any
		for _, a := range as {
			a = maps.Clone(a)
			if a["optional"] == true {
				a["optionalAttendee"] = true
			}
			delete(a, "optional")
			named = append(named, a)
		}
		out["attendees"] = named
	}
	return out
}

// afterEqual finds the place behind the equal ones.
func afterEqual(a, b time.Time) int {
	if a.After(b) {
		return 1
	}
	return -1
}
