package google

import (
	"errors"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Calendar writes: create and update events, respond to an invitation. Every write that reaches attendees
// sends them mail from the account (invitations, updates, answers), so the writes are outward, attendees are the
// computed rule field "attendee" (as mail recipients are "recipient"), and the preview lists every one of them.

// sendUpdatesValues maps the input's send_updates to the service's sendUpdates.
var sendUpdatesValues = map[string]string{"": "all", "all": "all", "external_only": "externalOnly", "none": "none"}

// attendeeTarget is the computed rule field with every attendee of a write.
const attendeeTarget = "attendee"

// EventCreateIn is a new event.
type EventCreateIn struct {
	Calendar    string   `json:"calendar" kelso:"summary,target" doc:"Calendar id: primary or one from google.calendar.list." jsonschema:"minLength=1,maxLength=320,pattern=^(primary|[A-Za-z0-9._+#-]+@[A-Za-z0-9._-]+)$"`
	Summary     string   `json:"summary" kelso:"summary_trim=60,free_text" doc:"Title."`
	Description string   `json:"description,omitempty" kelso:"free_text" doc:"Description (plain text)."`
	Location    string   `json:"location,omitempty" kelso:"free_text" doc:"Location."`
	Start       string   `json:"start" kelso:"summary" doc:"Start: an RFC 3339 time (2026-12-07T10:00:00+01:00), or a date (2026-12-07) for an all-day event." jsonschema:"minLength=10,maxLength=40"`
	End         string   `json:"end" kelso:"summary" doc:"End, in the same form as start; for all-day events the day after the last day." jsonschema:"minLength=10,maxLength=40"`
	TimeZone    string   `json:"time_zone,omitempty" doc:"IANA time zone for a series or display (Europe/Berlin)." jsonschema:"maxLength=64,pattern=^[A-Za-z0-9/_+-]+$"`
	Attendees   []string `json:"attendees,omitempty" kelso:"summary,target" doc:"Invited people: ann@example.com or Ann <ann@example.com>. They get an invitation by mail unless send_updates is none." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	SendUpdates string   `json:"send_updates,omitempty" kelso:"summary" doc:"Who gets mail about it: all (default), external_only or none." jsonschema:"enum=all|external_only|none"`
}

// when is a checked start or end.
type when struct {
	date     string // YYYY-MM-DD
	dateTime string // RFC 3339
	t        time.Time
}

func parseWhen(name, s string) (when, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return when{date: t.Format(time.DateOnly), t: t}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return when{dateTime: t.Format(time.RFC3339), t: t}, nil
	}
	return when{}, invalidInput("input." + name + ": not a date (2026-12-07) or an RFC 3339 time")
}

func (w when) wire(tz string) map[string]string {
	out := map[string]string{}
	if w.date != "" {
		out["date"] = w.date
	} else {
		out["dateTime"] = w.dateTime
	}
	if tz != "" {
		out["timeZone"] = tz
	}
	return out
}

func (w when) String() string {
	if w.date != "" {
		return w.date + " (all day)"
	}
	return w.dateTime
}

// span checks a start and end pair.
func span(start, end string) (when, when, error) {
	s, err := parseWhen("start", start)
	if err != nil {
		return when{}, when{}, err
	}
	e, err := parseWhen("end", end)
	if err != nil {
		return when{}, when{}, err
	}
	switch {
	case (s.date == "") != (e.date == ""):
		return when{}, when{}, invalidInput("input: start and end are both dates or both times")
	case !e.t.After(s.t):
		return when{}, when{}, invalidInput("input: end must be after start")
	case e.t.Sub(s.t) > 5*366*24*time.Hour:
		return when{}, when{}, invalidInput("input: an event lasts at most five years")
	}
	return s, e, nil
}

// checkText checks an event text: valid UTF-8 and no control characters but newlines and tabs (in multi-line
// texts). Title and location are shown in the approver's preview and mailed to attendees on one line, so they also
// refuse Unicode format characters (bidi overrides, zero-width characters) and line separators, as the subject of a
// mail does (checkSubject); a description refuses the bidi controls, which can make the preview read differently
// from what attendees get. A text that Calendar would save only in part (savedUnits) is refused too.
func checkText(name, s string, maxRunes int, multiLine bool) error {
	if !utf8.ValidString(s) {
		return invalidInput("input." + name + ": not UTF-8")
	}
	if utf8.RuneCountInString(s) > maxRunes {
		return invalidInput("input." + name + ": longer than " + strconv.Itoa(maxRunes) + " characters (the connection's max_body_chars)")
	}
	for _, r := range s {
		lineBreak := multiLine && (r == '\n' || r == '\t' || r == '\r')
		switch {
		case r < 0x20 && !lineBreak || r >= 0x7f && r <= 0x9f:
			return invalidInput("input." + name + ": contains control characters")
		case bidiControl(r):
			return invalidInput("input." + name + ": contains bidirectional control characters")
		case !multiLine && (unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029'):
			return invalidInput("input." + name + ": must be one line without format characters")
		}
	}
	if n, most := units(normalizeNewlines(s)), savedUnits[name]; n > most {
		return invalidInput("input." + name + ": " + strconv.Itoa(n) + " characters, and Google Calendar would save only " + strconv.Itoa(most) +
			" without saying so (counted in UTF-16 units: most emoji are two)")
	}
	return nil
}

// bidiControl reports the characters that reorder displayed text: embeddings, overrides, isolates and marks.
func bidiControl(r rune) bool {
	return r >= '\u202a' && r <= '\u202e' || r >= '\u2066' && r <= '\u2069' || r == '\u200e' || r == '\u200f' || r == '\u061c'
}

// attendeeList checks attendees: parsed, one entry per address, at most the connection's max_attendees.
func attendeeList(ctx kit.Ctx, in []string) ([]address, error) {
	most, err := maxAttendees(ctx)
	if err != nil {
		return nil, err
	}
	var out []address
	seen := map[string]bool{}
	for i, s := range in {
		a, err := parseAddress(s)
		if err != nil {
			return nil, invalidInput("input.attendees[" + strconv.Itoa(i) + "]: " + err.Error())
		}
		if !seen[a.canonical()] {
			seen[a.canonical()] = true
			out = append(out, a)
		}
	}
	if len(out) > most {
		return nil, invalidInput("input.attendees: at most " + strconv.Itoa(most) + " (the connection's max_attendees)")
	}
	return out, nil
}

func attendeesWire(as []address) []map[string]string {
	out := make([]map[string]string, 0, len(as))
	for _, a := range as {
		m := map[string]string{"email": a.canonical()}
		if a.Name != "" {
			m["displayName"] = a.Name
		}
		out = append(out, m)
	}
	return out
}

func attendeeRuleFields(as []string) map[string][]string {
	return map[string][]string{attendeeTarget: append([]string{}, as...)}
}

var attendeeTargets = kit.Targets{"calendar": canonicalCalendar, "attendees": canonicalAddress, "removed_attendees": canonicalAddress,
	attendeeTarget: canonicalAddress}

// createPlan is a checked create.
type createPlan struct {
	cal        string
	start, end when
	attendees  []address
	send       string
	body       map[string]any
}

func planCreate(ctx kit.Ctx, in EventCreateIn) (createPlan, error) {
	cal, err := canonicalCalendar(ctx, in.Calendar)
	if err != nil {
		return createPlan{}, err
	}
	if strings.TrimSpace(in.Summary) == "" {
		return createPlan{}, invalidInput("input.summary: must not be blank")
	}
	longest, err := maxBodyChars(ctx)
	if err != nil {
		return createPlan{}, err
	}
	for _, c := range []struct {
		name, v string
		multi   bool
	}{{"summary", in.Summary, false}, {"description", in.Description, true}, {"location", in.Location, false}} {
		if err := checkText(c.name, c.v, longest, c.multi); err != nil {
			return createPlan{}, err
		}
	}
	s, e, err := span(in.Start, in.End)
	if err != nil {
		return createPlan{}, err
	}
	if in.TimeZone != "" && validTimeZone(in.TimeZone) == "" {
		return createPlan{}, invalidInput("input.time_zone: not a time zone name")
	}
	as, err := attendeeList(ctx, in.Attendees)
	if err != nil {
		return createPlan{}, err
	}
	send, ok := sendUpdatesValues[in.SendUpdates]
	if !ok {
		return createPlan{}, invalidInput("input.send_updates: all, external_only or none")
	}
	body := map[string]any{"summary": in.Summary, "start": s.wire(in.TimeZone), "end": e.wire(in.TimeZone)}
	if in.Description != "" {
		body["description"] = normalizeNewlines(in.Description)
	}
	if in.Location != "" {
		body["location"] = in.Location
	}
	if len(as) > 0 {
		body["attendees"] = attendeesWire(as)
	}
	return createPlan{cal: cal, start: s, end: e, attendees: as, send: send, body: body}, nil
}

// inviteNotes are the risk notes of a write that reaches attendees.
func inviteNotes(verb string, n int, send string) []string {
	if n == 0 {
		return []string{"Changes this account's calendar only; nobody is invited."}
	}
	switch send {
	case "none":
		return []string{strconv.Itoa(n) + " attendee(s) are listed but get no mail now; they see the event in their calendars."}
	case "externalOnly":
		return []string{"Mails " + verb + " to attendees outside your organisation only, as this account."}
	}
	return []string{"Mails " + verb + " to " + strconv.Itoa(n) + " attendee(s) as this account; sent mail can't be recalled."}
}

func attendeeLine(as []address) string {
	parts := make([]string, len(as))
	for i, a := range as {
		parts[i] = a.canonical()
		if a.Name != "" {
			parts[i] += " (" + a.Name + ")"
		}
	}
	return strings.Join(parts, ", ")
}

// lookalikeNotes calls out attendees whose display name shows a different mail address, as the mail send preview
// does: the invitation goes to the address, not to the one in the name.
func lookalikeNotes(as []address) []string {
	var notes []string
	for _, a := range as {
		if showsOtherAddress(a.Name, a.canonical()) {
			notes = append(notes, "The display name of "+a.canonical()+" shows a different mail address; the mail goes to "+a.canonical()+".")
		}
	}
	return notes
}

// EventCreate creates an event and, by default, invites its attendees. Never retried: a timeout is an unknown
// outcome, not a second event.
var EventCreate = kit.Op[EventCreateIn, Event]{
	ID: "google.calendar.event.create", Version: 1, Title: "Create a calendar event",
	Summary:    `Create event "{summary|trim:60}" in calendar {calendar} of {connection} from {start} to {end} with {attendees}`,
	Targets:    attendeeTargets,
	RuleFields: func(in EventCreateIn) map[string][]string { return attendeeRuleFields(in.Attendees) },
	Preview: func(ctx kit.Ctx, in EventCreateIn) (kit.Preview, error) {
		p, err := planCreate(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		var b strings.Builder
		b.WriteString("Calendar: " + p.cal + "\nTitle: " + in.Summary + "\nWhen: " + p.start.String() + " to " + p.end.String() + "\n")
		if in.Location != "" {
			b.WriteString("Where: " + in.Location + "\n")
		}
		if len(p.attendees) > 0 {
			b.WriteString("Attendees: " + attendeeLine(p.attendees) + "\n")
		}
		if in.Description != "" {
			b.WriteString("\n" + normalizeNewlines(in.Description))
		}
		notes := append(inviteNotes("invitations", len(p.attendees), p.send), lookalikeNotes(p.attendees)...)
		return kit.Preview{After: b.String(), Text: b.String(), RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in EventCreateIn) (Event, error) {
		p, err := planCreate(ctx, in)
		if err != nil {
			return Event{}, err
		}
		sz, err := eventSizesOf(ctx) // before the write: a stored setting that isn't a count sends nothing
		if err != nil {
			return Event{}, err
		}
		if kit.ByTool(ctx) {
			return createEventByTool(ctx, in, p, sz)
		}
		var raw gcalEvent
		req := ctx.Request("POST", routeEvents, kit.Path(p.cal), kit.Query("sendUpdates", p.send), kit.JSON(p.body))
		if err := do(ctx, req, &raw); err != nil {
			return Event{}, err
		}
		if !validEventID(raw.ID) {
			return Event{}, kit.ErrUpstreamBody
		}
		return projectEvent(&raw, sz), nil
	},
}

// --- google.calendar.event.update ---

// EventUpdateIn changes fields of an event; fields left out stay as they are.
type EventUpdateIn struct {
	Calendar    string    `json:"calendar" kelso:"summary,target" doc:"Calendar id: primary or one from google.calendar.list." jsonschema:"minLength=1,maxLength=320,pattern=^(primary|[A-Za-z0-9._+#-]+@[A-Za-z0-9._-]+)$"`
	Event       string    `json:"event" kelso:"summary" doc:"Event id." jsonschema:"minLength=1,maxLength=1024,pattern=^[A-Za-z0-9_-]+$"`
	Summary     *string   `json:"summary,omitempty" kelso:"summary_trim=60,free_text" doc:"New title."`
	Description *string   `json:"description,omitempty" kelso:"free_text" doc:"New description (plain text); empty clears it."`
	Location    *string   `json:"location,omitempty" kelso:"free_text" doc:"New location; empty clears it."`
	Start       string    `json:"start,omitempty" kelso:"summary" doc:"New start, as for create; give start and end together." jsonschema:"maxLength=40"`
	End         string    `json:"end,omitempty" kelso:"summary" doc:"New end, as for create." jsonschema:"maxLength=40"`
	Attendees   *[]string `json:"attendees,omitempty" kelso:"summary,target" doc:"The full attendee list after the change (replaces the old one; keep the people who stay). Required when the change mails anyone (send_updates all or external_only) and the event has attendees: pass the current list to leave it as it is." jsonschema:"maxLength=400,pattern=^(((\\x22[^\\x00-\\x1f\\x7f\\x22\\x5c]+\\x22|[^\\x00-\\x1f\\x7f<>\\x22\\x5c]+) )?<[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+>|[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+)$"`
	Removed     []string  `json:"removed_attendees,omitempty" kelso:"summary,target" doc:"The attendees the new list drops (they get a cancellation by mail): required, exactly, when attendees drops anyone." jsonschema:"maxLength=400,pattern=^[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+$"`
	TimeZone    string    `json:"time_zone,omitempty" doc:"IANA time zone of a new start and end (Europe/Berlin); a series needs one." jsonschema:"maxLength=64,pattern=^[A-Za-z0-9/_+-]+$"`
	SendUpdates string    `json:"send_updates,omitempty" kelso:"summary" doc:"Who gets mail about the change: all (default), external_only or none." jsonschema:"enum=all|external_only|none"`
}

type updatePlan struct {
	cal       string
	attendees []address // nil: unchanged
	removed   []string  // canonical addresses input.removed_attendees names
	send      string
	body      map[string]any
}

func planUpdate(ctx kit.Ctx, in EventUpdateIn) (updatePlan, error) {
	cal, err := canonicalCalendar(ctx, in.Calendar)
	if err != nil {
		return updatePlan{}, err
	}
	if !validEventID(in.Event) {
		return updatePlan{}, invalidInput("input.event: not an event id")
	}
	longest, err := maxBodyChars(ctx)
	if err != nil {
		return updatePlan{}, err
	}
	body := map[string]any{}
	if in.Summary != nil {
		if strings.TrimSpace(*in.Summary) == "" {
			return updatePlan{}, invalidInput("input.summary: must not be blank")
		}
		if err := checkText("summary", *in.Summary, longest, false); err != nil {
			return updatePlan{}, err
		}
		body["summary"] = *in.Summary
	}
	if in.Description != nil {
		if err := checkText("description", *in.Description, longest, true); err != nil {
			return updatePlan{}, err
		}
		body["description"] = normalizeNewlines(*in.Description)
	}
	if in.Location != nil {
		if err := checkText("location", *in.Location, longest, false); err != nil {
			return updatePlan{}, err
		}
		body["location"] = *in.Location
	}
	switch {
	case in.Start != "" && in.End != "":
		s, e, err := span(in.Start, in.End)
		if err != nil {
			return updatePlan{}, err
		}
		if in.TimeZone != "" && validTimeZone(in.TimeZone) == "" {
			return updatePlan{}, invalidInput("input.time_zone: not a time zone name")
		}
		body["start"], body["end"] = s.wire(in.TimeZone), e.wire(in.TimeZone)
	case in.Start != "" || in.End != "":
		return updatePlan{}, invalidInput("input: give start and end together")
	case in.TimeZone != "":
		return updatePlan{}, invalidInput("input.time_zone: give it with a new start and end")
	}
	p := updatePlan{cal: cal}
	if in.Attendees != nil {
		as, err := attendeeList(ctx, *in.Attendees)
		if err != nil {
			return updatePlan{}, err
		}
		p.attendees = as
		if p.attendees == nil {
			p.attendees = []address{}
		}
		body["attendees"] = attendeesWire(as)
	}
	for i, r := range in.Removed {
		a, err := parseAddress(r)
		if err != nil || a.Name != "" {
			return updatePlan{}, invalidInput("input.removed_attendees[" + strconv.Itoa(i) + "]: not a mail address")
		}
		if !slices.Contains(p.removed, a.canonical()) {
			p.removed = append(p.removed, a.canonical())
		}
	}
	if len(p.removed) > 0 && in.Attendees == nil {
		return updatePlan{}, invalidInput("input.removed_attendees: give the new list in attendees too")
	}
	if len(body) == 0 {
		return updatePlan{}, invalidInput("input: nothing to change")
	}
	send, ok := sendUpdatesValues[in.SendUpdates]
	if !ok {
		return updatePlan{}, invalidInput("input.send_updates: all, external_only or none")
	}
	p.send, p.body = send, body
	return p, nil
}

// mailedBy checks an update against the event it changes (its attendees as a declared read of
// google.calendar.event.get returns them, every one: readEvent) and returns who the change mails: everyone on
// the new list and everyone it removes (a cancellation), except the account itself; nobody when send_updates is
// none. The policy decided on the attendee rule field, which the input alone makes (attendees and
// removed_attendees), so the input must name everyone the change mails: an update that would mail the event's
// attendees without listing them, or that drops someone removed_attendees doesn't name (or names someone it
// doesn't drop), is refused as a conflict with the event as it is now.
func mailedBy(p updatePlan, cur []Attendee) (stay, removed []string, err error) {
	current := map[string]bool{}
	for _, a := range cur {
		if a.Self {
			continue
		}
		if a.Email == "" {
			// The service would still mail this attendee, but the input can't name them: refuse, never skip.
			return nil, nil, &kit.CallError{Code: problem.Conflict,
				Reason: "the event has an attendee whose address kelso can't read; change it in the calendar"}
		}
		current[a.Email] = true
	}
	if p.attendees == nil {
		if len(current) > 0 && p.send != "none" {
			return nil, nil, &kit.CallError{Code: problem.Conflict,
				Reason: "the change mails the event's attendees: list them in attendees (the current list to keep it), or set send_updates to none"}
		}
		for e := range current {
			stay = append(stay, e)
		}
		slices.Sort(stay)
		return stay, nil, nil
	}
	next := map[string]bool{}
	for _, a := range p.attendees {
		next[a.canonical()] = true
		stay = append(stay, a.canonical())
	}
	for e := range current {
		if !next[e] {
			removed = append(removed, e)
		}
	}
	slices.Sort(removed)
	named := slices.Clone(p.removed)
	slices.Sort(named)
	if !slices.Equal(removed, named) {
		drops := strings.Join(removed, ", ")
		if drops == "" {
			drops = "nobody"
		}
		return nil, nil, &kit.CallError{Code: problem.Conflict,
			Reason: "removed_attendees must name exactly the attendees the new list drops: " + drops}
	}
	return stay, removed, nil
}

// eventNow is what a write's checks go by: the event as it is just before the write.
type eventNow struct {
	Status, Organizer string
	Attendees         []Attendee // every one, with addresses as calendarEmail reads them ("" for one it can't)
	ETag              string     // "" by the tool, which has none
}

// ifMatch makes a write apply only to the event version etag (a 412 answer is conflict); no etag sets nothing.
func ifMatch(etag string) kit.RequestOption {
	if etag == "" {
		return func(*kit.Request) {}
	}
	return kit.Header("If-Match", etag)
}

// readEvent reads the event a write changes as a declared read of google.calendar.event.get (the manifest's reads): for the checks
// in Run and the plan, which op code decides on. cal is canonical. By the tool it is the read op itself (readEventByTool).
func readEvent(ctx kit.Ctx, cal, event string) (eventNow, error) {
	if kit.ByTool(ctx) {
		return readEventByTool(ctx, cal, event)
	}
	var raw gcalEvent
	if err := read(ctx, EventGet.ID, ctx.Request("GET", routeEvent, kit.Path(cal, event)), &raw); err != nil {
		return eventNow{}, err
	}
	if !validEventID(raw.ID) {
		return eventNow{}, kit.ErrUpstreamBody
	}
	out := eventNow{Status: raw.Status, ETag: raw.ETag}
	if raw.Organizer != nil {
		out.Organizer = calendarEmail(raw.Organizer.Email)
	}
	for _, a := range raw.Attendees {
		out.Attendees = append(out.Attendees, Attendee{Email: calendarEmail(a.Email), Self: a.Self})
	}
	return out, nil
}

// previewEvent reads the event for a preview: google.calendar.event.get itself as a declared op read (kit.ReadOp),
// so the gateway screens what the approver sees as that op's output (its field map, the connection's data rules).
// The answer may be screened (an address masked, a text withheld), so a preview shows it and decides nothing on it:
// the checks run in Run (and in the plan of a held call) on readEvent.
func previewEvent(ctx kit.Ctx, cal, event string) (Event, error) {
	var e Event
	err := kit.ReadOp(ctx, EventGet.ID, EventGetIn{Calendar: cal, Event: event, View: kit.View{Fields: kit.FieldsFull}}, &e)
	return e, err
}

// previewMailed is who an update mails as far as a preview can tell from the screened event: everyone on the new
// list (or the current attendees when the list stays), and the current attendees the new list drops. Unlike
// mailedBy it refuses nothing; Run's check does.
func previewMailed(p updatePlan, before Event) (stay, removed []string) {
	current := []string{}
	for _, a := range before.Attendees {
		if !a.Self && a.Email != "" && !slices.Contains(current, a.Email) {
			current = append(current, a.Email)
		}
	}
	if p.attendees == nil {
		slices.Sort(current)
		return current, nil
	}
	next := map[string]bool{}
	for _, a := range p.attendees {
		next[a.canonical()] = true
		stay = append(stay, a.canonical())
	}
	for _, e := range current {
		if !next[e] {
			removed = append(removed, e)
		}
	}
	slices.Sort(removed)
	return stay, removed
}

// renderEvent is the approver's view of an event's fields.
func renderEvent(e Event) string {
	var b strings.Builder
	b.WriteString("Title: " + e.Summary + "\n")
	b.WriteString("When: " + whenText(e.Start) + " to " + whenText(e.End) + "\n")
	if e.Location != "" {
		b.WriteString("Where: " + e.Location + "\n")
	}
	if len(e.Recurrence) > 0 {
		b.WriteString("Repeats: " + strings.Join(e.Recurrence, "; ") + "\n")
	}
	if e.Recurring != "" {
		b.WriteString("Occurrence of series: " + e.Recurring + "\n")
	}
	if len(e.Attendees) > 0 {
		parts := make([]string, len(e.Attendees))
		for i, a := range e.Attendees {
			parts[i] = a.Email
		}
		b.WriteString("Attendees: " + strings.Join(parts, ", ") + "\n")
	}
	if e.Description != "" {
		b.WriteString("\n" + e.Description)
	}
	return b.String()
}

func whenText(t EventTime) string {
	if t.Date != "" {
		return t.Date + " (all day)"
	}
	return t.DateTime
}

// EventUpdate changes an event. Repeating it gives the same event. It reads the event through declared reads of
// google.calendar.event.get (the manifest's reads), never under its own grant: the preview reads it as that op
// (previewEvent, screened as its output) for the Before view, and Run reads it first (readEvent) so the people it
// mails are checked against what the policy saw (mailedBy) before the PATCH, the call's only request of its own.
var EventUpdate = kit.Op[EventUpdateIn, Event]{
	ID: "google.calendar.event.update", Version: 1, Title: "Change a calendar event",
	Summary: `Change event {event} of calendar {calendar} in {connection}: "{summary|trim:60}" {start} {end} attendees {attendees} removing {removed_attendees}`,
	Targets: attendeeTargets,
	RuleFields: func(in EventUpdateIn) map[string][]string {
		var all []string
		if in.Attendees != nil {
			all = append(all, *in.Attendees...)
		}
		all = append(all, in.Removed...)
		if len(all) == 0 {
			return nil
		}
		return attendeeRuleFields(all)
	},
	Preview: func(ctx kit.Ctx, in EventUpdateIn) (kit.Preview, error) {
		p, err := planUpdate(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		before, err := previewEvent(ctx, p.cal, in.Event)
		if err != nil {
			return kit.Preview{}, err
		}
		stay, removed := previewMailed(p, before)
		var notes []string
		if _, _, err := mailedBy(p, before.Attendees); err != nil {
			// What Run will refuse, as far as the screened event shows; Run decides on the event itself.
			var ce *kit.CallError
			if errors.As(err, &ce) {
				notes = append(notes, "As the event reads now, the change is refused: "+ce.Reason+".")
			}
		}
		after := before
		if in.Summary != nil {
			after.Summary = oneLine(*in.Summary)
		}
		if in.Description != nil {
			after.Description = normalizeNewlines(*in.Description)
		}
		if in.Location != nil {
			after.Location = oneLine(*in.Location)
		}
		if in.Start != "" {
			s, e, _ := span(in.Start, in.End)
			after.Start, after.End = EventTime{Date: s.date, DateTime: s.dateTime}, EventTime{Date: e.date, DateTime: e.dateTime}
		}
		if p.attendees != nil {
			after.Attendees = make([]Attendee, len(p.attendees))
			old := map[string]bool{}
			for _, a := range before.Attendees {
				old[a.Email] = true
			}
			for i, a := range p.attendees {
				after.Attendees[i] = Attendee{Email: a.canonical(), Name: a.Name}
				if !old[a.canonical()] {
					notes = append(notes, "Invites "+a.canonical()+", who isn't invited yet.")
				}
			}
			notes = append(notes, lookalikeNotes(p.attendees)...)
		}
		for _, e := range removed {
			if p.send == "none" {
				notes = append(notes, "Removes "+e+" from the event, without mail.")
			} else {
				notes = append(notes, "Removes "+e+"; they get a cancellation by mail.")
			}
		}
		switch {
		case len(before.Recurrence) > 0 && before.Recurring == "":
			notes = append(notes, "Changes every occurrence of the series, past and future.")
		case before.Recurring != "":
			notes = append(notes, "Changes this occurrence only, not the rest of series "+before.Recurring+".")
		}
		notes = append(inviteNotes("the change", len(stay)+len(removed), p.send), notes...)
		if kit.ByTool(ctx) {
			notes = append(notes, gapNote)
		}
		return kit.Preview{Before: renderEvent(before), After: renderEvent(after), RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in EventUpdateIn) (Event, error) {
		p, err := planUpdate(ctx, in)
		if err != nil {
			return Event{}, err
		}
		sz, err := eventSizesOf(ctx)
		if err != nil {
			return Event{}, err
		}
		cur, err := readEvent(ctx, p.cal, in.Event)
		if err != nil {
			return Event{}, err
		}
		if _, _, err := mailedBy(p, cur.Attendees); err != nil {
			return Event{}, err
		}
		if kit.ByTool(ctx) {
			return updateEventByTool(ctx, in, p, cur, sz)
		}
		var raw gcalEvent
		// If-Match: the PATCH applies only to the event version mailedBy checked; an edit in between (an attendee
		// added that an explicit list would drop and mail) is 412, conflict, and nothing is sent.
		req := ctx.Request("PATCH", routeEvent, kit.Path(p.cal, in.Event), kit.Query("sendUpdates", p.send), kit.JSON(p.body),
			ifMatch(cur.ETag))
		if err := do(ctx, req, &raw); err != nil {
			return Event{}, err
		}
		if !validEventID(raw.ID) {
			return Event{}, kit.ErrUpstreamBody
		}
		return projectEvent(&raw, sz), nil
	},
}

// --- google.calendar.event.respond ---

// EventRespondIn answers an invitation as the connection's account.
type EventRespondIn struct {
	Calendar    string `json:"calendar" kelso:"summary,target" doc:"Calendar id: primary or one from google.calendar.list." jsonschema:"minLength=1,maxLength=320,pattern=^(primary|[A-Za-z0-9._+#-]+@[A-Za-z0-9._-]+)$"`
	Event       string `json:"event" kelso:"summary" doc:"Event id of the invitation." jsonschema:"minLength=1,maxLength=1024,pattern=^[A-Za-z0-9_-]+$"`
	Response    string `json:"response" kelso:"summary" doc:"The answer: accepted, declined or tentative." jsonschema:"enum=accepted|declined|tentative"`
	Organizer   string `json:"organizer" kelso:"summary,target" doc:"The organizer's address, as google.calendar.event.get shows it: the answer goes to them, so policy sees them as the attendee rule field." jsonschema:"minLength=3,maxLength=320,pattern=^[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+$"`
	SendUpdates string `json:"send_updates,omitempty" kelso:"summary" doc:"Tell the organizer by mail: all (default) or none." jsonschema:"enum=all|none"`
}

var wireResponses = map[string]string{"accepted": "accepted", "declined": "declined", "tentative": "tentative"}

// respondInput checks an answer's input and returns the canonical calendar and the organizer it names.
func respondInput(ctx kit.Ctx, in EventRespondIn) (cal, organizer string, err error) {
	if _, ok := wireResponses[in.Response]; !ok {
		return "", "", invalidInput("input.response: accepted, declined or tentative")
	}
	if in.SendUpdates != "" && in.SendUpdates != "all" && in.SendUpdates != "none" {
		return "", "", invalidInput("input.send_updates: all or none")
	}
	org, err := parseAddress(in.Organizer)
	if err != nil || org.Name != "" {
		return "", "", invalidInput("input.organizer: not a mail address")
	}
	if cal, err = canonicalCalendar(ctx, in.Calendar); err != nil {
		return "", "", err
	}
	if !validEventID(in.Event) {
		return "", "", invalidInput("input.event: not an event id")
	}
	return cal, org.canonical(), nil
}

// respondPlan checks an answer against the event, read as a declared read of google.calendar.event.get
// (readEvent): the account must be an attendee and input.organizer the event's organizer (the person the answer
// reaches, whom the policy saw). It returns the calendar, the account's own attendee address and the version (etag)
// of the event it checked.
func respondPlan(ctx kit.Ctx, in EventRespondIn) (cal, self, etag string, err error) {
	cal, org, err := respondInput(ctx, in)
	if err != nil {
		return "", "", "", err
	}
	raw, err := readEvent(ctx, cal, in.Event)
	if err != nil {
		return "", "", "", err
	}
	for _, a := range raw.Attendees {
		if a.Self {
			self = a.Email
			if self == "" {
				return "", "", "", kit.ErrUpstreamBody
			}
			break
		}
	}
	if self == "" {
		return "", "", "", &kit.CallError{Code: problem.Conflict, Reason: "this account is not an attendee of the event"}
	}
	if raw.Organizer != org {
		return "", "", "", &kit.CallError{Code: problem.Conflict, Reason: "input.organizer is not the event's organizer"}
	}
	return cal, self, raw.ETag, nil
}

// EventRespond answers an invitation. Repeating it gives the same answer. It reads the event through declared reads
// of google.calendar.event.get, as EventUpdate does: the preview as that op (screened) for the current answer, Run
// with respondPlan's checks before the PATCH. The answer is a patch of the account's
// own attendee entry only (attendeesOmitted), so the rest of the list is never rewritten from a possibly stale or
// partial read. The broker can't tell this patch from google.calendar.event.update's (same route; it doesn't check
// bodies), so the manifest gives both risk 3.
var EventRespond = kit.Op[EventRespondIn, Event]{
	ID: "google.calendar.event.respond", Version: 1, Title: "Answer a calendar invitation",
	Summary: "Answer {response} to event {event} of calendar {calendar} in {connection}, organized by {organizer}",
	Targets: kit.Targets{"calendar": canonicalCalendar, "organizer": canonicalAddress, attendeeTarget: canonicalAddress},
	RuleFields: func(in EventRespondIn) map[string][]string {
		return attendeeRuleFields([]string{in.Organizer})
	},
	Preview: func(ctx kit.Ctx, in EventRespondIn) (kit.Preview, error) {
		cal, org, err := respondInput(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		e, err := previewEvent(ctx, cal, in.Event)
		if err != nil {
			return kit.Preview{}, err
		}
		before, invited := "no answer", false
		for _, a := range e.Attendees {
			if a.Self {
				before, invited = a.Response, true
			}
		}
		// The organizer as the input names them (the policy decided on it, Run checks it against the event): the
		// screened read may mask the event's own copy.
		notes := []string{"The organizer " + org + " sees the answer."}
		if in.SendUpdates != "none" {
			notes = append(notes, "Mails the answer to the organizer "+org+" as this account.")
		}
		if e.Recurring == "" && len(e.Recurrence) > 0 {
			notes = append(notes, "Answers for every occurrence of the series.")
		}
		if !invited {
			notes = append(notes, "The event as read doesn't list this account as an attendee: the answer is refused unless it is.")
		}
		if kit.ByTool(ctx) {
			notes = append(notes, gapNote)
		}
		return kit.Preview{Before: before, After: in.Response, Text: renderEvent(e), RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in EventRespondIn) (Event, error) {
		cal, self, etag, err := respondPlan(ctx, in)
		if err != nil {
			return Event{}, err
		}
		sz, err := eventSizesOf(ctx)
		if err != nil {
			return Event{}, err
		}
		send := "all"
		if in.SendUpdates == "none" {
			send = "none"
		}
		if kit.ByTool(ctx) {
			return eventWriteByTool(ctx, toolRespond, map[string]any{"calendarId": cal, "eventId": in.Event,
				"responseStatus": wireResponses[in.Response], "notificationLevel": notificationLevels[send]}, sz)
		}
		body := map[string]any{"attendeesOmitted": true,
			"attendees": []map[string]string{{"email": self, "responseStatus": wireResponses[in.Response]}}}
		var out gcalEvent
		// If-Match: only the event version respondPlan checked (attendee, organizer) is answered.
		req := ctx.Request("PATCH", routeEvent, kit.Path(cal, in.Event), kit.Query("sendUpdates", send), kit.JSON(body),
			ifMatch(etag))
		if err := do(ctx, req, &out); err != nil {
			return Event{}, err
		}
		if !validEventID(out.ID) {
			return Event{}, kit.ErrUpstreamBody
		}
		return projectEvent(&out, sz), nil
	},
}

// --- google.calendar.event.delete ---

// EventDeleteIn deletes an event. By default nobody is mailed (send_updates none); a cancellation mailed to the
// attendees must name them.
type EventDeleteIn struct {
	Calendar    string   `json:"calendar" kelso:"summary,target" doc:"Calendar id: primary or one from google.calendar.list." jsonschema:"minLength=1,maxLength=320,pattern=^(primary|[A-Za-z0-9._+#-]+@[A-Za-z0-9._-]+)$"`
	Event       string   `json:"event" kelso:"summary" doc:"Event id." jsonschema:"minLength=1,maxLength=1024,pattern=^[A-Za-z0-9_-]+$"`
	SendUpdates string   `json:"send_updates,omitempty" kelso:"summary" doc:"Who gets a cancellation by mail: none (default), all or external_only." jsonschema:"enum=all|external_only|none"`
	Attendees   []string `json:"attendees,omitempty" kelso:"summary,target" doc:"With send_updates all or external_only: every attendee of the event besides this account, exactly (they get the cancellation). Leave it out with none." jsonschema:"maxLength=320,pattern=^[A-Za-z0-9!#$%&'*+/=?^_\\x60{|}~.-]+@[A-Za-z0-9.-]+$"`
}

// deleteSendValues maps the input's send_updates to the service's sendUpdates; unlike the other writes the default
// is none.
var deleteSendValues = map[string]string{"": "none", "none": "none", "all": "all", "external_only": "externalOnly"}

type deletePlan struct {
	cal       string
	send      string
	attendees []string // canonical, sorted
}

func planDelete(ctx kit.Ctx, in EventDeleteIn) (deletePlan, error) {
	cal, err := canonicalCalendar(ctx, in.Calendar)
	if err != nil {
		return deletePlan{}, err
	}
	if !validEventID(in.Event) {
		return deletePlan{}, invalidInput("input.event: not an event id")
	}
	send, ok := deleteSendValues[in.SendUpdates]
	if !ok {
		return deletePlan{}, invalidInput("input.send_updates: none, all or external_only")
	}
	p := deletePlan{cal: cal, send: send}
	for i, s := range in.Attendees {
		a, err := parseAddress(s)
		if err != nil || a.Name != "" {
			return deletePlan{}, invalidInput("input.attendees[" + strconv.Itoa(i) + "]: not a mail address")
		}
		if !slices.Contains(p.attendees, a.canonical()) {
			p.attendees = append(p.attendees, a.canonical())
		}
	}
	most, err := maxAttendees(ctx)
	if err != nil {
		return deletePlan{}, err
	}
	if len(p.attendees) > most {
		return deletePlan{}, invalidInput("input.attendees: at most " + strconv.Itoa(most) + " (the connection's max_attendees)")
	}
	if send == "none" && len(p.attendees) > 0 {
		return deletePlan{}, invalidInput("input.attendees: only with send_updates all or external_only (none mails nobody)")
	}
	slices.Sort(p.attendees)
	return p, nil
}

// accountOf is the connection's account address: as the broker reported it, else the event's own attendee or
// organizer marked self; "" when none says.
func accountOf(ctx kit.Ctx, e Event) string {
	if a := ctx.Connection().Account; a != "" {
		return strings.ToLower(a)
	}
	for _, a := range e.Attendees {
		if a.Self && a.Email != "" {
			return a.Email
		}
	}
	if e.Organizer.Self {
		return e.Organizer.Email
	}
	return ""
}

// googleMailDomains are the domains of Google accounts outside Workspace.
var googleMailDomains = []string{"gmail.com", "googlemail.com"}

// externalNote says who a cancellation with send_updates external_only may mail. Google mails only the guests who
// don't use Google Calendar, which kelso can't see; it leaves out the attendees who surely do (Gmail addresses, and
// addresses in the account's own domain, a Google Workspace or Gmail domain) and lists the rest as the ones who may
// get it. The input still names every attendee, so the policy decides on all of them.
func externalNote(account string, attendees []string) string {
	own := ""
	if i := strings.LastIndexByte(account, '@'); i >= 0 {
		own = strings.ToLower(account[i+1:])
	}
	var may []string
	for _, a := range attendees {
		d := strings.ToLower(a[strings.LastIndexByte(a, '@')+1:])
		if d == own || slices.Contains(googleMailDomains, d) {
			continue
		}
		may = append(may, a)
	}
	if len(may) == 0 {
		return "Mails a cancellation only to attendees who don't use Google Calendar: every attendee has a Google address, so likely nobody."
	}
	return "Mails a cancellation, as this account, only to the attendees who don't use Google Calendar; these may get it: " +
		strings.Join(may, ", ") + "."
}

// cancelledBy checks a delete against the event's attendees (every one, as a declared read of
// google.calendar.event.get returns them) and returns who the cancellation mails: nobody with send_updates none;
// otherwise every attendee besides the account, whom the input must name exactly, since the policy decided on the
// attendee rule field the input makes. A delete that would mail people the input doesn't name, or names people it
// wouldn't mail, is refused as a conflict with the event as it is now.
func cancelledBy(p deletePlan, cur []Attendee) ([]string, error) {
	if p.send == "none" {
		return nil, nil
	}
	var current []string
	for _, a := range cur {
		if a.Self {
			continue
		}
		if a.Email == "" {
			return nil, &kit.CallError{Code: problem.Conflict,
				Reason: "the event has an attendee whose address kelso can't read; delete it with send_updates none or in the calendar"}
		}
		if !slices.Contains(current, a.Email) {
			current = append(current, a.Email)
		}
	}
	slices.Sort(current)
	if !slices.Equal(current, p.attendees) {
		who := strings.Join(current, ", ")
		if who == "" {
			who = "nobody"
		}
		return nil, &kit.CallError{Code: problem.Conflict,
			Reason: "attendees must name exactly the event's attendees, who get the cancellation: " + who + " (or set send_updates to none)"}
	}
	return current, nil
}

// EventDelete deletes an event (Google keeps it in the calendar's bin for 30 days, where its owner can restore it).
// The verb is delete, so it is destructive: a floor op, decided by a person. It is outward when it mails a
// cancellation (send_updates all or external_only; the default none mails nobody), and then the attendees are the
// rule field attendee, named by the input and checked against the event in Run. It reads the event through declared
// reads of google.calendar.event.get: the preview as that op (screened) for the title, time and attendees the
// approver sees, Run (readEvent) for the check and the version (etag) its DELETE carries as If-Match, so an event
// changed after the check is not deleted (conflict) and mails nobody. An event already deleted is already_gone.
var EventDelete = kit.Op[EventDeleteIn, Deleted]{
	ID: "google.calendar.event.delete", Version: 1, Title: "Delete a calendar event",
	Summary: "Delete event {event} of calendar {calendar} in {connection} (cancellation mail: {send_updates}, to {attendees})",
	Targets: kit.Targets{"calendar": canonicalCalendar, "attendees": canonicalAddress, attendeeTarget: canonicalAddress},
	RuleFields: func(in EventDeleteIn) map[string][]string {
		if len(in.Attendees) == 0 {
			return nil
		}
		return attendeeRuleFields(in.Attendees)
	},
	Preview: func(ctx kit.Ctx, in EventDeleteIn) (kit.Preview, error) {
		p, err := planDelete(ctx, in)
		if err != nil {
			return kit.Preview{}, err
		}
		e, err := previewEvent(ctx, p.cal, in.Event)
		if err != nil {
			return kit.Preview{}, err
		}
		if e.Status == "cancelled" {
			return kit.Preview{Text: "Event " + in.Event + " is deleted already; the delete changes nothing.",
				RiskNotes: []string{"The event is deleted already."}}, nil
		}
		text := renderEvent(e)
		var notes []string
		switch p.send {
		case "none":
			n := 0
			for _, a := range e.Attendees {
				if !a.Self {
					n++
				}
			}
			switch {
			case n > 0 && e.Organizer.Self:
				notes = append(notes, strconv.Itoa(n)+" attendee(s) get no cancellation by mail, but the event is still removed "+
					"from their calendars: this account organizes it, so deleting it cancels it for everyone.")
			case n > 0:
				notes = append(notes, strconv.Itoa(n)+" attendee(s) get no cancellation by mail.")
			default:
				notes = append(notes, "Mails nobody.")
			}
		case "externalOnly":
			notes = append(notes, externalNote(accountOf(ctx, e), p.attendees))
		default:
			notes = append(notes, "Mails a cancellation to "+strconv.Itoa(len(p.attendees))+" attendee(s) as this account: "+strings.Join(p.attendees, ", ")+"; sent mail can't be recalled.")
		}
		if _, err := cancelledBy(p, e.Attendees); err != nil {
			// What Run will refuse, as far as the screened event shows; Run decides on the event itself.
			var ce *kit.CallError
			if errors.As(err, &ce) {
				notes = append(notes, "As the event reads now, the delete is refused: "+ce.Reason+".")
			}
		}
		switch {
		case len(e.Recurrence) > 0 && e.Recurring == "":
			notes = append(notes, "Deletes every occurrence of the series, past and future.")
		case e.Recurring != "":
			notes = append(notes, "Deletes this occurrence only, not the rest of series "+e.Recurring+".")
		}
		if e.Organizer.Email != "" && !e.Organizer.Self {
			notes = append(notes, "This account is not the organizer ("+e.Organizer.Email+"): the event leaves this calendar; the organizer's event stays.")
		}
		if kit.ByTool(ctx) {
			notes = append(notes, gapNote)
		}
		notes = append(notes, "The calendar keeps deleted events in its bin for 30 days, where they can be restored.")
		return kit.Preview{Before: text, Text: "Deletes this event:\n" + text, RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in EventDeleteIn) (Deleted, error) {
		p, err := planDelete(ctx, in)
		if err != nil {
			return Deleted{}, err
		}
		cur, err := readEvent(ctx, p.cal, in.Event)
		if err != nil {
			return deleted(err)
		}
		if cur.Status == "cancelled" {
			return Deleted{AlreadyGone: true}, nil
		}
		if _, err := cancelledBy(p, cur.Attendees); err != nil {
			return Deleted{}, err
		}
		if kit.ByTool(ctx) {
			return deleted(callTool(ctx, toolDeleteEvent, map[string]any{"calendarId": p.cal, "eventId": in.Event,
				"notificationLevel": notificationLevels[p.send]}, nil))
		}
		// If-Match: only the event version cancelledBy checked is deleted; an edit in between (an attendee added who
		// would get a cancellation the input doesn't name) is 412, conflict, and nothing is sent.
		err = do(ctx, ctx.Request("DELETE", routeEvent, kit.Path(p.cal, in.Event), kit.Query("sendUpdates", p.send), ifMatch(cur.ETag)), nil)
		return deleted(err)
	},
}
