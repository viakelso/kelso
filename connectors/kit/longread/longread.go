// Package longread is the shared part of every long read (39-long-reads.md): a read of everything written in a place
// since a time, page by page. A connector brings a Reader, which knows the service's lists and their order. Read keeps
// the position in the page's cursor, ends a page at its bounds, carries what may be missing to the last page, and
// gives the place to go on from.
//
// The Reader's position S is its own, as JSON: times and ids, never a cursor of the service. Read stores it with
// everything the page gave out, so what was read ahead and not given out is read again by the next page.
package longread

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// The bounds of one page (39 One page).
const (
	DefaultLimit = 50
	MaxLimit     = 100
	MaxRequests  = 20
	// StartWindow is how long after the page began a request may still start.
	StartWindow = 10 * time.Second
	// Tolerance is how far covered_until stays behind the clock: for a message the service shows late, and for clocks
	// that differ a little.
	Tolerance = 2 * time.Minute
)

// Input is what every long read takes beside its place.
type Input struct {
	Since  string `json:"since,omitempty" kelso:"summary" doc:"Read what was written since this time (RFC 3339). Give either since or resume." jsonschema:"maxLength=64,format=date-time"`
	Resume string `json:"resume,omitempty" doc:"The resume of an earlier read of the same place: read on from where it ended. Give either since or resume." jsonschema:"maxLength=512"`
	kit.PageInput
}

// EndInput opts a reader into a fixed end. Readers of lists ordered by mutable change times may need to keep reading instead.
type EndInput struct {
	Until string `json:"until,omitempty" kelso:"summary" doc:"Read items written before this RFC 3339 time. The end is fixed when the read starts, no later than its clock tolerance. Leave out for that end." jsonschema:"maxLength=64,format=date-time"`
}

// EndBound is supplied by the runtime when approval fixed the end before execution.
type EndBound interface {
	ReadEnd() time.Time
}

// Place is what is read.
type Place struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// Item is one thing somebody wrote in the place.
type Item struct {
	Type              string        `json:"type"`
	ID                string        `json:"id"`
	Version           string        `json:"version,omitempty" doc:"The item's state, as in a watch event for it."`
	Kind              string        `json:"kind"`
	Parent            string        `json:"parent,omitempty" doc:"The id of the item this one belongs to."`
	Number            int           `json:"number,omitempty" doc:"The number of the issue or pull request: of the item itself, or of the one it belongs to."`
	At                time.Time     `json:"at" doc:"When it was written."`
	ChangedAt         time.Time     `json:"changed_at,omitzero" doc:"When it last changed, if the service says."`
	Author            string        `json:"author,omitempty"`
	AuthorAssociation string        `json:"author_association,omitempty" doc:"What the author is to the place, as the service says."`
	Title             string        `json:"title,omitempty"`
	Text              string        `json:"text,omitempty"`
	State             string        `json:"state,omitempty"`
	URL               string        `json:"url,omitempty"`
	Truncated         kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// Output is a page of a long read.
type Output struct {
	Place     Place     `json:"place"`
	Since     time.Time `json:"since"`
	Items     []Item    `json:"items"`
	Continues string    `json:"continues,omitempty" doc:"The id of the item whose replies or reviews go on in the next page."`
	Next      string    `json:"next,omitempty"`
	kit.PageState
	Resume       string    `json:"resume,omitempty" doc:"On the last page: pass it as resume to read on from here later."`
	CoveredUntil time.Time `json:"covered_until,omitzero" doc:"On the last page: this read gives what the service showed up to this time."`
	NotCovered   []Gap     `json:"not_covered" doc:"What this read can't show, or where it may have missed something. Take a word you don't know as: something may be missing."`
	window       Window
}

// Window returns the read's bounds and retained option for a connector's service-specific answer fields.
func (o Output) Window() Window { return o.window }

// Window is what a read covers.
type Window struct {
	Since time.Time
	// Until is the read's initial end, no later than Tolerance before the clock (or Since), kept on every page.
	Until time.Time
	// Option is the connector's own option (Reader.Option), as the read's first page had it.
	Option string
}

// Reader is one service's long read. S is its position.
type Reader[S any] struct {
	// Op is the op's id. A resume is bound to it, to the place and to the connection.
	Op    string
	Place Place
	// End opts into a fixed end, also when Until is left out. It is part of the cursor and preview.
	End *EndInput
	// Option is an input of the op that a later read from resume keeps, "" for none.
	Option string
	// OptionName is that input's name, for the approver.
	OptionName string
	// Always returns the gaps every page names, also an empty one.
	Always func(Window) []Gap
	// Begin returns the position a read starts at.
	Begin func(Window) (S, error)
	// Step does the next piece of the read: it sends requests with the Turn, gives items out and moves the position, or
	// ends the read. An error of the Turn's methods is returned as it is. After it Read may call Step again, or go on in
	// another call from the last position stored, so Step keeps nothing outside the position.
	Step func(*Turn[S]) error
}

// position is what a page's cursor holds.
type position struct {
	Since   time.Time       `json:"s"`
	Until   time.Time       `json:"u"`
	Option  string          `json:"o,omitempty"`
	State   json.RawMessage `json:"p"`
	Gaps    []Gap           `json:"g,omitempty"`
	Reasons kit.Incomplete  `json:"r,omitempty"`
}

// ending is what a resume holds.
type ending struct {
	Until  time.Time `json:"u"`
	Option string    `json:"o,omitempty"`
}

func refuse(code problem.Code, reason string) error {
	return &kit.CallError{Code: code, Reason: reason}
}

// Read reads one page.
func Read[S any](ctx kit.Ctx, in Input, r Reader[S]) (Output, error) {
	began := time.Now() // the clock of the Ctx may stand still during a call
	if l, ok := ctx.(kit.StartLimiter); ok {
		l.StartBy(began.Add(StartWindow))
	}
	pos, err := start(ctx, in, r)
	if err != nil {
		return Output{}, err
	}
	t := &Turn[S]{ctx: ctx, window: Window{Since: pos.Since, Until: pos.Until, Option: pos.Option}, fixed: r.End != nil, began: began,
		limit: kit.Limit(in.Limit, DefaultLimit, MaxLimit), state: pos.State, gaps: pos.Gaps}
	for _, reason := range pos.Reasons {
		t.page.Short(reason)
	}
	if err := t.run(r.Step, pos.State); err != nil {
		return Output{}, err
	}
	out := Output{Place: r.Place, Since: t.window.Since, Items: t.items, PageState: t.page, window: t.window}
	if r.Always != nil {
		out.NotCovered = merge(nil, r.Always(t.window))
	}
	out.NotCovered = merge(out.NotCovered, t.gaps)
	if t.ended {
		out.CoveredUntil = t.until
		out.Complete = len(out.Incomplete) == 0
		b, err := json.Marshal(ending{Until: t.until, Option: t.window.Option})
		if err != nil {
			return Output{}, err
		}
		out.Resume, err = kit.SealValue(ctx, string(b), resumeOf(r.Op, r.Place)...)
		return out, err
	}
	out.Continues = t.within
	pos.State, pos.Gaps, pos.Reasons = t.state, t.gaps, t.page.Incomplete
	b, err := json.Marshal(pos)
	if err != nil {
		return Output{}, err
	}
	if len(b) > kit.MaxServiceCursorLen {
		return Output{}, refuse(problem.Internal, "the position is too long for a cursor")
	}
	out.Next = string(b)
	return out, nil
}

func resumeOf(op string, p Place) []string { return []string{"long read", op, p.Type, p.ID} }

// Preview tells the approver what a read gives out: everything in the place since a time. It sends nothing.
func Preview[S any](ctx kit.Ctx, in Input, r Reader[S]) (kit.Preview, error) {
	in.Cursor = "" // a later page: since and resume are the read's own
	pos, err := start(ctx, in, r)
	if err != nil {
		return kit.Preview{}, err
	}
	since := pos.Since.UTC().Format(time.RFC3339)
	names := map[string]string{"place": r.Place.Type + " " + r.Place.ID, "since": since}
	text := "Reads everything written in " + names["place"] + " since " + since
	if r.End != nil {
		names["until"] = pos.Until.UTC().Format(time.RFC3339Nano)
		text += " before " + names["until"]
	}
	if r.OptionName != "" && pos.Option != "" {
		names[r.OptionName] = pos.Option
		text += ", with " + r.OptionName + " " + pos.Option
	}
	return kit.Preview{Text: text + ". kelso doesn't know how much that is.", Names: names}, nil
}

// start returns the position a page begins at: the cursor's, or the first of a new read.
func start[S any](ctx kit.Ctx, in Input, r Reader[S]) (position, error) {
	var pos position
	fail := func(err error) (position, error) { return position{}, err }
	if in.Cursor != "" {
		var state S
		if json.Unmarshal([]byte(in.Cursor), &pos) != nil || json.Unmarshal(pos.State, &state) != nil {
			return fail(kit.ErrCursorInvalid)
		}
		return pos, nil
	}
	now := time.Now()
	if c, ok := ctx.(kit.Clock); ok {
		now = c.Now()
	}
	switch {
	case (in.Since == "") == (in.Resume == ""):
		return fail(refuse(problem.InvalidInput, "give either since or resume"))
	case in.Resume != "":
		if r.Option != "" {
			return fail(refuse(problem.InvalidInput, "resume keeps the options of the read it is from: leave them out"))
		}
		v, ok, err := kit.OpenValue(ctx, in.Resume, resumeOf(r.Op, r.Place)...)
		if err != nil {
			return fail(err)
		}
		var e ending
		if !ok || json.Unmarshal([]byte(v), &e) != nil {
			return fail(refuse(problem.CursorInvalid,
				"resume is not valid for this op, connection and place: read again with since set to the last covered_until"))
		}
		pos.Since, pos.Option = e.Until, e.Option
	default:
		since, err := time.Parse(time.RFC3339, in.Since)
		if err != nil {
			return fail(refuse(problem.InvalidInput, "input.since: must be a time (RFC 3339)"))
		}
		if since.After(now.Add(Tolerance)) {
			return fail(refuse(problem.InvalidInput, "input.since: must not be in the future"))
		}
		pos.Since, pos.Option = since.UTC(), r.Option
	}
	pos.Until = notBefore(now.Add(-Tolerance).UTC(), pos.Since)
	if r.End != nil && r.End.Until != "" {
		until, err := time.Parse(time.RFC3339, r.End.Until)
		if err != nil || until.IsZero() || until.Before(pos.Since) {
			return fail(refuse(problem.InvalidInput, "input.until: must be an RFC 3339 time no earlier than since"))
		}
		if until.Before(pos.Until) {
			pos.Until = until.UTC()
		}
	}
	if bound, ok := ctx.(EndBound); ok && r.End != nil && !bound.ReadEnd().IsZero() {
		end := bound.ReadEnd()
		if end.Before(pos.Since) {
			return fail(refuse(problem.InvalidInput, "the approved end is before since"))
		}
		if end.Before(pos.Until) {
			pos.Until = end.UTC()
		}
	}
	state, err := r.Begin(Window{Since: pos.Since, Until: pos.Until, Option: pos.Option})
	if err != nil {
		return fail(err)
	}
	if pos.State, err = json.Marshal(state); err != nil {
		return fail(err)
	}
	return pos, nil
}

func notBefore(t, floor time.Time) time.Time {
	if t.Before(floor) {
		return floor
	}
	return t
}

// run calls step until the read or the page ends. first is the position the page began at.
func (t *Turn[S]) run(step func(*Turn[S]) error, first json.RawMessage) error {
	last := first
	for !t.ended {
		err := step(t)
		t.pending, t.short = nil, nil
		if t.broken != nil {
			return t.broken
		}
		if err != nil && !t.stops(err) {
			return err
		}
		if t.ended {
			return nil
		}
		if err != nil {
			if bytes.Equal(t.state, first) {
				return t.stuck(err)
			}
			return nil
		}
		if bytes.Equal(t.state, last) {
			return refuse(problem.Internal, "a step of the long read left its position as it was")
		}
		last = t.state
	}
	return nil
}

// stops reports whether err ends the page rather than the call: a bound of the page, or a budget that is empty now.
func (t *Turn[S]) stops(err error) bool {
	return errors.Is(err, errPageOver) || t.sent > 0 && kit.IsRateLimited(err)
}

// stuck is the error of a page that ended where it began: with a next to the same position, a caller would ask forever.
func (t *Turn[S]) stuck(err error) error {
	switch {
	case !errors.Is(err, errPageOver):
		return err // rate limited: the same cursor stays good
	case t.sent < MaxRequests:
		return &kit.Error{Class: kit.ErrTransient, Message: "the service was too slow for one step of the read"}
	}
	return refuse(problem.Internal, "a step of the long read needs more requests than a page may send")
}
