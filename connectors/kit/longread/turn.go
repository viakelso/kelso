package longread

import (
	"encoding/json"
	"errors"
	"slices"
	"time"

	"viakelso.com/kelso/connectors/kit"
)

// errPageOver ends a page at one of its bounds.
var errPageOver = errors.New("longread: the page is over")

// ErrItemTooLarge is Fetch's: the answer is over the connection's response limit with a single item too. The step moves
// past the item with TooLarge.
var ErrItemTooLarge = errors.New("longread: an item is too large to read")

// Turn is one page while it is read. What a step says with Sign and Short counts once the position moves on (Give,
// Withhold, TooLarge, Move, End): the next page finds the rest again.
type Turn[S any] struct {
	ctx    kit.Ctx
	window Window
	fixed  bool
	limit  int
	began  time.Time

	sent int
	size int // the last number of items an answer had room for, 0 when none was too large
	// state is the position stored last, as JSON: a step may change the value it passed on.
	state json.RawMessage
	// broken is why a position couldn't be stored or read. It fails the page.
	broken error
	// within is the item whose replies go on at state.
	within string
	items  []Item
	page   kit.PageState
	gaps   []Gap

	pending []Gap
	short   []string
	ended   bool
	until   time.Time
}

// State is the position stored last, a new value each time.
func (t *Turn[S]) State() S {
	var state S
	if err := json.Unmarshal(t.state, &state); err != nil && t.broken == nil {
		t.broken = err
	}
	return state
}

// Window is what the read covers.
func (t *Turn[S]) Window() Window { return t.window }

// Request builds a request, as kit.Ctx does.
func (t *Turn[S]) Request(method, path string, opts ...kit.RequestOption) *kit.Request {
	return t.ctx.Request(method, path, opts...)
}

// DoRaw sends a request, unless the page is over.
func (t *Turn[S]) DoRaw(req *kit.Request) (*kit.Response, error) {
	if t.broken != nil {
		return nil, t.broken
	}
	if t.sent >= MaxRequests || len(t.items) >= t.limit || time.Since(t.began) >= StartWindow {
		return nil, errPageOver
	}
	resp, err := t.ctx.DoRaw(req)
	if err == nil || !errors.Is(err, kit.ErrRateBudget) { // that request never left
		t.sent++
	}
	return resp, err
}

// Do sends a request, unless the page is over, and decodes the answer into out.
func (t *Turn[S]) Do(req *kit.Request, out any) error {
	resp, err := t.DoRaw(req)
	if err != nil {
		return err
	}
	return t.Decode(resp, out)
}

// Decode reads an answer of DoRaw into out.
func (t *Turn[S]) Decode(resp *kit.Response, out any) error { return kit.Decode(t.ctx, resp, out) }

// Fetch asks for a list of at most most items. ask sends the request (Do) for size items; when the answer is too large
// for the connection's response limit, Fetch asks for half as many, down to one. It returns the size that fitted.
func (t *Turn[S]) Fetch(most int, ask func(size int) error) (int, error) {
	size := most
	if t.size > 0 {
		size = min(most, 2*t.size)
	}
	for {
		err := ask(size)
		if !errors.Is(err, kit.ErrResponseTooLarge) {
			return size, err
		}
		if size <= 1 {
			return size, ErrItemTooLarge
		}
		size /= 2
		t.size = size
	}
}

func (t *Turn[S]) store(state S, within string) {
	b, err := json.Marshal(state)
	if err != nil {
		if t.broken == nil {
			t.broken = err
		}
		return
	}
	t.keep(b, within)
}

func (t *Turn[S]) keep(state json.RawMessage, within string) {
	t.state, t.within = state, within
	t.gaps = merge(t.gaps, t.pending)
	for _, reason := range t.short {
		t.page.Short(reason)
	}
	t.pending, t.short = nil, nil
}

// Give puts item on the page and stores the position after it. within is the id of the item whose replies or reviews go
// on there, "" for none. An item without a usable id or time is withheld.
func (t *Turn[S]) Give(item Item, state S, within string) error {
	if item.Type == "" || item.ID == "" || item.Kind == "" || item.At.IsZero() {
		t.Withhold(state, within)
		return nil
	}
	if len(t.items) >= t.limit {
		return errPageOver
	}
	item.At, item.ChangedAt = item.At.UTC(), item.ChangedAt.UTC()
	t.items = append(t.items, item)
	t.store(state, within)
	return t.broken
}

// Withhold leaves an item out, says so on the page, and stores the position after it.
func (t *Turn[S]) Withhold(state S, within string) {
	t.page.Withhold()
	t.store(state, within)
}

// TooLarge leaves out an item too large to read (ErrItemTooLarge) and stores the position after it. before is the time
// of the item before it.
func (t *Turn[S]) TooLarge(state S, within string, before time.Time) {
	t.Sign(Gap{What: GapTooLarge, Time: before})
	t.Withhold(state, within)
}

// Move stores the position without giving anything out.
func (t *Turn[S]) Move(state S, within string) { t.store(state, within) }

// Sign names something the read may have missed, on this page and on every later one.
func (t *Turn[S]) Sign(g Gap) {
	g.IDs, g.Kinds = slices.Clone(g.IDs), slices.Clone(g.Kinds)
	t.pending = append(t.pending, g)
}

// Short says that the service answered only in part (a kit.Incomplete reason), on this page and on every later one.
func (t *Turn[S]) Short(reason string) { t.short = append(t.short, reason) }

// Horizon is the fixed end for a reader that selected one. Otherwise it is Tolerance before the clock now, but not
// before since: the covered_until of a read that also gives what changes while it runs.
func (t *Turn[S]) Horizon() time.Time {
	if t.fixed {
		return t.window.Until
	}
	now := time.Now()
	if c, ok := t.ctx.(kit.Clock); ok {
		now = c.Now()
	}
	return notBefore(now.Add(-Tolerance).UTC(), t.window.Since)
}

// End ends the read: it gave everything up to until, which never is later than Horizon.
func (t *Turn[S]) End(until time.Time) {
	t.keep(t.state, "")
	if h := t.Horizon(); until.After(h) {
		until = h
	}
	t.ended, t.until = true, notBefore(until.UTC(), t.window.Since)
}
