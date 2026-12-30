package exampleapp

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/conformance/testkit/appclient"
)

// Event is an event as a subscription delivers it (api/schemas/event.v1.json): a service event (Source set,
// Subject an object) or a system event (Subject a string id, Data set).
type Event struct {
	ID        string          `json:"id"`
	Type      string          `json:"type"`
	Source    *Source         `json:"source,omitempty"`
	Subject   json.RawMessage `json:"subject"`
	Time      string          `json:"time"`
	Seen      string          `json:"seen,omitempty"`
	Actor     *Actor          `json:"actor,omitempty"`
	Item      json.RawMessage `json:"item,omitempty"`
	Changes   []string        `json:"changes,omitempty"`
	Screening json.RawMessage `json:"screening,omitempty"`
	Taint     string          `json:"taint,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`

	// Not part of the event: where the app got it.
	Subscription string    `json:"-"`
	Received     time.Time `json:"-"` // wall time of the delivery that first brought it
	Raw          string    `json:"-"`
}

// Source names the watch an event came from.
type Source struct {
	Connection string `json:"connection"`
	Kind       string `json:"kind"`
	Watch      string `json:"watch,omitempty"`
}

// Actor is who made the change, as the service says.
type Actor struct {
	ID      string `json:"id,omitempty"`
	Trusted bool   `json:"trusted"`
	Self    bool   `json:"self,omitempty"`
	Via     *struct {
		Kind string `json:"kind"`
		App  string `json:"app,omitempty"`
	} `json:"via,omitempty"`
}

// Subject is a service event's subject.
type Subject struct {
	Type    string         `json:"type"`
	ID      string         `json:"id"`
	Version string         `json:"version,omitempty"`
	URL     string         `json:"url,omitempty"`
	Args    map[string]any `json:"args,omitempty"`
}

// System reports a system event (approval.*, watch.paused, subscription.gap, …).
func (e Event) System() bool { return e.Source == nil }

// ServiceSubject returns a service event's subject.
func (e Event) ServiceSubject() (Subject, bool) {
	var s Subject
	if e.System() || json.Unmarshal(e.Subject, &s) != nil {
		return Subject{}, false
	}
	return s, true
}

// SubjectID is a system event's subject id (apr_…, wat_…, sub_…), or a service event's subject.id.
func (e Event) SubjectID() string {
	if s, ok := e.ServiceSubject(); ok {
		return s.ID
	}
	var id string
	_ = json.Unmarshal(e.Subject, &id)
	return id
}

// Mode is how a consumer reads its subscription.
type Mode int

// Modes.
const (
	LongPoll Mode = iota // GET …/events?wait=, then POST …/ack
	SSE                  // GET …/stream, then POST …/ack per event
)

func (m Mode) String() string {
	if m == SSE {
		return "sse"
	}
	return "long-poll"
}

// Consume reads a subscription until ctx ends: it records each event, then acks it, so an event is acked only once
// the app has it (at-least-once). A transport error or a 5xx (a gateway restarting) is retried after a pause; it
// returns ctx's error, or the first refusal the API answered (a 4xx problem other than 429).
func (b *App) Consume(ctx context.Context, sub string, mode Mode) error {
	for ctx.Err() == nil {
		var err error
		if mode == SSE {
			err = b.consumeSSE(ctx, sub)
		} else {
			err = b.consumeOnce(ctx, sub, LongPollWait)
		}
		if err == nil || ctx.Err() != nil {
			continue
		}
		var pe *appclient.ProblemError
		if errors.Is(err, ErrReplaced) {
			return err
		}
		if errors.As(err, &pe) && pe.Status >= 400 && pe.Status < 500 && pe.Status != http.StatusTooManyRequests {
			return err
		}
		b.retried(sub, mode, err)
		select {
		case <-ctx.Done():
		case <-time.After(RetryPause):
		}
	}
	return ctx.Err()
}

// retried notes a failure Consume goes on after, for Wait.
func (b *App) retried(sub string, mode Mode, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.retries++
	b.lastRetry = fmt.Sprintf("%s of %s at %s: %v", mode, sub, time.Now().UTC().Format(time.TimeOnly), err)
}

// ErrReplaced is Consume's answer when another stream of the subscription replaced the app's.
var ErrReplaced = errors.New("exampleapp: another stream replaced this one")

// LongPollWait is the wait of the consumer's long-polls, in seconds; RetryPause is its pause after a failure.
const (
	LongPollWait = 20
	RetryPause   = 500 * time.Millisecond
)

// Start runs Consume in the background; stop ends it and returns its error (nil when it ended because of stop).
func (b *App) Start(sub string, mode Mode) (stop func() error) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- b.Consume(ctx, sub, mode) }()
	return func() error {
		cancel()
		err := <-done
		if errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
}

// consumeOnce long-polls one page (waiting up to wait seconds), records it and acks it.
func (b *App) consumeOnce(ctx context.Context, sub string, wait int) error {
	rctx, cancel := context.WithTimeout(ctx, time.Duration(wait+30)*time.Second)
	defer cancel()
	page, err := b.Pull(rctx, sub, 100, wait)
	if err != nil {
		return err
	}
	if page.cursor == "" {
		return nil
	}
	return b.App.Ack(rctx, sub, page.cursor)
}

// Page is one long-poll answer.
type Page struct {
	Events []Event
	More   bool
	cursor string
}

// Cursor is the page's cursor (after its last event).
func (p Page) Cursor() string { return p.cursor }

// Pull reads one page from the oldest unacked event and records it, without acking.
func (b *App) Pull(ctx context.Context, sub string, limit, wait int) (Page, error) {
	var raw struct {
		Events []json.RawMessage `json:"events"`
		Cursor *string           `json:"cursor"`
		More   bool              `json:"more"`
	}
	q := fmt.Sprintf("/v1/subscriptions/%s/events?limit=%d&wait=%d", sub, limit, wait)
	if err := b.Do(ctx, "GET", q, nil, &raw); err != nil {
		return Page{}, err
	}
	p := Page{More: raw.More}
	if raw.Cursor != nil {
		p.cursor = *raw.Cursor
	}
	for _, r := range raw.Events {
		e, err := b.record(sub, r)
		if err != nil {
			return p, err
		}
		p.Events = append(p.Events, e)
	}
	return p, nil
}

// consumeSSE reads the subscription's stream until it ends, recording and acking each event.
func (b *App) consumeSSE(ctx context.Context, sub string) error {
	s, err := b.App.Stream(ctx, sub, "", false)
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()
	for {
		ev, err := s.Next()
		if err != nil {
			if errors.Is(err, io.EOF) || ctx.Err() != nil {
				return nil
			}
			return err
		}
		switch ev.Event {
		case "event":
		case "replaced":
			return ErrReplaced
		case "error":
			e := &appclient.ProblemError{}
			_ = json.Unmarshal([]byte(ev.Data), e)
			return e
		default:
			continue
		}
		if _, err := b.record(sub, json.RawMessage(ev.Data)); err != nil {
			return err
		}
		if err := b.App.Ack(ctx, sub, ev.ID); err != nil {
			return err
		}
	}
}

// record keeps a delivered event.
func (b *App) record(sub string, raw json.RawMessage) (Event, error) {
	var e Event
	if err := json.Unmarshal(raw, &e); err != nil {
		return Event{}, fmt.Errorf("exampleapp: a malformed event: %w", err)
	}
	if e.ID == "" || e.Type == "" {
		return Event{}, errors.New("exampleapp: a malformed event: no id or type")
	}
	e.Subscription, e.Received, e.Raw = sub, time.Now(), string(raw)
	key := sub + "\x00" + e.ID
	b.mu.Lock()
	defer b.mu.Unlock()
	b.deliv[key]++
	if old, ok := b.events[key]; ok {
		return old, nil
	}
	b.events[key] = e
	b.order = append(b.order, e)
	close(b.notify)
	b.notify = make(chan struct{})
	return e, nil
}

// Events returns every distinct event the app received, in order of arrival.
func (b *App) Events() []Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.order)
}

// Deliveries returns how often an event of a subscription was delivered.
func (b *App) Deliveries(sub, id string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.deliv[sub+"\x00"+id]
}

// Wait returns the first event (in order of arrival) that match accepts, waiting until one arrives or ctx ends. Its
// error then says what the app did receive, and what Consume retried: a consumer whose every read fails looks, to the
// test, like an event that never came.
func (b *App) Wait(ctx context.Context, match func(Event) bool) (Event, error) {
	for {
		b.mu.Lock()
		for _, e := range b.order {
			if match(e) {
				b.mu.Unlock()
				return e, nil
			}
		}
		ch := b.notify
		b.mu.Unlock()
		select {
		case <-ctx.Done():
			b.mu.Lock()
			defer b.mu.Unlock()
			return Event{}, fmt.Errorf("%w (the app has %d other events; its consumers retried %d times, last: %s)",
				ctx.Err(), len(b.order), b.retries, cmp.Or(b.lastRetry, "never"))
		case <-ch:
		}
	}
}

// OfType matches events of a type, optionally of one subscription.
func OfType(typ, sub string) func(Event) bool {
	return func(e Event) bool { return e.Type == typ && (sub == "" || e.Subscription == sub) }
}

// About matches events whose subject id is id.
func About(id string) func(Event) bool {
	return func(e Event) bool { return e.SubjectID() == id }
}

// Contains matches events whose raw form contains every one of s (an item's text, a scripted id).
func Contains(s ...string) func(Event) bool {
	return func(e Event) bool {
		for _, x := range s {
			if !strings.Contains(e.Raw, x) {
				return false
			}
		}
		return true
	}
}
