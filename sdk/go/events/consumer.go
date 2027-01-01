package events

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
)

// Mode is how a Consumer reads its subscription.
type Mode int

// Modes.
const (
	// LongPoll reads pages with GET …/events?wait= (23 Pull and long-poll).
	LongPoll Mode = iota
	// Stream reads server-sent events from GET …/stream (23 Server-sent events).
	Stream
)

func (m Mode) String() string {
	switch m {
	case LongPoll:
		return "long-poll"
	case Stream:
		return "stream"
	}
	return "mode(" + strconv.Itoa(int(m)) + ")"
}

// Defaults and bounds of Options.
const (
	DefaultWait        = 30 * time.Second
	MaxWait            = 60 * time.Second // the API's bound on wait
	DefaultLimit       = 100
	MaxLimit           = 500 // the API's bound on limit
	DefaultAckEvery    = 100
	DefaultAckInterval = time.Second
	// DefaultIdleTimeout is three of the gateway's 15 s heartbeats: a stream silent for longer is dead.
	DefaultIdleTimeout = 45 * time.Second
	DefaultMinBackoff  = 500 * time.Millisecond
	DefaultMaxBackoff  = 30 * time.Second
	// MaxRetryAfter bounds how long a Retry-After from the gateway can make the consumer wait.
	MaxRetryAfter = 10 * time.Minute
	// MaxPageBytes bounds one long-poll response.
	MaxPageBytes = 64 << 20
	// flushTimeout bounds the last acknowledgement Run sends when it ends.
	flushTimeout = 5 * time.Second
	// requestSlack is added to wait for a long-poll's request deadline.
	requestSlack = 30 * time.Second
	// ackTimeout bounds one acknowledgement.
	ackTimeout = 30 * time.Second
)

// Options configures a Consumer. The zero value long-polls with the defaults and acknowledges what it processed.
type Options struct {
	// Mode is LongPoll (the default) or Stream.
	Mode Mode
	// Wait is how long one long-poll waits for an event: DefaultWait when 0, at most MaxWait.
	Wait time.Duration
	// Limit is the most events one long-poll returns: DefaultLimit when 0, at most MaxLimit.
	Limit int
	// NoAck makes the consumer never acknowledge: events stay queued and are delivered again to the next reader.
	// A peek still has two effects on the subscription: every read counts as a delivery (an event delivered 50
	// times without an acknowledgement moves to the dead letters, 23 Pull and long-poll), and in Stream mode it
	// opens the subscription's one stream, which replaces the stream of any other consumer (that one ends with
	// ErrReplaced). Peek with LongPoll, which replaces nothing.
	NoAck bool
	// Max, when not 0, ends Run (returning nil) once the handler processed Max events in that Run, after acknowledging them
	// unless NoAck. A long-poll then asks for no more events than remain, so no page runs past Max and every
	// processed event is acknowledged.
	Max int
	// AckEvery (Stream) acknowledges after this many processed events: DefaultAckEvery when 0.
	AckEvery int
	// AckInterval (Stream) is the longest a processed event waits for its acknowledgement: DefaultAckInterval when 0.
	AckInterval time.Duration
	// IdleTimeout (Stream) reconnects a stream that sent nothing, not even a heartbeat, for this long:
	// DefaultIdleTimeout when 0.
	IdleTimeout time.Duration
	// MinBackoff and MaxBackoff bound the reconnect delay (exponential with full jitter): DefaultMinBackoff and
	// DefaultMaxBackoff when 0. A Retry-After from the gateway takes precedence, up to MaxRetryAfter.
	MinBackoff, MaxBackoff time.Duration
	// Sleep waits between attempts: kelso.SleepContext when nil.
	Sleep kelso.Sleeper
	// OnRetry, when set, is told about each error the consumer retries and how long it waits first. It must not
	// block. The error carries no event content.
	OnRetry func(err error, delay time.Duration)
	// OnHeldBack (LongPoll), when set, is told of which sources events wait that this reader can't have, and why: once, and again
	// when that changes; with none when nothing is held back any more. It must not block. A stream doesn't say it.
	OnHeldBack func([]HeldBack)
}

// HeldBack is a source of which events are queued that this reader can't have. They stay queued until they expire.
type HeldBack struct {
	Source string `json:"source"`
	Code   string `json:"code"`   // provider_rule: a rule of the service's provider
	Detail string `json:"detail"` // the rule, whose it is, and what the person can do
}

// ErrReplaced is returned by Run when another stream of the same subscription replaced this consumer's stream: the
// gateway allows one stream per subscription, so two consumers can't acknowledge each other's events.
var ErrReplaced = errors.New("events: another stream replaced this one")

// HandlerError is returned by Run when the handler failed. The event and every later one stay unacknowledged and
// are delivered again to the next Run. In LongPoll mode so are the events before it in the same page, because a page
// is acknowledged whole: Once keeps a partly processed page from being processed twice.
type HandlerError struct {
	// Event is the id of the event the handler failed on.
	Event string
	Err   error
}

func (e *HandlerError) Error() string {
	return "events: handler failed on " + e.Event + ": " + e.Err.Error()
}

func (e *HandlerError) Unwrap() error { return e.Err }

// Handler processes one event. It is called for one event at a time, in queue order. Returning nil marks the event
// processed (it is acknowledged later); returning an error ends Run with a *HandlerError.
type Handler func(ctx context.Context, e Event) error

// Consumer reads one subscription. Run may be called again after it returned; it is not safe to run two Runs of
// one Consumer at once.
type Consumer struct {
	hc *http.Client
	// base is the subscription's URL: {gateway}/v1/subscriptions/{id}.
	base string
	opt  Options

	mu sync.Mutex
	// processed is the cursor after the last event the handler processed: a page cursor (long-poll) or an event's
	// id (stream). Reads continue after it.
	processed string
	// pending is a processed cursor not yet acknowledged.
	pending string
	// handled counts the events this Run handed to the handler (Options.Max).
	handled int
}

// subscriptionID is the form of a subscription id (OpenAPI SubscriptionPath).
var subscriptionID = regexp.MustCompile(`^sub_[a-z2-7]{26}$`)

// cursorForm is what the consumer accepts as a cursor from the gateway: opaque, but short and header-safe.
var cursorForm = regexp.MustCompile(`^cur_[A-Za-z0-9_=-]{1,1000}$`)

// New returns a consumer of subscription on the gateway at baseURL. hc must authenticate each request (DPoP); use
// NewFromClient with an SDK client. hc's Timeout is not used: long-polls get their own deadline and a stream is
// watched for silence instead.
func New(hc *http.Client, baseURL, subscription string, opt Options) (*Consumer, error) {
	if hc == nil {
		return nil, errors.New("events: an HTTP client is required")
	}
	if !subscriptionID.MatchString(subscription) {
		return nil, errors.New("events: subscription ids look like sub_ and 26 letters or digits")
	}
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("events: base URL must be an http(s) origin with an optional path")
	}
	if opt.Mode != LongPoll && opt.Mode != Stream {
		return nil, fmt.Errorf("events: unknown mode %d", int(opt.Mode))
	}
	if opt.Wait < 0 || opt.Limit < 0 || opt.AckEvery < 0 || opt.AckInterval < 0 || opt.IdleTimeout < 0 ||
		opt.MinBackoff < 0 || opt.MaxBackoff < 0 || opt.Max < 0 {
		return nil, errors.New("events: options must not be negative")
	}
	if opt.Wait == 0 {
		opt.Wait = DefaultWait
	}
	opt.Wait = min(max(opt.Wait, time.Second), MaxWait)
	if opt.Limit == 0 {
		opt.Limit = DefaultLimit
	}
	opt.Limit = min(opt.Limit, MaxLimit)
	if opt.AckEvery == 0 {
		opt.AckEvery = DefaultAckEvery
	}
	if opt.AckInterval == 0 {
		opt.AckInterval = DefaultAckInterval
	}
	if opt.IdleTimeout == 0 {
		opt.IdleTimeout = DefaultIdleTimeout
	}
	if opt.MinBackoff == 0 {
		opt.MinBackoff = DefaultMinBackoff
	}
	if opt.MaxBackoff == 0 {
		opt.MaxBackoff = DefaultMaxBackoff
	}
	opt.MinBackoff = min(opt.MinBackoff, opt.MaxBackoff)
	if opt.Sleep == nil {
		opt.Sleep = kelso.SleepContext
	}
	stream := *hc
	stream.Timeout = 0
	return &Consumer{
		hc:   &stream,
		base: u.String() + "/v1/subscriptions/" + subscription,
		opt:  opt,
	}, nil
}

// NewFromClient is New with an SDK client's authenticated transport and base URL.
func NewFromClient(c *kelso.Client, subscription string, opt Options) (*Consumer, error) {
	if c == nil {
		return nil, errors.New("events: a client is required")
	}
	return New(c.HTTPClient(kelso.ResourceAPI), c.BaseURL(), subscription, opt)
}

// Run reads the subscription and hands each event to h until ctx ends or an error that retrying can't fix. It
// returns ctx's error when ctx ended. Before it returns it acknowledges what was processed (bounded by a few
// seconds), unless Options.NoAck.
func (c *Consumer) Run(ctx context.Context, h Handler) error {
	if h == nil {
		return errors.New("events: a handler is required")
	}
	c.mu.Lock()
	c.handled = 0
	c.mu.Unlock()
	var err error
	if c.opt.Mode == Stream {
		err = c.runStream(ctx, h)
	} else {
		err = c.runPoll(ctx, h)
	}
	c.flushLast(ctx)
	if errors.Is(err, errMax) {
		return nil
	}
	return err
}

// state returns processed and pending.
func (c *Consumer) state() (string, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.processed, c.pending
}

// markProcessed records that everything up to cursor was processed.
func (c *Consumer) markProcessed(cursor string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.processed = cursor
	if !c.opt.NoAck {
		c.pending = cursor
	}
}

// handle hands e to h unless ctx ended, and counts it. It returns errMax once Options.Max events were handled.
func (c *Consumer) handle(ctx context.Context, h Handler, e Event) error {
	if err := ctx.Err(); err != nil {
		return err // no handler call once ctx ended
	}
	if err := h(ctx, e); err != nil {
		return &HandlerError{Event: e.ID, Err: err}
	}
	c.mu.Lock()
	c.handled++
	n := c.handled
	c.mu.Unlock()
	if c.opt.Max > 0 && n >= c.opt.Max {
		return errMax
	}
	return nil
}

// remaining is how many more events Run may hand out under Options.Max (Limit when there is no Max).
func (c *Consumer) remaining() int {
	if c.opt.Max == 0 {
		return c.opt.Limit
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return min(c.opt.Limit, c.opt.Max-c.handled)
}

// restart forgets the cursors: the next read starts at the oldest unacknowledged event.
func (c *Consumer) restart() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.processed, c.pending = "", ""
}

// flushLast acknowledges a pending cursor when Run ends, even if ctx ended, retrying for a few seconds.
func (c *Consumer) flushLast(ctx context.Context) {
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	var b backoff
	for {
		if _, pending := c.state(); pending == "" {
			return
		}
		err := c.flush(fctx)
		if err == nil || !isRetryable(err) || fctx.Err() != nil {
			return
		}
		if c.opt.Sleep(fctx, b.next(c.opt.MinBackoff, c.opt.MaxBackoff)) != nil {
			return
		}
	}
}

// flush acknowledges the pending cursor. A conflict (the stream that handed the cursor out was replaced) keeps it
// pending: the next stream acknowledges it on resume. A cursor the gateway no longer accepts is dropped: its events
// are delivered again, which at-least-once allows.
func (c *Consumer) flush(ctx context.Context) error {
	_, cursor := c.state()
	if cursor == "" {
		return nil
	}
	err := c.postAck(ctx, cursor)
	c.mu.Lock()
	defer c.mu.Unlock()
	switch code := kelso.ProblemCode(err); {
	case err == nil, code == "cursor_invalid":
		if c.pending == cursor {
			c.pending = ""
		}
		return nil
	case code == "conflict":
		return nil
	}
	return err
}

func (c *Consumer) postAck(ctx context.Context, cursor string) error {
	ctx, cancel := context.WithTimeout(ctx, ackTimeout)
	defer cancel()
	body, err := json.Marshal(map[string]string{"cursor": cursor})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/ack", strings.NewReader(string(body)))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return kelso.ParseProblem(resp)
	}
	return nil
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

// ---- long-poll ---------------------------------------------------------------------------------------------------

type page struct {
	Events []json.RawMessage `json:"events"`
	Cursor string            `json:"cursor"`
	More   bool              `json:"more"`
	// HeldBack is complete only on a page that reaches the end of the queue.
	HeldBack []HeldBack `json:"held_back"`
}

func (c *Consumer) runPoll(ctx context.Context, h Handler) error {
	var b backoff
	var held []HeldBack
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		after, _ := c.state()
		p, err := c.read(ctx, after, c.remaining())
		if err != nil {
			if kelso.ProblemCode(err) == "cursor_invalid" && after != "" {
				// The gateway no longer accepts the cursor: start again at the oldest unacknowledged event.
				c.restart()
				continue
			}
			if werr := c.retry(ctx, &b, err); werr != nil {
				return werr
			}
			continue
		}
		b.reset()
		if !p.More && !slices.Equal(held, p.HeldBack) {
			if held = p.HeldBack; c.opt.OnHeldBack != nil {
				c.opt.OnHeldBack(held)
			}
		}
		evs := make([]Event, 0, len(p.Events))
		for _, raw := range p.Events {
			e, err := parseEvent(raw)
			if err != nil {
				return err
			}
			evs = append(evs, e)
		}
		var done error
		for i, e := range evs {
			err := c.handle(ctx, h, e)
			if errors.Is(err, errMax) && i < len(evs)-1 {
				// The page ran past Max although the read asked for no more: the gateway is broken. The page
				// stays queued, as a page is acknowledged whole.
				return errBadPage
			}
			if errors.Is(err, errMax) {
				done = err
				break
			}
			if err != nil {
				// Stopped within a page (a handler error, or ctx ended): a page is acknowledged whole, so this one
				// stays queued and is delivered again, also the events already handled (at least once).
				return err
			}
		}
		if p.Cursor != "" {
			c.markProcessed(p.Cursor)
		}
		if err := c.flush(ctx); err != nil && !isRetryable(err) {
			return err
		}
		if done != nil {
			return done
		}
	}
}

// read is one long-poll.
func (c *Consumer) read(ctx context.Context, after string, limit int) (*page, error) {
	ctx, cancel := context.WithTimeout(ctx, c.opt.Wait+requestSlack)
	defer cancel()
	q := url.Values{}
	q.Set("limit", strconv.Itoa(limit))
	q.Set("wait", strconv.Itoa(int(c.opt.Wait/time.Second)))
	if after != "" {
		q.Set("after", after)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/events?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	if resp.StatusCode != http.StatusOK {
		return nil, kelso.ParseProblem(resp)
	}
	if !hasMediaType(resp, "application/json") {
		return nil, errNotEvents
	}
	var p page
	dec := json.NewDecoder(io.LimitReader(resp.Body, MaxPageBytes))
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("events: unreadable event page: %w", errTransport)
	}
	if p.Cursor != "" && !cursorForm.MatchString(p.Cursor) {
		return nil, errBadCursor
	}
	if len(p.Events) > 0 && p.Cursor == "" {
		return nil, errBadCursor
	}
	if len(p.Events) > limit {
		return nil, errBadPage
	}
	return &p, nil
}

// ---- stream ------------------------------------------------------------------------------------------------------

// errTransport marks a broken response that a retry may fix (a cut body, a proxy's page).
var errTransport = errors.New("events: broken response")

// errBadCursor is a cursor that isn't one: the gateway (or something in between) is broken; retrying won't help.
var errBadCursor = errors.New("events: the gateway sent an invalid cursor")

// errNotEvents is a successful response that isn't an event page or stream (a proxy's or portal's page): retrying
// won't help.
var errNotEvents = errors.New("events: the gateway answered with something other than events")

// errBadPage is a page with more events than were asked for.
var errBadPage = errors.New("events: the gateway sent more events than asked for")

// errMax ends Run once Options.Max events were handled; Run returns nil for it.
var errMax = errors.New("events: Max events handled")

// hasMediaType reports whether resp's Content-Type is mt (parameters ignored).
func hasMediaType(resp *http.Response, mt string) bool {
	got, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	return err == nil && strings.EqualFold(got, mt)
}

// errStreamEnded is a stream the gateway closed; the consumer reconnects.
var errStreamEnded = errors.New("events: the stream ended")

// errIdle is a stream that sent nothing for IdleTimeout.
var errIdle = errors.New("events: the stream went silent")

func (c *Consumer) runStream(ctx context.Context, h Handler) error {
	var b backoff
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		resp, cancel, err := c.open(ctx)
		if err != nil {
			if kelso.ProblemCode(err) == "cursor_invalid" {
				if last, _ := c.state(); last != "" {
					c.restart()
					continue
				}
			}
			if werr := c.retry(ctx, &b, err); werr != nil {
				return werr
			}
			continue
		}
		opened := time.Now()
		err = c.pump(ctx, resp, cancel, h, &b)
		if time.Since(opened) >= c.opt.MaxBackoff {
			b.reset() // a quiet stream that held is no failure: it ends with its token, every few minutes
		}
		cancel()
		drain(resp)
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case errors.Is(err, ErrReplaced):
			return err
		}
		var he *HandlerError
		if errors.As(err, &he) || errors.Is(err, errMax) {
			return err
		}
		if werr := c.retry(ctx, &b, err); werr != nil {
			return werr
		}
	}
}

// open opens the stream after the last processed event. Unless NoAck, it asks the gateway to acknowledge up to
// there (ack=on_resume): the cursor is the last event the handler processed, not the last one received, so this
// acknowledges exactly what was processed, also when the previous stream's own acknowledgement was lost.
func (c *Consumer) open(ctx context.Context) (*http.Response, context.CancelFunc, error) {
	last, _ := c.state()
	target := c.base + "/stream"
	if last != "" && !c.opt.NoAck {
		target += "?ack=on_resume"
	}
	sctx, cancel := context.WithCancel(ctx)
	req, err := http.NewRequestWithContext(sctx, http.MethodGet, target, nil)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("Cache-Control", "no-store")
	if last != "" {
		req.Header.Set("Last-Event-ID", last)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		p := kelso.ParseProblem(resp)
		_ = resp.Body.Close()
		cancel()
		return nil, nil, p
	}
	if !hasMediaType(resp, "text/event-stream") {
		drain(resp)
		cancel()
		return nil, nil, errNotEvents
	}
	if last != "" && !c.opt.NoAck {
		c.mu.Lock()
		if c.pending == last {
			c.pending = "" // acknowledged on resume
		}
		c.mu.Unlock()
	}
	return resp, cancel, nil
}

type frameOrErr struct {
	f   frame
	err error
}

// activity calls touch on every read that returned data.
type activity struct {
	r     io.Reader
	touch func()
}

func (a activity) Read(p []byte) (int, error) {
	n, err := a.r.Read(p)
	if n > 0 {
		a.touch()
	}
	return n, err
}

// pump reads one stream until it ends, and returns why. The stream counts as silent when nothing arrived for
// IdleTimeout while the consumer was waiting for it; the handler's own time doesn't count.
func (c *Consumer) pump(ctx context.Context, resp *http.Response, cancel context.CancelFunc, h Handler, b *backoff) error {
	var last atomic.Int64
	touch := func() { last.Store(time.Now().UnixNano()) }
	touch()
	body := activity{r: resp.Body, touch: touch}
	frames := make(chan frameOrErr)
	done := make(chan struct{})
	defer close(done)
	go func() {
		sr := newSSEReader(body, MaxFrameBytes)
		for {
			f, err := sr.next()
			select {
			case frames <- frameOrErr{f, err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()
	acks := time.NewTicker(c.opt.AckInterval)
	defer acks.Stop()
	idle := time.NewTicker(max(c.opt.IdleTimeout/4, time.Millisecond))
	defer idle.Stop()
	unacked := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-idle.C:
			if time.Since(time.Unix(0, last.Load())) > c.opt.IdleTimeout {
				cancel()
				return errIdle
			}
		case <-acks.C:
			if err := c.flush(ctx); err != nil && !isRetryable(err) {
				return err
			}
			unacked = 0
		case fe := <-frames:
			if fe.err != nil {
				switch {
				case errors.Is(fe.err, io.EOF):
					return errStreamEnded
				case errors.Is(fe.err, ErrFrameTooLarge):
					return fe.err
				}
				return fmt.Errorf("events: stream read: %w", errTransport)
			}
			switch fe.f.event {
			case "event":
				if !fe.f.hasID || !cursorForm.MatchString(fe.f.id) {
					return errBadCursor
				}
				e, err := parseEvent([]byte(fe.f.data))
				if err != nil {
					return err
				}
				b.reset() // the stream delivers: a later drop starts the backoff over
				err = c.handle(ctx, h, e)
				touch() // the handler's time is not the stream's silence
				if err != nil && !errors.Is(err, errMax) {
					return err
				}
				c.markProcessed(fe.f.id)
				if err != nil {
					return err // Max reached: Run acknowledges and returns nil
				}
				if unacked++; unacked >= c.opt.AckEvery {
					if err := c.flush(ctx); err != nil && !isRetryable(err) {
						return err
					}
					unacked = 0
				}
			case "replaced":
				return ErrReplaced
			case "error":
				var p kelso.Problem
				if json.Unmarshal([]byte(fe.f.data), &p) != nil || p.Code == "" {
					return fmt.Errorf("events: stream error: %w", errTransport)
				}
				if p.Code == "unauthenticated" {
					// The access it was opened with ended. Opening another tells whether for good: that request takes a new
					// token if there is one, and is refused otherwise.
					return fmt.Errorf("%w: %s", errStreamEnded, p.Code)
				}
				return &p
			}
		}
	}
}

// ---- retries -----------------------------------------------------------------------------------------------------

// isRetryable reports whether an error may go away by trying again: network errors, broken responses, 5xx, 429 and
// the transient codes. Refusals (not found, gone, unauthenticated, forbidden, invalid input) are final.
func isRetryable(err error) bool {
	var p *kelso.Problem
	switch {
	case err == nil:
		return false
	case errors.As(err, &p):
		switch p.Code {
		case "transient", "rate_limited", "limit_exceeded", "broker_unavailable", "broker_store_unavailable":
			return true
		}
		return p.Status == http.StatusTooManyRequests || p.Status >= 500
	case errors.Is(err, kelso.ErrSignedOut), errors.Is(err, kelso.ErrOtherOrigin),
		errors.Is(err, errBadCursor), errors.Is(err, errBadEvent), errors.Is(err, ErrFrameTooLarge),
		errors.Is(err, errNotEvents), errors.Is(err, errBadPage), errors.Is(err, errMax),
		errors.Is(err, context.Canceled):
		return false
	}
	return true // the network, a cut response, a silent or ended stream
}

// retry waits before the next attempt, or returns err when it is final or ctx ended.
func (c *Consumer) retry(ctx context.Context, b *backoff, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if !isRetryable(err) {
		return err
	}
	d := b.next(c.opt.MinBackoff, c.opt.MaxBackoff)
	var p *kelso.Problem
	if errors.As(err, &p) && p.RetryAfter != nil {
		// Compared in seconds first: a huge retry_after must not overflow the Duration into a short or negative wait.
		d = max(d, time.Duration(min(int64(*p.RetryAfter), int64(MaxRetryAfter/time.Second)))*time.Second)
	}
	if c.opt.OnRetry != nil {
		c.opt.OnRetry(err, d)
	}
	return c.opt.Sleep(ctx, d)
}

// backoff is exponential backoff with full jitter.
type backoff struct{ n int }

func (b *backoff) reset() { b.n = 0 }

// next returns a duration in [lo, min(lo·2ⁿ, hi)] for 0 <= lo <= hi; the doubling saturates at hi, so neither the
// attempt count nor large bounds overflow.
func (b *backoff) next(lo, hi time.Duration) time.Duration {
	lo = max(lo, 0)
	hi = max(hi, lo)
	ceil := hi
	if lo > 0 {
		ceil = lo
		for i := 0; i < b.n && ceil < hi; i++ {
			if ceil > hi/2 {
				ceil = hi
			} else {
				ceil *= 2
			}
		}
	}
	if b.n < 64 {
		b.n++
	}
	if ceil-lo == math.MaxInt64 {
		return lo + jitter(ceil-lo)
	}
	return lo + jitter(ceil-lo+1)
}

// jitter returns a uniform duration in [0, n) for n > 0 (the modulo bias is below 2⁻³⁰ for any backoff).
func jitter(n time.Duration) time.Duration {
	var b [8]byte
	_, _ = rand.Read(b[:])                                             // crypto/rand.Read never fails
	return time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(n)) //nolint:gosec // n > 0, the result is below n
}
