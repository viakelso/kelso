// Package eventstest is an in-memory fake of the gateway's events and apps API (docs/design/23-events-and-watches.md;
// ADR-0031): watches, subscriptions with durable queues, pull and long-poll, acknowledgements, server-sent events,
// dead letters, and the admin's and the user's app routes. It keeps the delivery semantics the consumer depends on:
// cursors bound to their subscription by a MAC, cumulative acks, redelivery of unacknowledged events, one stream per
// subscription with "event: replaced", stream cursors that can't be acked after their stream was replaced, and
// ack=on_resume. It injects the faults a consumer must survive: dropped connections, a gateway restart (every open
// request cut, then unavailable for a while, with the queue kept), and lost acknowledgements.
//
// The fake doesn't authenticate: serve it behind something that does (the CLI's fake gateway), or directly in tests
// of code that takes an *http.Client. One fake serves one principal; every subscription and watch is its own.
package eventstest

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/sdk/go/api"
)

// MaxDeliveries is how often an event is delivered before it moves to the dead letters (23 Pull and long-poll).
const MaxDeliveries = 50

// Fake is the fake API. Exported fields may be set before the first request.
type Fake struct {
	// Heartbeat is the interval of the stream's heartbeat comments (15 s at the gateway).
	Heartbeat time.Duration
	// Now is the clock for created_at fields; time.Now when nil.
	Now func() time.Time

	mu      sync.Mutex
	key     [32]byte
	subs    map[string]*sub
	order   []string // subscription ids in creation order
	watches map[string]*api.Watch
	worder  []string
	kinds   map[string][]api.WatchKind // by connection
	apps    map[string]*api.App
	aorder  []string
	mine    []api.ConnectedApp
	down    bool
	// kill is closed to cut every open long-poll and stream; replaced by Kill.
	kill     chan struct{}
	failAcks int
	acks     []string // cursors acked successfully, in order
	requests []Request
}

// Request is one request the fake answered.
type Request struct {
	Method, Path, Query string
	Header              http.Header
	Body                []byte
}

type item struct {
	pos        uint64
	id         string
	raw        json.RawMessage
	deliveries int
}

type sub struct {
	meta      api.Subscription
	items     []*item // ordered by pos
	next      uint64  // the next position
	delivered uint64  // the highest position delivered
	acked     uint64  // the highest position acked
	epoch     uint64  // the current stream's epoch; 0: none was opened
	dead      []api.DeadLetter
	// wake is closed when events are enqueued or the stream is replaced; replaced then.
	wake chan struct{}
}

// New returns an empty fake.
func New() *Fake {
	f := &Fake{
		Heartbeat: 15 * time.Second,
		subs:      map[string]*sub{},
		watches:   map[string]*api.Watch{},
		kinds:     map[string][]api.WatchKind{},
		apps:      map[string]*api.App{},
		kill:      make(chan struct{}),
	}
	_, _ = rand.Read(f.key[:]) // crypto/rand.Read never fails (it crashes the program instead)
	return f
}

func (f *Fake) now() time.Time {
	if f.Now != nil {
		return f.Now()
	}
	return time.Now()
}

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewID returns a random id with the prefix ("sub", "wat", "evt", "app"): the prefix, "_" and 26 base32 letters.
func NewID(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + strings.ToLower(b32.EncodeToString(b[:]))[:26]
}

// NewEvent returns a valid service event of type typ with a new id, and the id.
func NewEvent(typ string) (json.RawMessage, string) {
	id := NewID("evt")
	return EventWithID(id, typ), id
}

// EventWithID returns a valid event with the given id and type (the same id again is a redelivery of the same
// item version).
func EventWithID(id, typ string) json.RawMessage {
	b, _ := json.Marshal(map[string]any{
		"id": id, "type": typ, "time": "2026-12-06T09:12:03Z", "seen": "2026-12-06T09:12:31Z", "taint": "base",
		"source":  map[string]any{"connection": "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", "kind": "gitlab.issue.changed"},
		"subject": map[string]any{"type": "gitlab.issue", "id": "gitlab:42#118", "version": "2026-12-06T09:12:03Z"},
	})
	return b
}

// ---- test controls -----------------------------------------------------------------------------------------------

// AddSubscription creates a subscription and returns its id.
func (f *Fake) AddSubscription(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.addSubLocked(api.SubscriptionCreate{Name: &name}).meta.Id
}

func (f *Fake) addSubLocked(in api.SubscriptionCreate) *sub {
	id := NewID("sub")
	types := []string{}
	if in.SystemTypes != nil {
		types = append(types, *in.SystemTypes...)
	}
	ttl := 3 * 24 * 3600
	if in.TtlS != nil {
		ttl = *in.TtlS
	}
	content := api.SubscriptionContent("full")
	if in.Content != nil {
		content = api.SubscriptionContent(*in.Content)
	}
	s := &sub{meta: api.Subscription{Id: id, Name: in.Name, Content: content, SystemTypes: types, TtlS: ttl,
		CreatedAt: f.now().UTC()}, next: 1, wake: make(chan struct{})}
	f.subs[id] = s
	f.order = append(f.order, id)
	return s
}

// Enqueue adds events to a subscription's queue. An event whose id is already queued is not added again (the queue
// keeps one copy); an id that was acknowledged before is queued again, as a re-sent batch would be. It fails for an
// unknown subscription or an event without an id.
func (f *Fake) Enqueue(subID string, events ...json.RawMessage) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.subs[subID]
	if s == nil {
		return errors.New("eventstest: no subscription " + subID)
	}
	for _, raw := range events {
		var head struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(raw, &head); err != nil || head.ID == "" {
			return errors.New("eventstest: an event needs an id")
		}
		dup := false
		for _, it := range s.items {
			if it.id == head.ID {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		s.items = append(s.items, &item{pos: s.next, id: head.ID, raw: append(json.RawMessage(nil), raw...)})
		s.next++
	}
	s.wakeLocked()
	return nil
}

func (s *sub) wakeLocked() {
	close(s.wake)
	s.wake = make(chan struct{})
}

// Unacked returns the ids of a subscription's queued (unacknowledged) events in queue order.
func (f *Fake) Unacked(subID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	if s := f.subs[subID]; s != nil {
		for _, it := range s.items {
			out = append(out, it.id)
		}
	}
	return out
}

// Acks returns the cursors acknowledged successfully, in order (by POST …/ack or ack=on_resume).
func (f *Fake) Acks() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.acks...)
}

// Requests returns the requests the fake answered, in order.
func (f *Fake) Requests() []Request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Request(nil), f.requests...)
}

// Kill cuts every open long-poll and stream at once, as a crash or a dropped connection does: the client sees the
// connection end without a clean close.
func (f *Fake) Kill() {
	f.mu.Lock()
	defer f.mu.Unlock()
	close(f.kill)
	f.kill = make(chan struct{})
}

// SetDown makes every request answer 503 transient with Retry-After: 1 (a gateway restarting) while down.
func (f *Fake) SetDown(down bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.down = down
	if down {
		close(f.kill)
		f.kill = make(chan struct{})
	}
}

// Restart is a gateway restart: every open request is cut and the fake answers 503 for d. The queues, the cursor
// key and the stream epochs survive, as the database does.
func (f *Fake) Restart(d time.Duration) {
	f.SetDown(true)
	time.AfterFunc(d, func() { f.SetDown(false) })
}

// FailAcks makes the next n acknowledgements answer 503 without acknowledging anything (an ack lost on the way).
func (f *Fake) FailAcks(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failAcks = n
}

// SetWatchKinds sets what GET /v1/connections/{connection}/watch-kinds answers for a connection.
func (f *Fake) SetWatchKinds(connection string, kinds []api.WatchKind) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kinds[connection] = kinds
}

// AddConnectedApp adds an app the user consented to (GET /v1/me/apps).
func (f *Fake) AddConnectedApp(a api.ConnectedApp) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.mine = append(f.mine, a)
}

// ConnectedApps returns the apps the user is connected to.
func (f *Fake) ConnectedApps() []api.ConnectedApp {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]api.ConnectedApp(nil), f.mine...)
}

// Watch returns a watch by id.
func (f *Fake) Watch(id string) (api.Watch, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, ok := f.watches[id]
	if !ok {
		return api.Watch{}, false
	}
	return *w, true
}

// Subscription returns a subscription's metadata.
func (f *Fake) Subscription(id string) (api.Subscription, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, ok := f.subs[id]
	if !ok {
		return api.Subscription{}, false
	}
	return f.metaLocked(s), true
}

// App returns a registered app.
func (f *Fake) App(id string) (api.App, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	a, ok := f.apps[id]
	if !ok {
		return api.App{}, false
	}
	return *a, true
}

// ---- cursors -----------------------------------------------------------------------------------------------------

// cursor = "cur_" + base64url(position ‖ epoch ‖ MAC(subscription ‖ position ‖ epoch)[:16]).
func (f *Fake) cursor(subID string, pos, epoch uint64) string {
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], pos)
	binary.BigEndian.PutUint64(b[8:], epoch)
	return "cur_" + base64.RawURLEncoding.EncodeToString(append(b[:], f.mac(subID, b[:])...))
}

func (f *Fake) mac(subID string, b []byte) []byte {
	m := hmac.New(sha256.New, f.key[:])
	m.Write([]byte(subID))
	m.Write([]byte{0})
	m.Write(b)
	return m.Sum(nil)[:16]
}

func (f *Fake) parseCursor(subID, c string) (pos, epoch uint64, ok bool) {
	rest, found := strings.CutPrefix(c, "cur_")
	if !found {
		return 0, 0, false
	}
	b, err := base64.RawURLEncoding.DecodeString(rest)
	if err != nil || len(b) != 32 || !hmac.Equal(b[16:], f.mac(subID, b[:16])) {
		return 0, 0, false
	}
	return binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:16]), true
}

// ---- HTTP --------------------------------------------------------------------------------------------------------

// problem writes an RFC 9457 problem with kelso's code.
func problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	if status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1")
	}
	w.WriteHeader(status)
	p := map[string]any{"type": "https://viakelso.com/errors/" + code, "title": code, "status": status, "code": code}
	if detail != "" {
		p["detail"] = detail
	}
	_ = json.NewEncoder(w).Encode(p)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func notFound(w http.ResponseWriter) { problem(w, http.StatusNotFound, "not_found", "") }

// ServeHTTP serves the events and apps routes; others are 404.
func (f *Fake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var body []byte
	if r.Body != nil {
		var err error
		body, err = readLimited(r, 1<<20)
		if err != nil {
			problem(w, http.StatusBadRequest, "invalid_input", "body")
			return
		}
	}
	f.mu.Lock()
	h := r.Header.Clone()
	h.Del("Authorization")
	h.Del("DPoP")
	f.requests = append(f.requests, Request{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Header: h, Body: body})
	down := f.down
	f.mu.Unlock()
	if down {
		problem(w, http.StatusServiceUnavailable, "transient", "restarting")
		return
	}
	f.route(w, r, body)
}

func readLimited(r *http.Request, n int64) ([]byte, error) {
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(r.Body, n+1))
	if err != nil || int64(len(b)) > n {
		return nil, errors.New("eventstest: unreadable or too large body")
	}
	return b, nil
}

func (f *Fake) route(w http.ResponseWriter, r *http.Request, body []byte) {
	parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
	if len(parts) < 2 || parts[0] != "v1" {
		notFound(w)
		return
	}
	m := r.Method
	switch {
	case len(parts) == 4 && parts[1] == "connections" && parts[3] == "watch-kinds" && m == http.MethodGet:
		f.listKinds(w, parts[2])
	case parts[1] == "watches":
		f.routeWatches(w, r, parts[2:], body)
	case parts[1] == "subscriptions":
		f.routeSubscriptions(w, r, parts[2:], body)
	case len(parts) >= 3 && parts[1] == "admin" && parts[2] == "apps":
		f.routeAdminApps(w, r, parts[3:], body)
	case len(parts) >= 3 && parts[1] == "me" && parts[2] == "apps":
		f.routeMyApps(w, r, parts[3:])
	default:
		notFound(w)
	}
}

func (f *Fake) listKinds(w http.ResponseWriter, connection string) {
	f.mu.Lock()
	kinds, ok := f.kinds[connection]
	f.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	writeJSON(w, http.StatusOK, api.WatchKindList{Items: kinds})
}

// ---- watches -----------------------------------------------------------------------------------------------------

func (f *Fake) routeWatches(w http.ResponseWriter, r *http.Request, rest []string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		items := []api.Watch{}
		filter := r.URL.Query().Get("subscription")
		for _, id := range f.worder {
			if wt, ok := f.watches[id]; ok && (filter == "" || wt.Subscription == filter) {
				items = append(items, *wt)
			}
		}
		writeJSON(w, http.StatusOK, api.WatchPage{Items: items, Complete: true})
	case len(rest) == 0 && r.Method == http.MethodPost:
		var in api.WatchCreate
		if json.Unmarshal(body, &in) != nil || in.Connection == "" || in.Kind == "" || len(in.Events) == 0 {
			problem(w, http.StatusBadRequest, "invalid_input", "body")
			return
		}
		if _, ok := f.subs[in.Subscription]; !ok {
			notFound(w)
			return
		}
		if kinds, ok := f.kinds[in.Connection]; ok && !hasKind(kinds, in.Kind) {
			problem(w, http.StatusNotFound, "watch_kind_unknown", "")
			return
		}
		capS := 300
		wt := &api.Watch{Id: NewID("wat"), Connection: in.Connection, Kind: in.Kind, Args: in.Args, Events: in.Events,
			Subscription: in.Subscription, Owner: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Status: "active", CapS: &capS,
			CreatedAt: f.now().UTC()}
		f.watches[wt.Id] = wt
		f.worder = append(f.worder, wt.Id)
		writeJSON(w, http.StatusCreated, wt)
	case len(rest) == 1 || len(rest) == 2:
		wt, ok := f.watches[rest[0]]
		if !ok {
			notFound(w)
			return
		}
		switch {
		case len(rest) == 1 && r.Method == http.MethodGet:
			writeJSON(w, http.StatusOK, wt)
		case len(rest) == 1 && r.Method == http.MethodPatch:
			var in api.WatchPatch
			if json.Unmarshal(body, &in) != nil {
				problem(w, http.StatusBadRequest, "invalid_input", "body")
				return
			}
			if in.Events != nil {
				wt.Events = *in.Events
			}
			if in.Subscription != nil {
				if _, ok := f.subs[*in.Subscription]; !ok {
					notFound(w)
					return
				}
				wt.Subscription = *in.Subscription
			}
			writeJSON(w, http.StatusOK, wt)
		case len(rest) == 1 && r.Method == http.MethodDelete:
			delete(f.watches, wt.Id)
			w.WriteHeader(http.StatusNoContent)
		case len(rest) == 2 && rest[1] == "pause" && r.Method == http.MethodPost:
			wt.Status = "paused"
			reason := api.WatchPausedReason("user")
			wt.PausedReason = &reason
			writeJSON(w, http.StatusOK, wt)
		case len(rest) == 2 && rest[1] == "resume" && r.Method == http.MethodPost:
			wt.Status = "active"
			wt.PausedReason = nil
			writeJSON(w, http.StatusOK, wt)
		default:
			notFound(w)
		}
	default:
		notFound(w)
	}
}

func hasKind(kinds []api.WatchKind, kind string) bool {
	for _, k := range kinds {
		if k.Kind == kind {
			return true
		}
	}
	return false
}

// ---- subscriptions -----------------------------------------------------------------------------------------------

func (f *Fake) metaLocked(s *sub) api.Subscription {
	m := s.meta
	n, unacked, dead := 0, len(s.items), len(s.dead)
	for _, wt := range f.watches {
		if wt.Subscription == s.meta.Id {
			n++
		}
	}
	streaming := s.epoch > 0
	m.Watches, m.Unacked, m.DeadLetters, m.Streaming = &n, &unacked, &dead, &streaming
	return m
}

func (f *Fake) routeSubscriptions(w http.ResponseWriter, r *http.Request, rest []string, body []byte) {
	if len(rest) == 0 {
		f.mu.Lock()
		defer f.mu.Unlock()
		switch r.Method {
		case http.MethodGet:
			items := []api.Subscription{}
			for _, id := range f.order {
				if s, ok := f.subs[id]; ok {
					items = append(items, f.metaLocked(s))
				}
			}
			writeJSON(w, http.StatusOK, api.SubscriptionPage{Items: items, Complete: true})
		case http.MethodPost:
			var in api.SubscriptionCreate
			if json.Unmarshal(body, &in) != nil {
				problem(w, http.StatusBadRequest, "invalid_input", "body")
				return
			}
			writeJSON(w, http.StatusCreated, f.metaLocked(f.addSubLocked(in)))
		default:
			notFound(w)
		}
		return
	}
	id := rest[0]
	f.mu.Lock()
	_, ok := f.subs[id]
	f.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	switch {
	case len(rest) == 1:
		f.subscription(w, r, id, body)
	case len(rest) == 2 && rest[1] == "events" && r.Method == http.MethodGet:
		f.read(w, r, id)
	case len(rest) == 2 && rest[1] == "ack" && r.Method == http.MethodPost:
		f.postAck(w, id, body)
	case len(rest) == 2 && rest[1] == "stream" && r.Method == http.MethodGet:
		f.stream(w, r, id)
	case len(rest) == 2 && rest[1] == "dead-letters" && r.Method == http.MethodGet:
		f.mu.Lock()
		items := append([]api.DeadLetter{}, f.subs[id].dead...)
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, api.DeadLetterPage{Items: items, Complete: true})
	default:
		notFound(w)
	}
}

func (f *Fake) subscription(w http.ResponseWriter, r *http.Request, id string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.subs[id]
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, f.metaLocked(s))
	case http.MethodPatch:
		var in api.SubscriptionPatch
		if json.Unmarshal(body, &in) != nil {
			problem(w, http.StatusBadRequest, "invalid_input", "body")
			return
		}
		if in.Name != nil {
			s.meta.Name = in.Name
		}
		if in.SystemTypes != nil {
			s.meta.SystemTypes = append([]string{}, *in.SystemTypes...)
		}
		if in.TtlS != nil {
			s.meta.TtlS = *in.TtlS
		}
		writeJSON(w, http.StatusOK, f.metaLocked(s))
	case http.MethodDelete:
		delete(f.subs, id)
		for w, wt := range f.watches {
			if wt.Subscription == id {
				delete(f.watches, w)
			}
		}
		s.wakeLocked()
		w.WriteHeader(http.StatusNoContent)
	default:
		notFound(w)
	}
}

// deliverLocked hands out up to limit events after position from, counting deliveries and moving events delivered
// MaxDeliveries times to the dead letters.
func (f *Fake) deliverLocked(s *sub, from uint64, limit int) []*item {
	var out []*item
	kept := s.items[:0]
	for _, it := range s.items {
		if it.pos > from && len(out) < limit && it.deliveries >= MaxDeliveries {
			s.dead = append(s.dead, api.DeadLetter{Event: it.id, Type: "event", Deliveries: it.deliveries, DeadAt: f.now().UTC()})
			continue
		}
		kept = append(kept, it)
		if it.pos > from && len(out) < limit {
			it.deliveries++
			out = append(out, it)
			s.delivered = max(s.delivered, it.pos)
		}
	}
	s.items = kept
	return out
}

func (f *Fake) read(w http.ResponseWriter, r *http.Request, id string) {
	q := r.URL.Query()
	limit, wait := 100, 0
	if v := q.Get("limit"); v != "" {
		if _, err := fmt.Sscan(v, &limit); err != nil || limit < 1 || limit > 500 {
			problem(w, http.StatusBadRequest, "invalid_input", "limit")
			return
		}
	}
	if v := q.Get("wait"); v != "" {
		if _, err := fmt.Sscan(v, &wait); err != nil || wait < 0 || wait > 60 {
			problem(w, http.StatusBadRequest, "invalid_input", "wait")
			return
		}
	}
	deadline := time.Now().Add(time.Duration(wait) * time.Second)
	f.mu.Lock()
	kill := f.kill // a Kill from now on cuts this request
	f.mu.Unlock()
	for {
		f.mu.Lock()
		s, ok := f.subs[id]
		if !ok {
			f.mu.Unlock()
			problem(w, http.StatusGone, "subscription_gone", "")
			return
		}
		from := s.acked
		if a := q.Get("after"); a != "" {
			pos, _, ok := f.parseCursor(id, a)
			if !ok || pos > s.delivered {
				f.mu.Unlock()
				problem(w, http.StatusGone, "cursor_invalid", "")
				return
			}
			from = max(pos, s.acked)
		}
		items := f.deliverLocked(s, from, limit)
		wake := s.wake
		if len(items) > 0 || !time.Now().Before(deadline) {
			page := struct {
				Events []json.RawMessage `json:"events"`
				Cursor string            `json:"cursor,omitempty"`
				More   bool              `json:"more"`
			}{Events: []json.RawMessage{}}
			for _, it := range items {
				page.Events = append(page.Events, it.raw)
			}
			if len(items) > 0 {
				last := items[len(items)-1].pos
				page.Cursor = f.cursor(id, last, 0)
				for _, it := range s.items {
					if it.pos > last {
						page.More = true
						break
					}
				}
			}
			f.mu.Unlock()
			writeJSON(w, http.StatusOK, page)
			return
		}
		f.mu.Unlock()
		t := time.NewTimer(time.Until(deadline))
		select {
		case <-wake:
		case <-t.C:
		case <-kill:
			t.Stop()
			cut(w)
			return
		case <-r.Context().Done():
			t.Stop()
			return
		}
		t.Stop()
	}
}

// cut closes the connection under a request without ending the response, as a crash or a network failure does:
// the client sees the connection end, not a clean close.
func cut(w http.ResponseWriter) {
	conn, _, err := http.NewResponseController(w).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// ackLocked acknowledges up to cursor; takeover accepts a cursor of a replaced stream (ack=on_resume). It returns
// the problem code, or "".
func (f *Fake) ackLocked(id, cursor string, takeover bool) string {
	s := f.subs[id]
	if s == nil {
		return "subscription_gone"
	}
	pos, epoch, ok := f.parseCursor(id, cursor)
	switch {
	case !ok || pos > s.delivered:
		return "cursor_invalid"
	case epoch != 0 && epoch != s.epoch && !takeover:
		return "conflict"
	}
	kept := s.items[:0]
	for _, it := range s.items {
		if it.pos > pos {
			kept = append(kept, it)
		}
	}
	s.items = kept
	s.acked = max(s.acked, pos)
	f.acks = append(f.acks, cursor)
	return ""
}

var statusOf = map[string]int{"subscription_gone": http.StatusGone, "cursor_invalid": http.StatusGone, "conflict": http.StatusConflict}

func (f *Fake) postAck(w http.ResponseWriter, id string, body []byte) {
	var in api.AckRequest
	if json.Unmarshal(body, &in) != nil || in.Cursor == "" {
		problem(w, http.StatusBadRequest, "invalid_input", "cursor")
		return
	}
	f.mu.Lock()
	if f.failAcks > 0 {
		f.failAcks--
		f.mu.Unlock()
		problem(w, http.StatusServiceUnavailable, "transient", "")
		return
	}
	code := f.ackLocked(id, in.Cursor, false)
	f.mu.Unlock()
	if code != "" {
		detail := ""
		if code == "conflict" {
			detail = "stream_replaced"
		}
		problem(w, statusOf[code], code, detail)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (f *Fake) stream(w http.ResponseWriter, r *http.Request, id string) {
	last := r.Header.Get("Last-Event-ID")
	onResume := false
	switch r.URL.Query().Get("ack") {
	case "":
	case "on_resume":
		onResume = true
	default:
		problem(w, http.StatusBadRequest, "invalid_input", "ack")
		return
	}
	f.mu.Lock()
	s := f.subs[id]
	if s == nil {
		f.mu.Unlock()
		problem(w, http.StatusGone, "subscription_gone", "")
		return
	}
	if last != "" && onResume {
		if code := f.ackLocked(id, last, true); code != "" {
			f.mu.Unlock()
			problem(w, statusOf[code], code, "")
			return
		}
	}
	from := s.acked
	if last != "" {
		pos, _, ok := f.parseCursor(id, last)
		if !ok || pos > s.delivered {
			f.mu.Unlock()
			problem(w, http.StatusGone, "cursor_invalid", "")
			return
		}
		from = max(from, pos)
	}
	s.epoch++
	epoch := s.epoch
	s.wakeLocked() // the replaced stream notices
	kill := f.kill // a Kill from now on cuts this stream
	f.mu.Unlock()

	fl, _ := w.(http.Flusher)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	write := func(s string) bool {
		if _, err := fmt.Fprint(w, s); err != nil {
			return false
		}
		if fl != nil {
			fl.Flush()
		}
		return true
	}
	if !write(": stream\nretry: 3000\n\n") {
		return
	}
	hb := time.NewTicker(f.Heartbeat)
	defer hb.Stop()
	for {
		f.mu.Lock()
		s := f.subs[id]
		if s == nil {
			f.mu.Unlock()
			write("event: error\ndata: {\"code\":\"subscription_gone\",\"status\":410,\"title\":\"subscription_gone\"}\n\n")
			return
		}
		if s.epoch != epoch {
			f.mu.Unlock()
			write("event: replaced\ndata: {}\n\n")
			return
		}
		items := f.deliverLocked(s, from, 100)
		var frames strings.Builder
		for _, it := range items {
			from = it.pos
			var data bytes.Buffer
			if json.Compact(&data, it.raw) != nil { // compact JSON has no raw newline
				data.Reset()
				data.WriteString("{}")
			}
			fmt.Fprintf(&frames, "id: %s\nevent: event\ndata: %s\n\n", f.cursor(id, it.pos, epoch), data.String())
		}
		wake := s.wake
		f.mu.Unlock()
		select {
		case <-kill:
			cut(w)
			return
		default:
		}
		if frames.Len() > 0 && !write(frames.String()) {
			return
		}
		if len(items) > 0 {
			continue
		}
		select {
		case <-wake:
		case <-hb.C:
			if !write(": heartbeat\n\n") {
				return
			}
		case <-kill:
			cut(w)
			return
		case <-r.Context().Done():
			return
		}
	}
}

// ---- apps --------------------------------------------------------------------------------------------------------

func (f *Fake) routeAdminApps(w http.ResponseWriter, r *http.Request, rest []string, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		items := []api.App{}
		for _, id := range f.aorder {
			if a, ok := f.apps[id]; ok {
				items = append(items, *a)
			}
		}
		writeJSON(w, http.StatusOK, api.AppPage{Items: items, Complete: true})
	case len(rest) == 0 && r.Method == http.MethodPost:
		if r.Header.Get("Kelso-Step-Up") == "" {
			problem(w, http.StatusUnauthorized, "step_up_required", "")
			return
		}
		var in api.AppRegistration
		if json.Unmarshal(body, &in) != nil || in.Name == "" || in.Automation == "" {
			problem(w, http.StatusBadRequest, "invalid_input", "body")
			return
		}
		a := &api.App{Id: NewID("app"), ClientId: NewID("app"), Name: in.Name, Automation: in.Automation,
			MintTaintFloor: in.MintTaintFloor, Scopes: in.Scopes, Grants: in.Grants, RedirectUris: in.RedirectUris,
			JwksUrl: in.JwksUrl, Level: in.Level, Status: "active", CreatedAt: f.now().UTC(), WithoutAgent: in.WithoutAgent}
		f.apps[a.Id] = a
		f.aorder = append(f.aorder, a.Id)
		writeJSON(w, http.StatusCreated, a)
	case len(rest) == 1:
		a, ok := f.apps[rest[0]]
		if !ok {
			notFound(w)
			return
		}
		switch r.Method {
		case http.MethodGet:
			w.Header().Set("ETag", etag(a))
			writeJSON(w, http.StatusOK, a)
		case http.MethodPatch:
			if r.Header.Get("If-Match") != etag(a) {
				problem(w, http.StatusPreconditionFailed, "conflict", "version")
				return
			}
			var in api.AppPatch
			if json.Unmarshal(body, &in) != nil {
				problem(w, http.StatusBadRequest, "invalid_input", "body")
				return
			}
			// As the gateway: a widening needs a step-up, a narrowing doesn't.
			if why := widens(a, in); len(why) > 0 && r.Header.Get("Kelso-Step-Up") == "" {
				problem(w, http.StatusUnauthorized, "step_up_required", strings.Join(why, "; "))
				return
			}
			applyPatch(a, in)
			writeJSON(w, http.StatusOK, a)
		case http.MethodDelete:
			a.Status = "disabled"
			w.WriteHeader(http.StatusNoContent)
		default:
			notFound(w)
		}
	default:
		notFound(w)
	}
}

// widens is why in widens a, as the gateway's rule has it (api/testvectors/app-widening.json).
func widens(a *api.App, in api.AppPatch) []string {
	var out []string
	added := func(now *[]string, before []string) bool {
		if now == nil {
			return false
		}
		for _, x := range *now {
			if !slices.Contains(before, x) {
				return true
			}
		}
		return false
	}
	rank := map[api.Taint]int{api.TaintNone: 0, api.TaintBase: 1, api.TaintHigh: 2}
	floor := api.TaintNone
	if a.MintTaintFloor != nil {
		floor = *a.MintTaintFloor
	}
	grants := make([]string, len(a.Grants))
	for i, g := range a.Grants {
		grants[i] = string(g)
	}
	var newGrants *[]string
	if in.Grants != nil {
		g := make([]string, len(*in.Grants))
		for i, x := range *in.Grants {
			g[i] = string(x)
		}
		newGrants = &g
	}
	age := func(v *int) int {
		if v == nil || *v == 0 {
			return 300
		}
		return *v
	}
	level := func(l *api.Level) api.Level {
		if l == nil {
			return "standard"
		}
		return *l
	}
	if in.Automation != nil && a.Automation == "automated" && *in.Automation == "interactive" {
		out = append(out, "automation: automated to interactive")
	}
	if in.MintTaintFloor != nil && rank[*in.MintTaintFloor] < rank[floor] {
		out = append(out, "mint_taint_floor lowered")
	}
	if added(in.Scopes, a.Scopes) {
		out = append(out, "scopes added")
	}
	if added(newGrants, grants) {
		out = append(out, "grants added")
	}
	if added(in.RedirectUris, a.RedirectUris) {
		out = append(out, "redirect_uris added")
	}
	if in.Jwks != nil || (in.JwksUrl != nil && (a.JwksUrl == nil || *in.JwksUrl != *a.JwksUrl)) {
		out = append(out, "keys changed")
	}
	if in.Level != nil && *in.Level != level(a.Level) && level(a.Level) == "standard" {
		out = append(out, "level raised")
	}
	if in.Status != nil && a.Status == "disabled" && *in.Status == "active" {
		out = append(out, "re-enabled")
	}
	if in.SignedApprovalDecisions != nil && *in.SignedApprovalDecisions && (a.SignedApprovalDecisions == nil || !*a.SignedApprovalDecisions) {
		out = append(out, "signed_approval_decisions turned on")
	}
	if in.ApprovalMaxAge != nil && age(in.ApprovalMaxAge) > age(a.ApprovalMaxAge) {
		out = append(out, "approval_max_age raised")
	}
	if in.WithoutAgent != nil && *in.WithoutAgent && (a.WithoutAgent == nil || !*a.WithoutAgent) {
		out = append(out, "without_agent turned on")
	}
	return out
}

func applyPatch(a *api.App, in api.AppPatch) {
	if in.Automation != nil {
		a.Automation = *in.Automation
	}
	if in.MintTaintFloor != nil {
		a.MintTaintFloor = in.MintTaintFloor
	}
	if in.Name != nil {
		a.Name = *in.Name
	}
	if in.Scopes != nil {
		a.Scopes = *in.Scopes
	}
	if in.Grants != nil {
		a.Grants = *in.Grants
	}
	if in.RedirectUris != nil {
		a.RedirectUris = *in.RedirectUris
	}
	if in.Status != nil {
		a.Status = api.AppStatus(*in.Status)
	}
	if in.Level != nil {
		a.Level = in.Level
	}
	if in.JwksUrl != nil {
		a.JwksUrl = in.JwksUrl
	}
	if in.SignedApprovalDecisions != nil {
		a.SignedApprovalDecisions = in.SignedApprovalDecisions
	}
	if in.ApprovalMaxAge != nil {
		a.ApprovalMaxAge = in.ApprovalMaxAge
	}
	if in.WithoutAgent != nil {
		a.WithoutAgent = in.WithoutAgent
	}
}

// etag is a version of an app's registration.
func etag(a *api.App) string {
	b, _ := json.Marshal(a)
	sum := sha256.Sum256(b)
	return `"` + base64.RawURLEncoding.EncodeToString(sum[:9]) + `"`
}

func (f *Fake) routeMyApps(w http.ResponseWriter, r *http.Request, rest []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case len(rest) == 0 && r.Method == http.MethodGet:
		items := append([]api.ConnectedApp{}, f.mine...)
		sort.SliceStable(items, func(i, j int) bool { return items[i].ConsentedAt.Before(items[j].ConsentedAt) })
		writeJSON(w, http.StatusOK, api.ConnectedAppPage{Items: items})
	case len(rest) == 1 && r.Method == http.MethodDelete:
		for i, a := range f.mine {
			if a.App == rest[0] {
				f.mine = append(f.mine[:i], f.mine[i+1:]...)
				for id, s := range f.subs { // the gateway deletes the app's subscriptions, and its watches with them
					delete(f.subs, id)
					s.wakeLocked()
				}
				clear(f.watches)
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		notFound(w)
	default:
		notFound(w)
	}
}
