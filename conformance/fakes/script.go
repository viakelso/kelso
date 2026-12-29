package fakes

// This file is the change-script hook every fake shares (23 Events and watches): a fake
// clock, scripted creates, updates, comments, deletions and messages at given times, and the faults a watch must
// survive — ETag/304, sync tokens that expire with 410, 429 with Retry-After, 5xx bursts, a long poll that holds
// until a scripted change, WebSocket push (with changes for targets nobody watches mixed in), and dropped sockets.
//
// A fake's handler runs behind Script.Handler, and the script serves a generic change feed under ScriptPrefix. Each
// fake makes the scripted changes visible in its service's own API (Script.Apply) as its watch kinds need.

import (
	"crypto/sha1" //nolint:gosec // G505: RFC 6455 fixes SHA-1 for Sec-WebSocket-Accept
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/clock"
)

// ScriptPrefix is the path prefix of the script's own endpoints on every fake host:
//
//	GET  {prefix}changes?sync=<token>&wait=<seconds>  the change feed (JSON), with ETag/If-None-Match and long poll
//	GET  {prefix}socket                                 a WebSocket that pushes every applied change as a JSON text frame
const ScriptPrefix = "/_script/"

// MaxScriptWait is the longest long poll the feed holds.
const MaxScriptWait = 60 * time.Second

// ChangeKind is what a scripted change does.
type ChangeKind string

// Change kinds.
const (
	ChangeCreate  ChangeKind = "create"
	ChangeUpdate  ChangeKind = "update"
	ChangeComment ChangeKind = "comment"
	ChangeDelete  ChangeKind = "delete"
	ChangeMessage ChangeKind = "message"
	ChangeReact   ChangeKind = "react" // a reaction added, or removed with Data "remove": true
)

// Change is one scripted change. Target is what it happens in (a repository, a channel, a mailbox); a watch
// filters on it. Seq is set when the change is applied, from 1, in application order.
type Change struct {
	At     time.Time      `json:"at"`
	Kind   ChangeKind     `json:"kind"`
	Target string         `json:"target"`
	ID     string         `json:"id"`
	Data   map[string]any `json:"data,omitempty"`
	Seq    uint64         `json:"seq"`
}

// ScriptFault makes the next Count requests through the script (any path) fail: Status (429 gets Retry-After),
// or a dropped connection.
type ScriptFault struct {
	Status     int
	RetryAfter time.Duration // sent as whole seconds with a 429 or 503
	Count      int           // requests it applies to; default 1
	Drop       bool
	Body       string
}

// Feed is the change feed's answer.
type Feed struct {
	Changes []Change `json:"changes"`
	Sync    string   `json:"sync"` // pass back as ?sync= to read only later changes
}

// Script is one fake's change script. It is safe for concurrent use.
type Script struct {
	clock *clock.Fake
	auth  func(*http.Request) bool

	// Apply, when set, is called with each change as it is applied, in order, outside the script's lock: the fake
	// makes the change visible in its own API.
	Apply func(Change)

	tick    sync.Mutex // serialises Tick, so Apply and socket frames see changes in order
	mu      sync.Mutex
	pending []Change
	log     []Change
	epoch   uint64
	faults  []ScriptFault
	holds   []*Hold
	notify  chan struct{} // closed and replaced when changes are applied or sync tokens expire
	sockets map[net.Conn]struct{}
}

// NewScript returns a script on clk. auth, when set, must accept a request for the feed and the socket.
func NewScript(clk *clock.Fake, auth func(*http.Request) bool) *Script {
	return &Script{clock: clk, auth: auth, epoch: 1, notify: make(chan struct{}), sockets: map[net.Conn]struct{}{}}
}

// Clock returns the script's clock.
func (s *Script) Clock() *clock.Fake { return s.clock }

// At schedules changes; a change whose time has come applies at the next Advance, Tick or request.
func (s *Script) At(changes ...Change) {
	s.mu.Lock()
	s.pending = append(s.pending, changes...)
	slices.SortStableFunc(s.pending, func(a, b Change) int { return a.At.Compare(b.At) })
	s.mu.Unlock()
	s.Tick()
}

// Advance moves the clock by d and applies the changes that came due.
func (s *Script) Advance(d time.Duration) {
	s.clock.Advance(d)
	s.Tick()
}

// Tick applies the changes due at the clock's time.
func (s *Script) Tick() {
	s.tick.Lock()
	defer s.tick.Unlock()
	now := s.clock.Now()
	s.mu.Lock()
	var due []Change
	for len(s.pending) > 0 && !s.pending[0].At.After(now) {
		c := s.pending[0]
		s.pending = s.pending[1:]
		c.Seq = uint64(len(s.log)) + 1
		s.log = append(s.log, c)
		due = append(due, c)
	}
	var socks []net.Conn
	if len(due) > 0 {
		close(s.notify)
		s.notify = make(chan struct{})
		for c := range s.sockets {
			socks = append(socks, c)
		}
	}
	apply := s.Apply
	s.mu.Unlock()
	for _, c := range due {
		if apply != nil {
			apply(c)
		}
		b, err := json.Marshal(c)
		if err != nil {
			continue
		}
		for _, conn := range socks {
			if writeWSText(conn, b) != nil {
				s.closeSocket(conn)
			}
		}
	}
}

// Applied returns the changes applied so far.
func (s *Script) Applied() []Change {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.log)
}

// Fail queues faults for the next requests through the script.
func (s *Script) Fail(f ...ScriptFault) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.faults = append(s.faults, f...)
}

// ExpireSync makes every sync token handed out so far answer 410: the client must read from the start again.
func (s *Script) ExpireSync() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.epoch++
	close(s.notify)
	s.notify = make(chan struct{})
}

// DropSockets closes every open WebSocket without a close frame.
func (s *Script) DropSockets() {
	s.mu.Lock()
	socks := s.sockets
	s.sockets = map[net.Conn]struct{}{}
	s.mu.Unlock()
	for c := range socks {
		_ = c.Close()
	}
}

// Sockets returns the number of open WebSockets.
func (s *Script) Sockets() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.sockets)
}

func (s *Script) closeSocket(c net.Conn) {
	s.mu.Lock()
	delete(s.sockets, c)
	s.mu.Unlock()
	_ = c.Close()
}

// Handler runs the script in front of a fake's handler: queued faults first, then the script's endpoints, then
// next. A nil Script passes everything to next.
func (s *Script) Handler(next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Tick()
		if h := s.takeHold(r); h != nil {
			h.wait(r)
		}
		if f, ok := s.takeFault(); ok {
			if f.RetryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(int((f.RetryAfter+time.Second-1)/time.Second)))
			}
			serveFault(w, r, Fault{Status: f.Status, Body: f.Body, Drop: f.Drop})
			return
		}
		if !strings.HasPrefix(r.URL.Path, ScriptPrefix) {
			next.ServeHTTP(w, r)
			return
		}
		if s.auth != nil && !s.auth(r) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch strings.TrimPrefix(r.URL.Path, ScriptPrefix) {
		case "changes":
			s.feed(w, r)
		case "socket":
			s.socket(w, r)
		default:
			http.NotFound(w, r)
		}
	})
}

// Hold holds the next request through the script that match accepts (match must not block): it waits, before
// the script's faults and the fake see it, until Release, then goes on as usual. Held is closed once a request is
// being held. One request is held per Hold; Release before any came makes the Hold pass everything.
type Hold struct {
	match    func(*http.Request) bool
	held     chan struct{}
	released chan struct{}
	once     sync.Once
}

// Hold arms a hold (see Hold).
func (s *Script) Hold(match func(*http.Request) bool) *Hold {
	h := &Hold{match: match, held: make(chan struct{}), released: make(chan struct{})}
	s.mu.Lock()
	s.holds = append(s.holds, h)
	s.mu.Unlock()
	return h
}

// Held is closed when a request is being held.
func (h *Hold) Held() <-chan struct{} { return h.held }

// Release lets the held request (and the hold) go; it may be called more than once.
func (h *Hold) Release() { h.once.Do(func() { close(h.released) }) }

func (h *Hold) wait(r *http.Request) {
	close(h.held)
	select {
	case <-h.released:
	case <-r.Context().Done():
	}
}

// takeHold returns (and disarms) the first armed Hold that matches r.
func (s *Script) takeHold(r *http.Request) *Hold {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, h := range s.holds {
		select {
		case <-h.released:
			continue // released unused
		default:
		}
		if h.match(r) {
			s.holds = slices.Delete(s.holds, i, i+1)
			return h
		}
	}
	return nil
}

func (s *Script) takeFault() (ScriptFault, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.faults) == 0 {
		return ScriptFault{}, false
	}
	f := &s.faults[0]
	out := *f
	if f.Count <= 1 {
		s.faults = s.faults[1:]
	} else {
		f.Count--
	}
	return out, true
}

func parseSync(tok string) (epoch, seq uint64, err error) {
	if tok == "" {
		return 0, 0, nil
	}
	e, q, ok := strings.Cut(tok, ".")
	if !ok {
		return 0, 0, errors.New("sync")
	}
	if epoch, err = strconv.ParseUint(e, 10, 64); err != nil {
		return 0, 0, err
	}
	seq, err = strconv.ParseUint(q, 10, 64)
	return epoch, seq, err
}

func (s *Script) feed(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	q := r.URL.Query()
	epoch, since, err := parseSync(q.Get("sync"))
	if err != nil {
		http.Error(w, "bad sync token", http.StatusBadRequest)
		return
	}
	var wait time.Duration
	if v := q.Get("wait"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			http.Error(w, "bad wait", http.StatusBadRequest)
			return
		}
		wait = min(time.Duration(n)*time.Second, MaxScriptWait)
	}
	var timer clock.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		s.mu.Lock()
		cur, n, notify := s.epoch, uint64(len(s.log)), s.notify
		if epoch != 0 && epoch != cur {
			s.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusGone)
			_, _ = w.Write([]byte(`{"error":"sync_token_expired"}`))
			return
		}
		var out []Change
		if since < n {
			out = slices.Clone(s.log[since:])
		}
		s.mu.Unlock()
		etag := fmt.Sprintf(`"%d.%d"`, cur, n)
		if len(out) == 0 && wait > 0 {
			if timer == nil {
				timer = s.clock.NewTimer(wait)
			}
			select {
			case <-notify:
				continue
			case <-timer.C():
				wait = 0
				continue
			case <-r.Context().Done():
				return
			}
		}
		w.Header().Set("ETag", etag)
		if len(out) == 0 && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if out == nil {
			out = []Change{}
		}
		writeJSON(w, http.StatusOK, Feed{Changes: out, Sync: fmt.Sprintf("%d.%d", cur, n)})
		return
	}
}

const wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// socket upgrades to a WebSocket (RFC 6455, HTTP/1.1 only) that receives every change applied from now on.
func (s *Script) socket(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if r.Method != http.MethodGet || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || key == "" {
		http.Error(w, "websocket upgrade required", http.StatusBadRequest)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket needs HTTP/1.1", http.StatusHTTPVersionNotSupported)
		return
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	sum := sha1.Sum([]byte(key + wsGUID)) //nolint:gosec // G401: RFC 6455
	// The upgrade answer and the registration happen under the tick lock: a change applied once the client has the
	// 101 reaches this socket, and no change frame interleaves with the answer.
	s.tick.Lock()
	defer s.tick.Unlock()
	_, err = fmt.Fprintf(rw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Accept: %s\r\n\r\n", base64.StdEncoding.EncodeToString(sum[:]))
	if err == nil {
		err = rw.Flush()
	}
	if err != nil {
		_ = conn.Close()
		return
	}
	s.mu.Lock()
	s.sockets[conn] = struct{}{}
	s.mu.Unlock()
	// Read (and discard) client frames until the client goes away, so a closed socket is forgotten.
	go func() {
		_, _ = io.Copy(io.Discard, rw.Reader)
		s.closeSocket(conn)
	}()
}

// writeWSText writes one unmasked text frame (server to client).
func writeWSText(c net.Conn, payload []byte) error { return writeWSFrame(c, 0x1, payload) }

// writeWSFrame writes one unmasked, final server frame with opcode op.
func writeWSFrame(c net.Conn, op byte, payload []byte) error {
	hdr := []byte{0x80 | op}
	switch n := len(payload); {
	case n < 126:
		hdr = append(hdr, byte(n))
	case n <= 0xffff:
		hdr = append(hdr, 126, byte(n>>8), byte(n))
	default:
		hdr = append(hdr, 127)
		hdr = binary.BigEndian.AppendUint64(hdr, uint64(n))
	}
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.Write(append(hdr, payload...))
	return err
}
