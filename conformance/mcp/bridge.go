package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Bridge limits.
const (
	// MaxBridgeMessage bounds one message in either direction (the stdio shim's own line limit).
	MaxBridgeMessage = 4 << 20
	// bridgeWait bounds how long one request waits for its response from the stdio server.
	bridgeWait = 2 * time.Minute
)

// Bridge serves an MCP server that speaks stdio (`kelso mcp`) as a streamable HTTP endpoint on loopback, so the
// conformance suite, which tests servers only by URL, can reach it. The bridge is a test adaptor: it carries
// messages and nothing else, and the HTTP transport behaviour the suite sees (status codes, headers, Origin checks)
// is the bridge's, not the stdio server's. The scenarios about that transport are therefore not run against it
// (see ExpectedFailures, kind "transport").
//
// One stdio server serves every HTTP client at once, so the bridge renumbers request ids: each request goes to the
// server with an id of the bridge's own and its response comes back with the client's id restored. Notifications
// from the server reach the request they belong to: a progress notification goes to the request that set its
// progress token, and anything else to every open subscriptions/listen request. A request from the server is
// refused (the suite's clients are never asked for anything by kelso).
//
// Messages go to the server at Budget, below the gateway's per-principal request budget (see ClientBudget), and a
// request `kelso mcp` answers with the gateway's rate_limited refusal all the same is sent again after the wait it
// names.
type Bridge struct {
	// Budget is the rate messages go to the server at; zero means ClientBudget. Set it before Start.
	Budget Budget

	in  io.Writer // the server's stdin
	out io.Reader // the server's stdout

	wmu sync.Mutex // serialises writes to in

	mu       sync.Mutex
	next     int64
	waiting  map[int64]*pending
	progress map[string]*pending // progress token (raw JSON) -> request
	closed   error               // set when the server's stdout ended

	paceOnce sync.Once
	pace     *pacer
	limited  atomic.Int64 // rate_limited refusals met
	srv      *http.Server
	ln       net.Listener
	url      string
}

// pending is one request waiting for its response.
type pending struct {
	clientID json.RawMessage
	listen   bool
	ch       chan json.RawMessage // server messages for this request; the response is the last
	done     chan struct{}        // closed when the server's output ends
}

// NewBridge returns a bridge between stdin and stdout of a stdio MCP server. Start serves it.
func NewBridge(stdin io.Writer, stdout io.Reader) *Bridge {
	return &Bridge{in: stdin, out: stdout, waiting: map[int64]*pending{}, progress: map[string]*pending{}}
}

// Start reads the server's output and serves HTTP on a free loopback port. URL then returns the endpoint.
func (b *Bridge) Start() error {
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	b.ln = ln
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	b.url = "http://localhost:" + port + "/mcp"
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", b.serveHTTP)
	b.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go b.readLoop()
	go func() { _ = b.srv.Serve(ln) }()
	return nil
}

// URL returns the bridge's endpoint (http://localhost:<port>/mcp) once started.
func (b *Bridge) URL() string { return b.url }

// pacer returns the bridge's pacer, made at Budget on first use.
func (b *Bridge) pacer() *pacer {
	b.paceOnce.Do(func() { b.pace = newPacer(b.Budget) })
	return b.pace
}

// RateLimited returns how many times a request got the gateway's rate_limited refusal (each then sent again).
func (b *Bridge) RateLimited() int64 { return b.limited.Load() }

// Close stops serving HTTP. The stdio server is the caller's to stop.
func (b *Bridge) Close() error {
	if b.srv == nil {
		return nil
	}
	return b.srv.Close() // ends open streams too: their clients are done
}

// message is the part of a JSON-RPC message the bridge reads.
type message struct {
	ID     json.RawMessage `json:"id,omitempty"`
	Method string          `json:"method,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

// errServerGone is the close reason when the stdio server's output ends.
var errServerGone = errors.New("mcp bridge: the stdio server's output ended")

// readLoop routes each line of the server's output until it ends.
func (b *Bridge) readLoop() {
	r := bufio.NewReaderSize(b.out, 64<<10)
	for {
		line, err := readBoundedLine(r, MaxBridgeMessage)
		if msg := bytes.TrimSpace(line); len(msg) > 0 {
			b.route(msg)
		}
		if err != nil && !errors.Is(err, errLineTooLong) {
			break
		}
	}
	b.mu.Lock()
	b.closed = errServerGone
	for id, p := range b.waiting {
		close(p.done)
		delete(b.waiting, id)
	}
	b.mu.Unlock()
}

var errLineTooLong = errors.New("mcp bridge: line too long")

// readBoundedLine reads one line of at most limit bytes; a longer one is consumed and reported as errLineTooLong.
func readBoundedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if !tooLong && len(buf)+len(chunk) <= limit {
			buf = append(buf, chunk...)
		} else {
			tooLong, buf = true, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if tooLong {
			return nil, errors.Join(errLineTooLong, err)
		}
		return buf, err
	}
}

// route delivers one server message to the request it belongs to.
func (b *Bridge) route(msg []byte) {
	var m message
	if json.Unmarshal(msg, &m) != nil {
		return
	}
	switch {
	case m.Method != "" && len(m.ID) > 0: // a request from the server
		_ = b.write(mustJSON(map[string]any{"jsonrpc": "2.0", "id": m.ID,
			"error": map[string]any{"code": -32601, "message": "the conformance bridge answers no server requests"}}))
	case m.Method != "": // a notification
		b.notify(m, msg)
	case len(m.ID) > 0: // a response
		id, err := strconv.ParseInt(string(m.ID), 10, 64)
		if err != nil {
			return
		}
		b.mu.Lock()
		p := b.waiting[id]
		delete(b.waiting, id)
		for tok, q := range b.progress {
			if q == p {
				delete(b.progress, tok)
			}
		}
		b.mu.Unlock()
		if p == nil {
			return
		}
		out, err := replaceID(msg, p.clientID)
		if err != nil {
			return
		}
		deliver(p, out)
		close(p.ch)
	}
}

// notify delivers a server notification: progress to its request, anything else to the open listen requests.
func (b *Bridge) notify(m message, raw []byte) {
	var params struct {
		Token json.RawMessage `json:"progressToken"`
	}
	_ = json.Unmarshal(m.Params, &params)
	b.mu.Lock()
	var to []*pending
	if m.Method == "notifications/progress" && len(params.Token) > 0 {
		if p := b.progress[string(params.Token)]; p != nil {
			to = append(to, p)
		}
	} else {
		for _, p := range b.waiting {
			if p.listen {
				to = append(to, p)
			}
		}
	}
	b.mu.Unlock()
	for _, p := range to {
		deliver(p, raw)
	}
}

// deliver hands msg to p without blocking the read loop for long: a request that stopped reading loses it.
func deliver(p *pending, msg []byte) {
	select {
	case p.ch <- msg:
	case <-time.After(5 * time.Second):
	}
}

// replaceID returns msg with its id set to id (raw JSON), every other member as it was.
func replaceID(msg []byte, id json.RawMessage) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(msg, &obj); err != nil {
		return nil, err
	}
	obj["id"] = id
	return json.Marshal(obj)
}

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		return []byte(`{}`)
	}
	return b
}

// write sends one message to the server, one line.
func (b *Bridge) write(msg []byte) error {
	b.wmu.Lock()
	defer b.wmu.Unlock()
	_, err := b.in.Write(append(bytes.Clone(msg), '\n'))
	return err
}

// rpcError is a JSON-RPC error the bridge makes itself for an HTTP request.
func rpcError(w http.ResponseWriter, status int, id json.RawMessage, code int, text string) {
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(mustJSON(map[string]any{"jsonrpc": "2.0", "id": id,
		"error": map[string]any{"code": code, "message": text}}))
}

func (b *Bridge) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxBridgeMessage+1))
	if err != nil || len(body) > MaxBridgeMessage {
		rpcError(w, http.StatusRequestEntityTooLarge, nil, -32600, "message too large")
		return
	}
	body = bytes.TrimSpace(body)
	var m message
	if len(body) == 0 || body[0] != '{' || json.Unmarshal(body, &m) != nil {
		rpcError(w, http.StatusBadRequest, nil, -32700, "parse error")
		return
	}
	if m.Method == "" || len(m.ID) == 0 || string(m.ID) == "null" { // a notification or a response
		if m.Method == "notifications/cancelled" {
			// Its requestId is the client's id, which the server never saw (requests go under the bridge's ids,
			// and clients may share ids), so it can't be forwarded without cancelling the wrong request. The
			// bridge cancels for a client that goes away instead (see request).
			w.WriteHeader(http.StatusAccepted)
			return
		}
		if b.pacer().wait(r.Context()) != nil {
			return
		}
		if err := b.write(body); err != nil {
			rpcError(w, http.StatusBadGateway, nil, -32603, "the stdio server is gone")
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	b.request(w, r, m, body)
}

// request forwards one request under a bridge id and answers with its response, as SSE when the client accepts it.
// A response that is kelso's rate-limited refusal (the gateway's per-principal budget, relayed by `kelso mcp` as a
// JSON-RPC error whose data has code rate_limited) is not passed on: the request is sent again after the wait the
// gateway asked for, as the Relay does on the HTTP leg.
func (b *Bridge) request(w http.ResponseWriter, r *http.Request, m message, body []byte) {
	var params struct {
		Meta struct {
			Token json.RawMessage `json:"progressToken"`
		} `json:"_meta"`
	}
	_ = json.Unmarshal(m.Params, &params)
	sse := acceptsSSE(r.Header.Values("Accept"))
	var flusher http.Flusher
	started := false
	start := func() {
		if started || !sse {
			return
		}
		started = true
		flusher, _ = w.(http.Flusher)
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
	}
	fail := func(status, code int, text string) {
		if !started {
			rpcError(w, status, m.ID, code, text)
		}
	}
	for attempt := 0; ; attempt++ {
		if b.pacer().wait(r.Context()) != nil {
			return
		}
		p, id, forget, err := b.send(m, body, params.Meta.Token)
		if err != nil {
			fail(http.StatusBadGateway, -32603, "the stdio server is gone")
			return
		}
		start()
		final, wait, ok := b.await(w, r, p, sse, flusher, attempt < maxRateRetries)
		forget()
		switch {
		case !ok:
			switch {
			case r.Context().Err() != nil:
				// The client went away: tell the server, so it stops the request (a listen stream would
				// otherwise stay open at the gateway until it ends by itself).
				_ = b.write(mustJSON(map[string]any{"jsonrpc": "2.0", "method": "notifications/cancelled",
					"params": map[string]any{"requestId": id, "reason": "the HTTP client went away"}}))
			case wait < 0:
				fail(http.StatusGatewayTimeout, -32603, "no response from the stdio server")
			default:
				fail(http.StatusBadGateway, -32603, "the stdio server is gone")
			}
			return
		case final != nil:
			if sse {
				writeEvent(w, flusher, final)
			} else {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write(final)
			}
			return
		}
		b.limited.Add(1)
		t := time.NewTimer(wait)
		select {
		case <-t.C:
		case <-r.Context().Done():
			t.Stop()
			return
		}
	}
}

// send registers a request under a new bridge id and writes it to the server. forget unregisters it.
func (b *Bridge) send(m message, body []byte, token json.RawMessage) (*pending, int64, func(), error) {
	p := &pending{clientID: m.ID, listen: m.Method == "subscriptions/listen",
		ch: make(chan json.RawMessage, 64), done: make(chan struct{})}
	b.mu.Lock()
	if b.closed != nil {
		err := b.closed
		b.mu.Unlock()
		return nil, 0, nil, err
	}
	b.next++
	id := b.next
	b.waiting[id] = p
	if len(token) > 0 {
		b.progress[string(token)] = p
	}
	b.mu.Unlock()
	forget := func() {
		b.mu.Lock()
		if b.waiting[id] == p {
			delete(b.waiting, id)
		}
		for tok, q := range b.progress {
			if q == p {
				delete(b.progress, tok)
			}
		}
		b.mu.Unlock()
	}
	out, err := replaceID(body, json.RawMessage(strconv.FormatInt(id, 10)))
	if err == nil {
		err = b.write(out)
	}
	if err != nil {
		forget()
		return nil, 0, nil, err
	}
	return p, id, forget, nil
}

// await streams p's notifications (when sse) and returns its response. When retry is set and the response is a
// rate-limited refusal, it returns no response and the wait instead. ok is false when there is no response: the
// server ended (wait 0), the wait for it timed out (wait < 0), or the client went away.
func (b *Bridge) await(w http.ResponseWriter, r *http.Request, p *pending, sse bool, flusher http.Flusher,
	retry bool) (final []byte, wait time.Duration, ok bool) {
	var timeout <-chan time.Time
	if !p.listen { // a listen stream ends when the server ends it or the client goes away
		t := time.NewTimer(bridgeWait)
		defer t.Stop()
		timeout = t.C
	}
	for {
		select {
		case msg, open := <-p.ch:
			if !open {
				return nil, 0, false
			}
			var mm message
			_ = json.Unmarshal(msg, &mm)
			if mm.Method != "" {
				if sse {
					writeEvent(w, flusher, msg)
				}
				continue
			}
			if d, limited := rateLimited(msg); limited && retry {
				return nil, d, true
			}
			return msg, 0, true
		case <-p.done:
			return nil, 0, false
		case <-timeout:
			return nil, -1, false
		case <-r.Context().Done():
			return nil, 0, false
		}
	}
}

func writeEvent(w http.ResponseWriter, flusher http.Flusher, msg []byte) {
	_, _ = fmt.Fprintf(w, "event: message\ndata: %s\n\n", msg)
	if flusher != nil {
		flusher.Flush()
	}
}

// rateLimited reports whether msg is `kelso mcp`'s relay of the gateway's rate_limited refusal, and how long to wait.
func rateLimited(msg []byte) (time.Duration, bool) {
	var e struct {
		Error *struct {
			Data struct {
				Code    string `json:"code"`
				Problem struct {
					RetryAfter int `json:"retry_after"`
				} `json:"problem"`
			} `json:"data"`
		} `json:"error"`
	}
	if json.Unmarshal(msg, &e) != nil || e.Error == nil || e.Error.Data.Code != "rate_limited" {
		return 0, false
	}
	return retryAfter(strconv.Itoa(e.Error.Data.Problem.RetryAfter)), true
}

// acceptsSSE reports whether an Accept header lists text/event-stream.
func acceptsSSE(values []string) bool {
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			if mt, _, err := mime.ParseMediaType(strings.TrimSpace(part)); err == nil && mt == "text/event-stream" {
				return true
			}
		}
	}
	return false
}
