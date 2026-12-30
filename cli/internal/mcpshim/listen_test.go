package mcpshim

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const listenLine = `{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},` +
	`"notifications":{"toolsListChanged":true}}}`

// listenGateway answers the nth subscriptions/listen with streams[n], and anything else with an empty result. Past the last
// one it refuses, as a gateway does once the access ended.
type listenGateway struct {
	streams []func(r *http.Request, send func(string))
	opened  chan time.Time
	other   chan string // the methods of the other messages
}

func (g *listenGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	var msg struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.NewDecoder(r.Body).Decode(&msg)
	if msg.Method != "subscriptions/listen" {
		g.other <- msg.Method
		jsonReply(w, map[string]any{"jsonrpc": "2.0", "id": msg.ID, "result": map[string]any{}})
		return
	}
	n := len(g.opened)
	g.opened <- time.Now()
	if n >= len(g.streams) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = io.WriteString(w, `{"status":401,"code":"unauthenticated"}`)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	g.streams[n](r, func(line string) {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", line)
		w.(http.Flusher).Flush()
	})
}

const (
	ack      = `{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7},"notifications":{"toolsListChanged":true}}}`
	ackNone  = `{"jsonrpc":"2.0","method":"notifications/subscriptions/acknowledged","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7},"notifications":{}}}`
	changed  = `{"jsonrpc":"2.0","method":"notifications/tools/list_changed","params":{"_meta":{"io.modelcontextprotocol/subscriptionId":7}}}`
	regular  = `{"jsonrpc":"2.0","id":7,"result":{"resultType":"complete"}}`
	pingLine = `{"jsonrpc":"2.0","id":8,"method":"tools/list"}`
)

// listener is a client of a shim in front of g.
type listener struct {
	t     *testing.T
	in    *io.PipeWriter
	lines chan string
	ended chan error
}

func listenTo(t *testing.T, g *listenGateway, every time.Duration) *listener {
	t.Helper()
	g.opened, g.other = make(chan time.Time, 100), make(chan string, 100)
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	l := &listener{t: t, in: inW, lines: make(chan string, 100), ended: make(chan error, 1)}
	s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL + "/mcp", In: inR, Out: outW, listenEvery: every}
	go func() { l.ended <- s.Run(t.Context()); _ = outW.Close() }()
	go func() {
		for sc := bufio.NewScanner(outR); sc.Scan(); {
			l.lines <- sc.Text()
		}
		close(l.lines)
	}()
	t.Cleanup(func() { _ = inW.Close() })
	return l
}

func (l *listener) send(line string) {
	l.t.Helper()
	if _, err := io.WriteString(l.in, line+"\n"); err != nil {
		l.t.Fatal(err)
	}
}

func (l *listener) want(when, line string) {
	l.t.Helper()
	select {
	case got := <-l.lines:
		if got != line {
			l.t.Fatalf("%s: %s, want %s", when, got, line)
		}
	case <-time.After(10 * time.Second):
		l.t.Fatalf("%s: nothing", when)
	}
}

// TestListenGoesOn: a stream that the gateway ended is opened again, which the client sees only by being told once that its
// tools may have changed, after the new stream is there. A gateway that ends each stream at once isn't asked without a
// pause. A refused opening is the request's one answer.
func TestListenGoesOn(t *testing.T) {
	const every = 200 * time.Millisecond
	short := func(_ *http.Request, send func(string)) { send(ack); send(regular) }
	g := &listenGateway{streams: []func(*http.Request, func(string)){short, short,
		func(_ *http.Request, send func(string)) { send(ack); send(changed); send(regular) }}}
	l := listenTo(t, g, every)
	l.send(listenLine)
	l.want("first stream", ack)
	l.want("second stream", changed)
	l.want("third stream", changed)
	l.want("a change on the third stream", changed)
	select {
	case got := <-l.lines:
		if !strings.Contains(got, `"id":7`) || !strings.Contains(got, `"code":"unauthenticated"`) {
			t.Fatalf("refused: %s", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a refused opening isn't answered")
	}
	_ = l.in.Close()
	if err := <-l.ended; err != nil {
		t.Fatal(err)
	}
	for got := range l.lines {
		t.Errorf("also sent: %s", got)
	}
	close(g.opened)
	var last time.Time
	n := 0
	for at := range g.opened {
		if n++; n > 1 && at.Sub(last) < every-20*time.Millisecond { // both are taken a little late
			t.Errorf("opening %d came %v after the one before", n, at.Sub(last))
		}
		last = at
	}
	if n != 4 {
		t.Errorf("%d openings, want 4", n)
	}
}

// TestListenEndsWithTheClient: a cancelled stream, and any once the client is gone, ends at the gateway too and isn't opened
// again; without this it would now go on for ever.
func TestListenEndsWithTheClient(t *testing.T) {
	for name, end := range map[string]func(l *listener){
		"cancelled": func(l *listener) {
			l.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
		},
		"gone": func(l *listener) { _ = l.in.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			closed := make(chan struct{})
			g := &listenGateway{streams: []func(*http.Request, func(string)){func(r *http.Request, send func(string)) {
				send(ack)
				<-r.Context().Done()
				close(closed)
			}}}
			l := listenTo(t, g, time.Millisecond)
			l.send(listenLine)
			l.want("open", ack)
			end(l)
			select {
			case <-closed:
			case <-time.After(10 * time.Second):
				t.Fatal("the stream stays open at the gateway")
			}
			if name == "cancelled" {
				l.send(pingLine)
				l.want("the next request", `{"id":8,"jsonrpc":"2.0","result":{}}`)
				_ = l.in.Close()
			}
			select {
			case err := <-l.ended:
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the server doesn't end")
			}
			for got := range l.lines {
				t.Errorf("also sent: %s", got)
			}
			if len(g.opened) != 1 {
				t.Errorf("%d openings", len(g.opened))
			}
			close(g.other)
			for m := range g.other {
				if m != "tools/list" {
					t.Errorf("the gateway was sent %s", m)
				}
			}
		})
	}
}

// TestListenToNothingEnds: a gateway that agreed to announce nothing ends the request at once, and that is the answer.
func TestListenToNothingEnds(t *testing.T) {
	g := &listenGateway{streams: []func(*http.Request, func(string)){func(_ *http.Request, send func(string)) { send(ackNone); send(regular) }}}
	l := listenTo(t, g, time.Millisecond)
	l.send(listenLine)
	l.want("open", ackNone)
	l.want("the end", regular)
	_ = l.in.Close()
	if err := <-l.ended; err != nil || len(g.opened) != 1 {
		t.Fatalf("%d openings, %v", len(g.opened), err)
	}
}
