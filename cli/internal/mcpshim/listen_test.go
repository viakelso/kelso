package mcpshim

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

const listenLine = `{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},` +
	`"notifications":{"toolsListChanged":true}}}`

// listenGateway answers the nth subscriptions/listen with streams[n], and anything else with an empty result. Past the last
// one it refuses, as a gateway does once the access ended.
type listenGateway struct {
	streams []func(r *http.Request, send func(string))
	instead map[int]http.HandlerFunc // answers the nth in place of a stream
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
	if h := g.instead[n]; h != nil {
		h(w, r)
		return
	}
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
	log   *strings.Builder // read it once the shim has ended
	lines chan string
	ended chan error
}

func listenTo(t *testing.T, g *listenGateway, every time.Duration, mod ...func(*Shim)) *listener {
	t.Helper()
	g.opened, g.other = make(chan time.Time, 100), make(chan string, 100)
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	l := &listener{t: t, in: inW, lines: make(chan string, 100), ended: make(chan error, 1), log: &strings.Builder{}}
	s := &Shim{HTTP: srv.Client(), Endpoint: srv.URL + "/mcp", In: inR, Out: outW, Log: l.log, listenEvery: every}
	for _, m := range mod {
		m(s)
	}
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
	time.Sleep(3 * every) // the refusal ends it: another opening would come now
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
			if l.log.Len() > 0 {
				t.Errorf("on stderr: %s", l.log)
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

// end closes the input and returns what else was sent.
func (l *listener) end() (rest []string) {
	l.t.Helper()
	_ = l.in.Close()
	select {
	case err := <-l.ended:
		if err != nil {
			l.t.Error(err)
		}
	case <-time.After(10 * time.Second):
		l.t.Fatal("the server doesn't end")
	}
	for got := range l.lines {
		rest = append(rest, got)
	}
	return rest
}

func problem(status int, body string, header ...string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		if len(header) == 2 {
			w.Header().Set(header[0], header[1])
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// failNth makes the nth request of the shim fail with err, as the SDK's client does when it gets no token.
func failNth(n int, err error) func(*Shim) {
	return func(s *Shim) {
		next, i := s.HTTP.Transport, 0
		s.HTTP.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
			if i++; i == n+1 {
				return nil, err
			}
			return next.RoundTrip(r)
		})
	}
}

// TestListenSurvivesAnOutage: what passes doesn't end a stream that the client has the acknowledgement of. It isn't told; the
// next stream says that the tools may have changed. The shim waits as long as the gateway asks.
func TestListenSurvivesAnOutage(t *testing.T) {
	wait := func(_ *http.Request, send func(string)) { send(ack); send(regular) }
	hold := func(r *http.Request, send func(string)) { send(ack); <-r.Context().Done() }
	one := 1
	for name, c := range map[string]struct {
		instead http.HandlerFunc
		mod     func(*Shim)
		pause   time.Duration
	}{
		"check unavailable":   {instead: problem(503, `{"status":503,"code":"check_unavailable","can_pass":true,"retry_after":1}`), pause: time.Second},
		"rate limited":        {instead: problem(429, `{"status":429,"code":"rate_limited"}`, "Retry-After", "1"), pause: time.Second},
		"a proxy's 502":       {instead: problem(502, `bad gateway`)},
		"connection cut":      {instead: func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }},
		"stream cut":          {instead: func(w http.ResponseWriter, _ *http.Request) { cutStream(w, ack) }},
		"no token now":        {mod: failNth(1, &kelso.OAuthError{Status: 503, Code: "temporarily_unavailable", RetryAfter: &one}), pause: time.Second},
		"gateway unreachable": {mod: failNth(1, &net.OpError{Op: "dial", Err: errors.New("connection refused")})},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := &listenGateway{streams: []func(*http.Request, func(string)){wait, hold, hold}}
			var mods []func(*Shim)
			if c.mod != nil {
				mods = append(mods, c.mod)
			} else {
				g.instead = map[int]http.HandlerFunc{1: c.instead}
			}
			l := listenTo(t, g, 50*time.Millisecond, mods...)
			l.send(listenLine)
			l.want("open", ack)
			begun := time.Now()
			if name == "stream cut" {
				l.want("the stream that is cut", changed)
			}
			l.want("after the outage", changed)
			if took := time.Since(begun); took < c.pause {
				t.Errorf("tried again after %v, asked for %v", took, c.pause)
			}
			if rest := l.end(); len(rest) > 0 {
				t.Errorf("also sent: %s", rest)
			}
			if n := strings.Count(l.log.String(), "interrupted"); n != 1 || strings.Contains(l.log.String(), "too large") {
				t.Errorf("on stderr: %q", l.log)
			}
		})
	}
}

func cutStream(w http.ResponseWriter, line string) {
	w.Header().Set("Content-Type", "text/event-stream")
	_, _ = fmt.Fprintf(w, "data: %s\n\n", line)
	w.(http.Flusher).Flush()
	panic(http.ErrAbortHandler)
}

// TestListenEndsWithARefusal: any other answer is the client's, once and for good. So is the first opening's, whatever it is.
func TestListenEndsWithARefusal(t *testing.T) {
	const every = 20 * time.Millisecond
	first := func(_ *http.Request, send func(string)) { send(ack); send(regular) }
	stopped := problem(403, `{"status":403,"code":"app_stopped","can_pass":true}`)
	for name, c := range map[string]struct {
		instead map[int]http.HandlerFunc
		mod     func(*Shim)
		opened  int
		code    string
	}{
		"app stopped":               {instead: map[int]http.HandlerFunc{1: stopped}, opened: 2, code: "app_stopped"},
		"no token for the app":      {mod: failNth(1, &kelso.OAuthError{Status: 400, Code: "unauthorized_client", Cause: "app_stopped"}), opened: 1, code: "unauthorized_client"},
		"signed out":                {mod: failNth(1, kelso.ErrSignedOut), opened: 1, code: "unauthenticated"},
		"not yet open, unavailable": {instead: map[int]http.HandlerFunc{0: problem(503, `{"status":503,"code":"check_unavailable"}`)}, opened: 1, code: "check_unavailable"},
	} {
		t.Run(name, func(t *testing.T) {
			g := &listenGateway{streams: []func(*http.Request, func(string)){first, first, first}, instead: c.instead}
			var mods []func(*Shim)
			if c.mod != nil {
				mods = append(mods, c.mod)
			}
			l := listenTo(t, g, every, mods...)
			l.send(listenLine)
			if _, early := c.instead[0]; !early {
				l.want("open", ack)
			}
			select {
			case got := <-l.lines:
				if !strings.Contains(got, `"id":7`) || !strings.Contains(got, `"code":"`+c.code+`"`) {
					t.Fatal(got)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("no answer")
			}
			time.Sleep(10 * every)
			if rest := l.end(); len(rest) > 0 || len(g.opened) != c.opened {
				t.Errorf("%d openings, want %d; also sent: %s", len(g.opened), c.opened, rest)
			}
		})
	}
}

// TestListenLimits: the time limit of a request ends neither a stream nor its wait for a change, but an opening that isn't
// acknowledged, and any other request. A stream that the gateway should have ended long ago is taken for dead.
func TestListenLimits(t *testing.T) {
	const limit = 300 * time.Millisecond
	short := func(s *Shim) { s.HTTP.Timeout = limit }
	hold := func(r *http.Request, send func(string)) { send(ack); <-r.Context().Done() }
	t.Run("a stream", func(t *testing.T) {
		t.Parallel()
		g := &listenGateway{streams: []func(*http.Request, func(string)){func(r *http.Request, send func(string)) {
			send(ack)
			select {
			case <-time.After(4 * limit):
				send(changed)
				<-r.Context().Done()
			case <-r.Context().Done():
			}
		}}}
		l := listenTo(t, g, time.Millisecond, short)
		l.send(listenLine)
		l.want("open", ack)
		l.want("a change after the limit", changed)
		if rest := l.end(); len(rest) > 0 || len(g.opened) != 1 {
			t.Errorf("%d openings; also sent: %s", len(g.opened), rest)
		}
	})
	silent := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}
	for name, line := range map[string]string{"an opening": listenLine, "another request": strings.Replace(pingLine, "8", "7", 1)} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			g := &listenGateway{instead: map[int]http.HandlerFunc{0: silent}}
			srv := httptest.NewServer(http.HandlerFunc(silent))
			defer srv.Close()
			l := listenTo(t, g, time.Millisecond, short, func(s *Shim) { s.Endpoint = srv.URL })
			begun := time.Now()
			l.send(line)
			select {
			case got := <-l.lines:
				if took := time.Since(begun); took < limit || !strings.Contains(got, `"id":7`) || !strings.Contains(got, `"error"`) {
					t.Errorf("after %v: %s", took, got)
				}
			case <-time.After(10 * time.Second):
				t.Error("waits for ever")
			}
			l.end()
		})
	}
	t.Run("a dead stream", func(t *testing.T) {
		t.Parallel()
		g := &listenGateway{streams: []func(*http.Request, func(string)){hold, hold}}
		l := listenTo(t, g, time.Millisecond, func(s *Shim) { s.listenMax = limit })
		l.send(listenLine)
		l.want("open", ack)
		l.want("the next stream", changed)
		l.end()
	})
}

// TestListenNoLongerAnnounced: a later stream that the gateway agrees to announce nothing on tells of no change, and its end is
// the answer.
func TestListenNoLongerAnnounced(t *testing.T) {
	g := &listenGateway{streams: []func(*http.Request, func(string)){
		func(_ *http.Request, send func(string)) { send(ack); send(regular) },
		func(_ *http.Request, send func(string)) { send(ackNone); send(regular) },
	}}
	l := listenTo(t, g, time.Millisecond)
	l.send(listenLine)
	l.want("open", ack)
	l.want("the end", regular)
	if rest := l.end(); len(rest) > 0 {
		t.Errorf("also sent: %s", rest)
	}
}

// TestNoAnswerToACancelledListen: neither what fails because of the cancellation nor an answer that was on its way.
func TestNoAnswerToACancelledListen(t *testing.T) {
	arrived := make(chan struct{})
	g := &listenGateway{instead: map[int]http.HandlerFunc{0: func(_ http.ResponseWriter, r *http.Request) { close(arrived); <-r.Context().Done() }}}
	l := listenTo(t, g, time.Millisecond)
	l.send(listenLine)
	<-arrived
	l.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
	l.send(pingLine)
	l.want("the next request", `{"id":8,"jsonrpc":"2.0","result":{}}`)
	if rest := l.end(); len(rest) > 0 {
		t.Errorf("also sent: %s", rest)
	}

	over, cancel := context.WithCancel(t.Context())
	cancel()
	var out strings.Builder
	env := envelope{ID: json.RawMessage(`7`), Method: methodListen, listening: &listening{over: over.Done(), open: func() {}}}
	if (&Shim{Out: &out}).emit([]byte(regular), env); out.Len() > 0 {
		t.Errorf("after the cancellation: %s", out.String())
	}
}

// TestListenWithAReusedID: a client that reuses the id of a stream it cancelled can cancel the second one too, and its end ends
// both.
func TestListenWithAReusedID(t *testing.T) {
	const cancelled = `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`
	hold := func(r *http.Request, send func(string)) { send(ack); <-r.Context().Done() }
	closed := make(chan struct{})
	g := &listenGateway{streams: []func(*http.Request, func(string)){hold,
		func(r *http.Request, send func(string)) { hold(r, send); close(closed) }, hold, hold}}
	l := listenTo(t, g, time.Millisecond)
	l.send(listenLine)
	l.want("first", ack)
	l.send(cancelled)
	l.send(listenLine)
	l.want("second", ack)
	time.Sleep(50 * time.Millisecond) // the first one's end is through
	l.send(cancelled)
	select {
	case <-closed:
	case <-time.After(10 * time.Second):
		t.Fatal("the second stream can't be cancelled")
	}
	l.send(listenLine)
	l.want("third", ack)
	l.send(listenLine)
	l.want("fourth, beside it", ack)
	l.end()

	// The first stream may end after the second one was read, which must stay known.
	env := envelope{ID: json.RawMessage(`7`), Method: methodListen}
	var s Shim
	_, endFirst := s.startListening(t.Context(), env)
	second, endSecond := s.startListening(t.Context(), env)
	defer endSecond()
	endFirst()
	if !s.cancelListening(envelope{Params: json.RawMessage(`{"requestId":7}`)}) || second.Err() == nil {
		t.Error("the end of the first stream makes the second one unknown")
	}
}

func TestRetryWait(t *testing.T) {
	for n, most := range []time.Duration{10, 15, 25, 45, 60, 60} {
		seen := map[time.Duration]bool{}
		for range 200 {
			w := retryWait(5*time.Second, 0, n)
			if w < 5*time.Second || w > most*time.Second {
				t.Fatalf("after %d failures: %v", n, w)
			}
			seen[w.Round(time.Second)] = true
			if w := retryWait(5*time.Second, 90*time.Second, n); w < 90*time.Second {
				t.Fatalf("asked for 90 s, waits %v", w)
			}
		}
		if len(seen) < 5 {
			t.Errorf("after %d failures all come back within %d s", n, len(seen))
		}
	}
}

// TestClientLeavesDuringARenewal: the gateway has used the refresh token up when the client cancels the stream or goes away.
// The new one is saved, or the next command would use the old one again, which ends the login.
func TestClientLeavesDuringARenewal(t *testing.T) {
	for name, leave := range map[string]func(l *listener){
		"cancelled": func(l *listener) {
			l.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
		},
		"gone": func(l *listener) { _ = l.in.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			renewing, left := make(chan struct{}), make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/oauth2/token" {
					t.Errorf("%s was asked for after the client left", r.URL.Path)
					return
				}
				// The headers come before the body with the token, and a client that leaves in between has sent none.
				if err := r.ParseForm(); err != nil || r.PostForm.Get("refresh_token") != "rt-old" {
					t.Errorf("no token in the request: %v", err)
				}
				close(renewing)
				<-left
				time.Sleep(100 * time.Millisecond) // the shim has read that it was left
				jsonReply(w, map[string]any{"access_token": "at-new", "token_type": "DPoP", "expires_in": 600, "refresh_token": "rt-new"})
			}))
			defer srv.Close()
			key, err := dpop.Generate()
			if err != nil {
				t.Fatal(err)
			}
			store := kelso.NewMemoryTokenStore(&kelso.Tokens{Refresh: "rt-login", Exchanged: map[string]string{kelso.ResourceMCP: "rt-old"}})
			c, err := kelso.New(kelso.Config{BaseURL: srv.URL, Key: key, Tokens: store})
			if err != nil {
				t.Fatal(err)
			}
			l := listenTo(t, &listenGateway{}, time.Millisecond, func(s *Shim) { s.HTTP, s.Endpoint = c.HTTPClient(kelso.ResourceMCP), srv.URL+"/mcp" })
			l.send(listenLine)
			<-renewing
			leave(l)
			close(left)
			if rest := l.end(); len(rest) > 0 {
				t.Errorf("also sent: %s", rest)
			}
			if got, err := store.Load(t.Context()); err != nil || got.Exchanged[kelso.ResourceMCP] != "rt-new" {
				t.Errorf("stored: %+v %v", got, err)
			}
		})
	}
}
