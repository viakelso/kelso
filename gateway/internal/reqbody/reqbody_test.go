package reqbody_test

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/reqbody"
)

func guard(t *testing.T, l reqbody.Limits) *reqbody.Guard {
	t.Helper()
	g, err := reqbody.New(l, nil)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestLimits(t *testing.T) {
	for _, l := range []reqbody.Limits{{Max: -1}, {Public: -1}, {Timeout: -1}, {Pending: -1}, {Max: 10, Public: 11}} {
		if _, err := reqbody.New(l, nil); err == nil {
			t.Errorf("%+v accepted", l)
		}
	}
	if g := guard(t, reqbody.Limits{}); g.Max() != reqbody.DefaultMax {
		t.Errorf("default %d", g.Max())
	}
	guard(t, reqbody.Limits{Max: 10}) // the default size before sign-in follows a smaller Max
}

func TestReadAll(t *testing.T) {
	g := guard(t, reqbody.Limits{Max: 100, Public: 10})
	refused := errors.New("who are you")
	for _, tc := range []struct {
		name    string
		size    int
		chunked bool
		auth    error // of the caller; nil accepts it
		signed  bool  // authenticated already
		want    error
		asked   bool
	}{
		{name: "small, from anyone", size: 10, auth: refused},
		{name: "over the public size, a stranger", size: 11, auth: refused, want: refused, asked: true},
		{name: "over the public size, a caller", size: 100, asked: true},
		{name: "over the size, a caller", size: 101, want: reqbody.ErrTooLarge},
		{name: "over the size and no length, a caller", size: 101, chunked: true, want: reqbody.ErrTooLarge, asked: true},
		{name: "authenticated already", size: 100, signed: true},
		{name: "authenticated already, over the size", size: 101, signed: true, chunked: true, want: reqbody.ErrTooLarge},
		{name: "empty", size: 0, auth: refused},
	} {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("a", tc.size)))
		if tc.chunked {
			r.ContentLength = -1
		}
		asked := false
		auth := func() error { asked = true; return tc.auth }
		if tc.signed {
			auth = nil
		}
		b, err := g.ReadAll(r, auth)
		if !errors.Is(err, tc.want) || asked != tc.asked || (err == nil && len(b) != tc.size) {
			t.Errorf("%s: %d bytes, %v, asked %v", tc.name, len(b), err, asked)
		}
	}
}

// serve runs h under g and returns its address.
func serve(t *testing.T, g *reqbody.Guard, h http.HandlerFunc) string {
	t.Helper()
	srv := httptest.NewServer(g.Handler(g.Handler(h))) // guarded twice is guarded once
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().String()
}

// post opens a request that announces a body of size bytes and sends the first ones.
func post(t *testing.T, addr string, size int, first string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", size, first); err != nil {
		t.Fatal(err)
	}
	return c, bufio.NewReader(c)
}

func answer(t *testing.T, r *bufio.Reader) string {
	t.Helper()
	res, err := http.ReadResponse(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

// read answers with the body, or with which error ended it.
func read(g *reqbody.Guard) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		b, err := g.ReadAll(r, nil)
		switch {
		case errors.Is(err, reqbody.ErrSlow):
			_, _ = io.WriteString(w, "slow")
		case errors.Is(err, reqbody.ErrBusy):
			_, _ = io.WriteString(w, "busy")
		case err != nil:
			_, _ = io.WriteString(w, "error: "+err.Error())
		default:
			_, _ = w.Write(b)
		}
	}
}

// A body that trickles in is cut at the deadline, however often a byte comes.
func TestSlowBodyIsCut(t *testing.T) {
	g := guard(t, reqbody.Limits{Timeout: 300 * time.Millisecond})
	c, r := post(t, serve(t, g, read(g)), 1000, "a")
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			case <-time.After(20 * time.Millisecond):
				if _, err := io.WriteString(c, "a"); err != nil {
					return
				}
			}
		}
	}()
	if got := answer(t, r); got != "slow" {
		t.Fatalf("%q", got)
	}
}

// Once the body has arrived, its deadline is over: a handler that takes longer still answers, and its request's
// context lives on.
func TestDeadlineEndsWithTheBody(t *testing.T) {
	const timeout = 200 * time.Millisecond
	g := guard(t, reqbody.Limits{Timeout: timeout})
	addr := serve(t, g, func(w http.ResponseWriter, r *http.Request) {
		if _, err := g.ReadAll(r, nil); err != nil {
			t.Error(err)
		}
		select {
		case <-r.Context().Done():
			_, _ = io.WriteString(w, "ended")
		case <-time.After(3 * timeout):
			_, _ = io.WriteString(w, "done")
		}
	})
	c, r := post(t, addr, 1, "a")
	for i := range 2 { // the connection is good for another request too
		if i > 0 {
			if _, err := io.WriteString(c, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\n\r\na"); err != nil {
				t.Fatal(err)
			}
		}
		if got := answer(t, r); got != "done" {
			t.Fatalf("request %d: %q", i, got)
		}
	}
}

// With too many bodies arriving, the one that has been arriving longest makes room, so slow senders can't keep others
// out; a body whose caller is authenticated is not among them.
func TestSlowBodiesMakeRoom(t *testing.T) {
	g := guard(t, reqbody.Limits{Pending: 2, Timeout: 20 * time.Second})
	entered := make(chan struct{}, 8)
	addr := serve(t, g, func(w http.ResponseWriter, r *http.Request) {
		one := make([]byte, 1)
		if _, err := io.ReadFull(r.Body, one); err != nil {
			t.Error(err)
		}
		if one[0] == 'k' { // known
			reqbody.Authenticated(r.Context())
		}
		entered <- struct{}{}
		read(g)(w, r)
	})
	open := func(first string) (net.Conn, *bufio.Reader) {
		c, r := post(t, addr, 2, first)
		<-entered
		return c, r
	}
	known, knownR := open("k")
	_, slow1 := open("a")
	second, slow2 := open("b")
	// A third stranger: the first is cut, and the third is served.
	_, third := post(t, addr, 2, "cc")
	if got := answer(t, slow1); got != "busy" {
		t.Fatalf("the longest: %q", got)
	}
	if got := answer(t, third); got != "c" {
		t.Fatalf("the new one: %q", got)
	}
	for c, r := range map[net.Conn]*bufio.Reader{known: knownR, second: slow2} {
		if _, err := io.WriteString(c, "x"); err != nil {
			t.Fatal(err)
		}
		if got := answer(t, r); got != "x" {
			t.Fatalf("another one was cut: %q", got)
		}
	}
}

// A client that fills the pending bodies displaces its own, not the older one of someone else.
func TestFloodDisplacesItself(t *testing.T) {
	g := guard(t, reqbody.Limits{Pending: 3, Timeout: 20 * time.Second})
	entered := make(chan struct{}, 8)
	srv := httptest.NewServer(g.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		read(g)(w, r)
	}), netip.MustParsePrefix("127.0.0.0/8")))
	t.Cleanup(srv.Close)
	open := func(from string) (net.Conn, *bufio.Reader) {
		t.Helper()
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: %s\r\nContent-Length: 2\r\n\r\na", from); err != nil {
			t.Fatal(err)
		}
		<-entered
		return c, bufio.NewReader(c)
	}
	c, other := open("192.0.2.1")
	var flood []*bufio.Reader
	for i := range 5 {
		_, r := open(fmt.Sprintf("2001:db8:0:%x::1", i+1))
		flood = append(flood, r)
	}
	for i, r := range flood[:3] {
		if got := answer(t, r); got != "busy" {
			t.Fatalf("flood %d: %q", i, got)
		}
	}
	if _, err := io.WriteString(c, "b"); err != nil {
		t.Fatal(err)
	}
	if got := answer(t, other); got != "ab" {
		t.Fatalf("someone else's: %q", got)
	}
}

// A stream has neither the deadline nor a place among the pending bodies, and its errors are its connection's own.
func TestStream(t *testing.T) {
	const timeout = 200 * time.Millisecond
	g := guard(t, reqbody.Limits{Pending: 1, Timeout: timeout})
	streaming, ended := make(chan struct{}), make(chan error, 1)
	addr := serve(t, g, func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength == 1 {
			read(g)(w, r)
			return
		}
		reqbody.Stream(r.Context())
		close(streaming)
		_, err := io.ReadAll(r.Body)
		ended <- err
	})
	c, _ := post(t, addr, 3, "a")
	<-streaming
	if _, r := post(t, addr, 1, "x"); answer(t, r) != "x" { // would cut the stream if that were pending
		t.Fatal("beside a stream")
	}
	time.Sleep(2 * timeout)
	if _, err := io.WriteString(c, "b"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-ended:
		t.Fatalf("the stream ended: %v", err)
	case <-time.After(timeout / 2):
	}
	_ = c.Close()
	if err := <-ended; !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("a stream whose client left: %v", err)
	}
}

// deadlines counts the read deadlines set on a ResponseWriter.
type deadlines struct {
	http.ResponseWriter
	n    int
	last time.Time
}

func (d *deadlines) SetReadDeadline(t time.Time) error { d.n, d.last = d.n+1, t; return nil }

// A request without a body has nothing left to arrive: the server's own deadline (http.Server.ReadTimeout) ends.
func TestNoDeadlineWithoutABody(t *testing.T) {
	w := &deadlines{ResponseWriter: httptest.NewRecorder(), last: time.Now()}
	guard(t, reqbody.Limits{}).Handler(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		if w.n != 1 || !w.last.IsZero() {
			t.Errorf("%d deadlines set, the last %v", w.n, w.last)
		}
	})).ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
}

// A goroutine that reads the body to its end after the handler returned doesn't touch the ResponseWriter, which is the
// server's again.
func TestNoDeadlineAfterTheHandler(t *testing.T) {
	var kept *http.Request
	w := &deadlines{ResponseWriter: httptest.NewRecorder()}
	guard(t, reqbody.Limits{}).Handler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { kept = r })).
		ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("a")))
	n := w.n
	if _, err := io.ReadAll(kept.Body); err != nil {
		t.Fatal(err)
	}
	reqbody.Stream(kept.Context())
	if n != 1 || w.n != n {
		t.Fatalf("%d deadlines set by the handler's end, %d after it", n, w.n-n)
	}
}

// Over HTTP/2 the deadline is the stream's: the slow request is cut, and others on the connection are not.
func TestSlowBodyIsCutOverHTTP2(t *testing.T) {
	g := guard(t, reqbody.Limits{Timeout: 300 * time.Millisecond, Pending: 2})
	srv := httptest.NewUnstartedServer(g.Handler(read(g)))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	send := func(body io.Reader) string {
		res, err := srv.Client().Post(srv.URL, "text/plain", body)
		if err != nil {
			t.Error(err)
			return ""
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		if res.ProtoMajor != 2 {
			t.Errorf("HTTP/%d", res.ProtoMajor)
		}
		return string(b)
	}
	pr, pw := io.Pipe()
	t.Cleanup(func() { _ = pw.Close() })
	slow := make(chan string, 1)
	go func() { slow <- send(pr) }()
	if _, err := io.WriteString(pw, "a"); err != nil {
		t.Fatal(err)
	}
	if got := send(strings.NewReader("quick")); got != "quick" {
		t.Fatalf("beside a slow one: %q", got)
	}
	select {
	case got := <-slow:
		if got != "slow" {
			t.Fatalf("%q", got)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the slow request was not cut")
	}
	if got := send(strings.NewReader("after")); got != "after" {
		t.Fatalf("on the same connection: %q", got)
	}
}
