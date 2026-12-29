// Package reqbody bounds what a request's body can cost the gateway (16 Operations, Request limits): how large it may
// be, how long it may take to arrive, and how many bodies of callers not yet authenticated may be arriving at once.
//
// One Guard serves every HTTP surface of a gateway. Its Handler gives each body a deadline, so a client that sends a
// byte now and then loses its connection instead of holding it, and counts the body as pending until it is read or its
// caller is authenticated (Authenticated). When too many are pending, the one that has been arriving longest from the
// client network with the most is cut, so slow senders make room for the others and can't lock them out.
//
// The Handler belongs around everything a server serves, not around single routes: net/http reads what is left of a
// body after any answer, also one its mux gives itself (a redirect, 404, 405), and only the deadline ends that. What
// net/http answers without a handler (417 for an Expect header it doesn't know) needs http.Server.ReadTimeout, set to
// Guard.Timeout; the Handler takes over from it.
package reqbody

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/lograte"
)

// Limits are a Guard's settings. A zero field takes its default.
type Limits struct {
	// Max is the largest body of an authenticated caller, in bytes, on routes that read it whole. A route that streams
	// its body (a staged file) has a limit of its own.
	Max int64
	// Public is the largest body read before its caller is authenticated, in bytes, at most Max: sign-in, enrolment, the
	// OAuth endpoints, a provider's events, and the first part of every other body.
	Public int64
	// Timeout is how long a whole body may take to arrive.
	Timeout time.Duration
	// Pending is how many bodies of callers not yet authenticated may be arriving at once.
	Pending int
}

// The defaults of Limits.
const (
	DefaultMax     = 2 << 20
	DefaultPublic  = 64 << 10
	DefaultTimeout = 30 * time.Second
	DefaultPending = 1024
)

// Errors of a body that is refused or cut, as the API answers them. ErrSlow and ErrBusy come from reading the body.
var (
	ErrTooLarge error = kelso.New(problem.InvalidInput, "body too large")
	ErrSlow     error = kelso.New(problem.InvalidInput, "the body stalled or took too long to arrive")
	ErrBusy     error = &kelso.Error{Code: problem.RateLimited, Detail: "too many requests are arriving", RetryAfter: time.Second}
	errRead     error = kelso.New(problem.InvalidInput, "body")
)

// logEvery is how often a Guard says that it cuts pending bodies.
const logEvery = time.Minute

// Guard applies Limits. It is safe for concurrent use.
type Guard struct {
	l   Limits
	log *slog.Logger
	cut lograte.Gate

	mu      sync.Mutex
	pending core.Crowd[*body]
}

// New returns a Guard; log may be nil.
func New(l Limits, log *slog.Logger) (*Guard, error) {
	if l.Max == 0 {
		l.Max = DefaultMax
	}
	if l.Public == 0 {
		l.Public = min(DefaultPublic, l.Max)
	}
	if l.Timeout == 0 {
		l.Timeout = DefaultTimeout
	}
	if l.Pending == 0 {
		l.Pending = DefaultPending
	}
	if l.Max < 0 || l.Public < 0 || l.Timeout < 0 || l.Pending < 0 {
		return nil, errors.New("reqbody: a limit must be more than 0")
	}
	if l.Public > l.Max {
		return nil, fmt.Errorf("reqbody: the size before sign-in (%d bytes) is over the request size (%d bytes)", l.Public, l.Max)
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	return &Guard{l: l, log: log}, nil
}

// Max is the largest body of an authenticated caller (Limits.Max).
func (g *Guard) Max() int64 { return g.l.Max }

// Timeout is how long a whole body may take to arrive (Limits.Timeout).
func (g *Guard) Timeout() time.Duration { return g.l.Timeout }

// Handler applies the guard to every request next serves. Guarding a request twice is the same as once, so a surface
// can guard itself and still be mounted below a guarded mux. The proxies are the peers whose X-Forwarded-For names the
// client.
func (g *Guard) Handler(next http.Handler, proxies ...netip.Prefix) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, ok := r.Body.(*body); ok {
			next.ServeHTTP(w, r)
			return
		}
		if r.Body == nil || r.Body == http.NoBody {
			// Nothing is left to arrive, so the server's own deadline (Timeout) ends: the handler may take its time.
			_ = http.NewResponseController(w).SetReadDeadline(time.Time{})
			next.ServeHTTP(w, r)
			return
		}
		b := &body{g: g, rc: r.Body, ctl: http.NewResponseController(w), addr: core.ClientAddr(r, proxies)}
		b.deadline(time.Now().Add(g.l.Timeout))
		g.enter(b)
		defer g.end(b)
		r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, b))
		r.Body = b
		next.ServeHTTP(w, r)
	})
}

type ctxKey struct{}

// Authenticated says that the caller of ctx's request is authenticated: its body is no longer pending. The body's
// deadline stays.
func Authenticated(ctx context.Context) {
	if b, ok := ctx.Value(ctxKey{}).(*body); ok {
		b.g.leave(b, false)
	}
}

// Stream says that the caller of ctx's request is authenticated and that its body is a stream that stays open: neither
// the deadline nor the bound on pending bodies applies to it any more.
func Stream(ctx context.Context) {
	if b, ok := ctx.Value(ctxKey{}).(*body); ok {
		b.stream.Store(true)
		b.g.leave(b, true)
	}
}

// ReadAll reads r's body whole and closes it. Up to Limits.Public it reads for anyone. A longer body is read on, up to
// Limits.Max, only once authenticate accepts the caller; its error is returned as it is. A nil authenticate means the
// caller is authenticated already.
func (g *Guard) ReadAll(r *http.Request, authenticate func() error) ([]byte, error) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, nil
	}
	defer func() { _ = r.Body.Close() }()
	if r.ContentLength > g.l.Max {
		return nil, ErrTooLarge
	}
	limit := g.l.Max
	if authenticate != nil {
		limit = g.l.Public
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil || int64(len(b)) <= limit {
		return b, err
	}
	if authenticate == nil {
		return nil, ErrTooLarge
	}
	if err := authenticate(); err != nil {
		return nil, err
	}
	Authenticated(r.Context())
	rest, err := io.ReadAll(io.LimitReader(r.Body, g.l.Max+1-int64(len(b))))
	if err != nil {
		return nil, err
	}
	if b = append(b, rest...); int64(len(b)) > g.l.Max {
		return nil, ErrTooLarge
	}
	return b, nil
}

func (g *Guard) enter(b *body) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.pending.Len() >= g.l.Pending {
		next := g.pending.Next()
		g.pending.Remove(next)
		old := next.Value
		old.at, old.cut = nil, true
		old.deadline(time.Unix(1, 0)) // past: its read ends now
		if g.cut.Allow(time.Now(), logEvery) {
			g.log.Warn("too many request bodies arriving from callers not yet authenticated; cutting the oldest of the busiest network",
				"limit", g.l.Pending)
		}
	}
	b.at = g.pending.Add(b.addr, b)
}

// leave takes b out of the pending ones. With whole, the body has arrived: its deadline is lifted, so what the handler
// does next (a long poll, a stream) can take its time.
func (g *Guard) leave(b *body, whole bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if b.at != nil {
		g.pending.Remove(b.at)
		b.at = nil
	}
	if whole && !b.cut {
		b.deadline(time.Time{})
	}
}

// end is the end of b's handler, and with it of its ResponseWriter: a goroutine the handler left behind may still read
// b, but nothing sets the deadline any more.
func (g *Guard) end(b *body) {
	g.leave(b, false)
	g.mu.Lock()
	defer g.mu.Unlock()
	b.ended = true
}

// body is a request body under a Guard.
type body struct {
	g    *Guard
	rc   io.ReadCloser
	ctl  *http.ResponseController
	addr netip.Addr // the client's

	stream atomic.Bool // Stream: its errors are the connection's own

	at  *core.CrowdEntry[*body] // its place among the pending ones, nil when it isn't one (Guard.mu)
	cut bool                    // the guard ended it to make room (Guard.mu)
	// ended: the handler returned (Guard.mu).
	ended bool
}

// deadline sets the connection's (HTTP/1) or the stream's (HTTP/2) read deadline. A writer without one, as in tests
// that call a handler directly, reads from memory. Guard.mu is held, or b isn't shared yet.
func (b *body) deadline(t time.Time) {
	if !b.ended {
		_ = b.ctl.SetReadDeadline(t)
	}
}

func (b *body) Read(p []byte) (int, error) {
	n, err := b.rc.Read(p)
	switch {
	case b.stream.Load():
	case errors.Is(err, io.EOF): // not io.ErrUnexpectedEOF, a client that went away
		b.g.leave(b, true)
	case errors.Is(err, os.ErrDeadlineExceeded):
		b.g.mu.Lock()
		cut := b.cut
		b.g.mu.Unlock()
		if cut {
			return n, ErrBusy
		}
		return n, ErrSlow
	case err != nil:
		return n, errRead
	}
	return n, err
}

func (b *body) Close() error { return b.rc.Close() }
