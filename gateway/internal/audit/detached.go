package audit

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/gateway/internal/store"
)

// DetachedTimeout bounds the write of an entry that must outlive its caller (Detached), the wait for its turn
// included. It matches the server's shutdown grace, so a stalled database can't hold a request, or the store's close at
// shutdown, forever.
const DetachedTimeout = 30 * time.Second

// detachedWrites is how many detached writes hold a database connection at a time. Callers that went away no longer
// limit how many there are, so without it a stalled database lets them take every connection. It is half of the
// smallest default pool.
const detachedWrites = 2

var detached = newDetacher(detachedWrites, DetachedTimeout, nil)

// Detached returns a context for appending an entry of something that already ran (an execution, a file step), or of a
// refusal whose transaction rolled back, once the caller may have gone: ctx's values without its cancellation or
// deadline, bounded by DetachedTimeout instead. Few such writes run at a time in the process, and Detached waits for its
// turn; if none comes in time, the context it returns has ended and the write fails. A write that ran out of time is
// logged and counted here, so callers whose entry is best effort don't have to.
//
// The caller appends the entry and calls the returned function at once: other entries wait for it.
func Detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return detached.context(ctx)
}

type detacher struct {
	turns   chan struct{}
	limit   time.Duration
	log     *slog.Logger // nil: slog.Default()
	dropped atomic.Int64 // writes that ran out of time since the process started
}

func newDetacher(writes int, limit time.Duration, log *slog.Logger) *detacher {
	return &detacher{turns: make(chan struct{}, writes), limit: limit, log: log}
}

type turnKey struct{}

// turn is a detached write in progress; its context carries it.
type turn struct {
	deadline time.Time
	over     atomic.Bool
}

func (d *detacher) context(ctx context.Context) (context.Context, context.CancelFunc) {
	at := caller()
	free := context.WithoutCancel(ctx)
	if t, _ := ctx.Value(turnKey{}).(*turn); t != nil && !t.over.Load() {
		return context.WithDeadline(free, t.deadline) // part of a detached write: a second turn could wait for its own
	}
	t := &turn{deadline: time.Now().Add(d.limit)}
	out, cancel := context.WithDeadline(context.WithValue(free, turnKey{}, t), t.deadline)
	if store.Joined(ctx) {
		// The write runs on the connection its caller holds. Waiting with it for writes that may need one could block both.
		return out, d.ending(out, cancel, t, at, func() {})
	}
	select {
	case d.turns <- struct{}{}:
		return out, d.ending(out, cancel, t, at, func() { <-d.turns })
	case <-out.Done():
		t.over.Store(true)
		d.drop(out, at, "waiting for its turn")
		return out, cancel
	}
}

// ending returns the function that ends t: it gives the turn back, once, and reports a write that ran out of time.
func (d *detacher) ending(ctx context.Context, cancel context.CancelFunc, t *turn, at string, release func()) context.CancelFunc {
	return sync.OnceFunc(func() {
		late := errors.Is(ctx.Err(), context.DeadlineExceeded)
		t.over.Store(true)
		cancel()
		release()
		if late {
			d.drop(ctx, at, "writing")
		}
	})
}

// drop reports a write that ran out of time: which code it was for and how many there were, nothing of the entry.
func (d *detacher) drop(ctx context.Context, at, while string) {
	log := d.log
	if log == nil {
		log = slog.Default()
	}
	log.ErrorContext(ctx, "audit: a detached write ran out of time, its entry may be missing", "at", at, "while", while,
		"limit", d.limit.String(), "dropped", d.dropped.Add(1))
}

// caller names the function that called Detached.
func caller() string {
	pc, _, _, ok := runtime.Caller(3)
	if f := runtime.FuncForPC(pc); ok && f != nil {
		return f.Name()
	}
	return ""
}
