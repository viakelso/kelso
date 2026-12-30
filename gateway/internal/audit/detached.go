package audit

import (
	"context"
	"errors"
	"log/slog"
	"runtime"
	"sync/atomic"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// DetachedTimeout bounds the write of an entry that must outlive its caller (Ran, Refused), the wait for its turn
// included. It matches the server's shutdown grace, so a stalled database can't hold a request, or the store's close at
// shutdown, forever.
const DetachedTimeout = 30 * time.Second

// Callers that went away no longer limit how many detached writes there are, so with a stalled database they could take
// every connection. Together the turns are fewer than the connections of the smallest default pool (four).
const (
	ranTurns     = 2 // what ran: refusals, which anyone can cause, never take these
	refusedTurns = 1
	// refusedWaiting is how many refusals wait for the turn. More are dropped at once: each holds its request. A write
	// takes milliseconds, so a working database never gets there.
	refusedWaiting = 1000
)

var detached = newDetacher(DetachedTimeout, refusedWaiting, nil)

// Ran runs write, which appends the entry (of this workspace and kind) of something that already happened: an
// execution, a file step, a finished approval. write gets ctx's values without its cancellation or deadline, bounded by
// DetachedTimeout instead, so the entry is written though the caller has gone. Few such writes run at a time, and Ran
// waits for its turn within the same bound.
//
// write does nothing else: other entries wait for it. An error means the entry is lost; that is logged and counted, and
// recorded in the workspace's log when it works again (EventEntriesLost). The error is returned as it is.
func Ran(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, write func(context.Context) error) error {
	return detached.write(ctx, detached.ran, nil, wsp, kind, write)
}

// Refused is Ran for the entry of a refusal, whose transaction rolled back or which had none. Refusals have a turn of
// their own and a limit on how many wait for it, so a burst of them never costs the entry of something that ran.
func Refused(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, write func(context.Context) error) error {
	return detached.write(ctx, detached.refused, detached.waiting, wsp, kind, write)
}

type detacher struct {
	ran, refused chan struct{}
	waiting      chan struct{} // the refusals that wait for their turn or have it
	limit        time.Duration
	log          *slog.Logger // nil: slog.Default()
	losses       losses
}

func newDetacher(limit time.Duration, waiting int, log *slog.Logger) *detacher {
	return &detacher{ran: make(chan struct{}, ranTurns), refused: make(chan struct{}, refusedTurns),
		waiting: make(chan struct{}, refusedTurns+waiting), limit: limit, log: log}
}

// Errors of a write that got no turn.
var (
	errNoTurn  = errors.New("audit: no turn to write the entry came in time")
	errCrowded = errors.New("audit: too many refusals wait to be logged")
)

type turnKey struct{}

// turn is a detached write in progress; its context carries it.
type turn struct {
	over    atomic.Bool
	counted atomic.Bool // a write inside this one was counted as lost
}

func (d *detacher) write(ctx context.Context, turns, waiting chan struct{}, wsp core.WorkspaceID, kind core.AuditKind,
	write func(context.Context) error) error {
	start, at := time.Now(), caller()
	lost := func(err error) error {
		d.lost(ctx, wsp, kind, start, at, err)
		return err
	}
	if t, _ := ctx.Value(turnKey{}).(*turn); t != nil && !t.over.Load() {
		// Part of a detached write: it has that one's bound, and a second turn could wait for its own.
		if err := write(ctx); err != nil {
			t.counted.Store(true)
			return lost(err)
		}
		return nil
	}
	t := &turn{}
	defer t.over.Store(true)
	out, cancel := context.WithTimeout(context.WithValue(context.WithoutCancel(ctx), turnKey{}, t), d.limit)
	defer cancel()
	// In the caller's transaction the write uses the connection the caller holds. Waiting with it for writes that may
	// need one could block both.
	if !store.Joined(ctx) {
		if waiting != nil {
			select {
			case waiting <- struct{}{}:
				defer func() { <-waiting }()
			default:
				return lost(errCrowded)
			}
		}
		select {
		case turns <- struct{}{}:
			defer func() { <-turns }()
		case <-out.Done():
			return lost(errNoTurn)
		}
	}
	err := write(out)
	if err != nil && !t.counted.Load() {
		return lost(err)
	}
	return err
}

// lost counts an entry that wasn't written and logs which code it was for, nothing of the entry or the error's text.
func (d *detacher) lost(ctx context.Context, wsp core.WorkspaceID, kind core.AuditKind, start time.Time, at string, err error) {
	why := "the write failed"
	switch {
	case errors.Is(err, errCrowded):
		why = "too many refusals waiting"
	case errors.Is(err, errNoTurn):
		why = "no turn in time"
	case errors.Is(err, context.DeadlineExceeded):
		why = "the write ran out of time"
	case errors.Is(err, store.ErrBusy):
		why = "no database connection"
	}
	total := d.losses.add(wsp, kind, start, time.Now())
	log := d.log
	if log == nil {
		log = slog.Default()
	}
	log.ErrorContext(context.WithoutCancel(ctx), "audit: an entry was lost", "workspace", string(wsp), "kind", string(kind),
		"at", at, "why", why, "lost_since_start", total)
}

// caller names the function that called Ran or Refused.
func caller() string {
	pc, _, _, ok := runtime.Caller(3)
	if f := runtime.FuncForPC(pc); ok && f != nil {
		return f.Name()
	}
	return ""
}
