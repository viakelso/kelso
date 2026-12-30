package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// DefaultAcquireTimeout bounds the wait for a pooled connection. A transaction takes milliseconds, so a burst that
// only waits its turn is through a pool of four long before it, while a pool whose holders wait for each other never
// is. It is longer than the default ConnectTimeout, so an unreachable database still reports its own error, and
// shorter than the time clients and proxies wait, so the caller gets the answer.
const DefaultAcquireTimeout = 15 * time.Second

// ErrBusy is returned when no pooled connection came free within Options.AcquireTimeout. The transaction that waited
// did not start, so repeating it is safe; whether repeating the request is depends on what the request did before.
var ErrBusy = errors.New("store: no database connection came free in time")

// connPool is a pgx pool whose every acquisition is bounded: the pool itself stays out of reach of the store's code.
type connPool struct {
	p     *pgxpool.Pool
	turns *turns
	wait  time.Duration
	log   *slog.Logger
}

func newConnPool(p *pgxpool.Pool, opts Options) connPool {
	c := connPool{p: p, turns: newTurns(p.Config().MaxConns), wait: opts.AcquireTimeout, log: opts.Log}
	if c.wait <= 0 {
		c.wait = DefaultAcquireTimeout
	}
	if c.log == nil {
		c.log = slog.Default()
	}
	return c
}

// acquire takes a connection for wsp ("": for no workspace) when it is its turn, or returns ErrBusy after the pool's
// wait and logs which code waited. A caller's context that ends first gives its own error. done returns the connection,
// and must run once.
func (p connPool) acquire(ctx context.Context, wsp string) (c *pgxpool.Conn, done func(), err error) {
	wctx, cancel := context.WithTimeout(ctx, p.wait)
	defer cancel()
	if err = p.turns.take(wctx, wsp); err == nil {
		if c, err = p.p.Acquire(wctx); err == nil {
			return c, func() { c.Release(); p.turns.give(wsp) }, nil
		}
		p.turns.give(wsp)
	}
	if ctx.Err() == nil && wctx.Err() != nil {
		st := p.p.Stat()
		p.log.WarnContext(ctx, "store: no database connection came free", "waited", p.wait.String(), "at", callers(8),
			"in_use", st.AcquiredConns(), "max", st.MaxConns())
		return nil, nil, ErrBusy
	}
	return nil, nil, redact(err)
}

// begin opens a transaction on a connection of its own. done returns the connection and must run after the
// transaction ended.
func (p connPool) begin(ctx context.Context, wsp string) (tx pgx.Tx, done func(), err error) {
	ended := opening(callers)
	c, release, err := p.acquire(ctx, wsp)
	if err != nil {
		ended()
		return nil, nil, err
	}
	if tx, err = c.BeginTx(ctx, pgx.TxOptions{}); err != nil {
		release()
		ended()
		return nil, nil, redact(err)
	}
	return tx, func() { release(); ended() }, nil
}

const modulePrefix = "viakelso.com/kelso/"

// callers names up to n gateway functions on the stack outside this package, innermost first: function names and lines
// only, so nothing a request carried can be in it.
func callers(n int) string {
	pcs := make([]uintptr, 64)
	frames := runtime.CallersFrames(pcs[:runtime.Callers(2, pcs)])
	var out []string
	for len(out) < n {
		f, more := frames.Next()
		if fn, ok := strings.CutPrefix(f.Function, modulePrefix); ok && !strings.HasPrefix(fn, "gateway/internal/store.") {
			out = append(out, fn[strings.LastIndexByte(fn, '/')+1:]+":"+strconv.Itoa(f.Line))
		}
		if !more {
			break
		}
	}
	return strings.Join(out, " < ")
}

// openTx is a transaction as its Queries hold it: with the store and workspace it belongs to, so Join can hand it on.
type openTx struct {
	pgx.Tx
	st    *Store
	wsp   string
	after *[]func() // what AfterCommit was given, shared with every savepoint of the transaction
}

type joinKey struct{}

// ErrJoinedWorkspace is returned by WithWorkspace when its context carries another workspace's transaction.
var ErrJoinedWorkspace = errors.New("store: the joined transaction belongs to another workspace")

// Join returns a context that carries q's open transaction. A WithWorkspace called with it runs inside that
// transaction, as a savepoint, on the same connection: a failure undoes only its own work, and what it wrote commits
// or rolls back with the transaction it joined.
//
// Code that holds a transaction uses it for every call that opens one itself. Without it the call takes a second
// connection while the first is held; as soon as every connection of the pool is held that way, each holder waits for
// the others. Something that must be kept when the open transaction rolls back (the audit entry of a refusal) can't
// join: it runs after the transaction ended.
//
// The context is valid only while q is, and only on the goroutine that holds the transaction.
func Join(ctx context.Context, q *Queries) context.Context {
	if q == nil {
		return ctx
	}
	if t, ok := q.db.(*openTx); ok {
		return context.WithValue(ctx, joinKey{}, t)
	}
	return ctx
}

// Joined reports whether ctx carries an open transaction (Join), so a WithWorkspace with it needs no connection.
func Joined(ctx context.Context) bool {
	t, _ := ctx.Value(joinKey{}).(*openTx)
	return t != nil
}

// AfterCommit runs fn once the transaction ctx joined has committed, and never if it rolled back, or the savepoint fn
// was given in did; without a joined transaction it runs fn at once. It is for what only this process sees of a change
// (a wake-up, a dropped cache): run inside the transaction, it would act on what isn't there yet. fn gets ctx without
// the transaction.
func AfterCommit(ctx context.Context, fn func(ctx context.Context)) {
	t, _ := ctx.Value(joinKey{}).(*openTx)
	if t == nil {
		fn(ctx)
		return
	}
	out := context.WithValue(ctx, joinKey{}, (*openTx)(nil))
	*t.after = append(*t.after, func() { fn(out) })
}

// savepoint runs fn in a savepoint of t.
func (t *openTx) savepoint(ctx context.Context, fn func(q *Queries) error) error {
	sp, err := t.Begin(ctx)
	if err != nil {
		return fmt.Errorf("store: savepoint: %w", redact(err))
	}
	committed, before := false, len(*t.after)
	defer func() {
		if !committed {
			*t.after = (*t.after)[:before]
		}
	}()
	err = finish(ctx, sp, "savepoint", func() error { return fn(New(&openTx{Tx: sp, st: t.st, wsp: t.wsp, after: t.after})) })
	committed = err == nil
	return err
}

// finish commits tx when fn returns nil and rolls it back otherwise, also when fn panics.
func finish(ctx context.Context, tx pgx.Tx, what string, fn func() error) error {
	committed := false
	defer func() {
		if !committed {
			// Rollback on a context that is already done would fail; the connection is then closed by pgx, which
			// also ends the transaction. A rollback waits for no lock, so the bound is for a server that is gone.
			rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), DefaultAcquireTimeout)
			defer cancel()
			_ = tx.Rollback(rctx)
		}
	}()
	if err := fn(); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("store: commit %s: %w", what, redact(err))
	}
	committed = true
	return nil
}
