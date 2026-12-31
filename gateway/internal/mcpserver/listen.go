package mcpserver

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// listen runs a subscriptions/listen stream beside the protocol layer, which serves it with the returned context. The
// stream lasts until the caller's access ends (core.AccessWatcher), its token expires or no scope of this surface is
// left, and at most MaxListen. Then the protocol layer's handler is told to end, so that it sends the request's result,
// the regular end of the stream; the context itself ends listenGrace later, for a client that doesn't take it.
func (sess *session) listen(ctx context.Context, changed <-chan struct{}) (context.Context, func(), error) {
	if sess.s.cfg.Access == nil {
		return nil, nil, kelso.Wrap(problem.Internal, errors.New("mcpserver: no access check"), "")
	}
	w, err := sess.s.cfg.Access.WatchAccess(sess.p)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	open, end := context.WithTimeout(ctx, sess.s.maxListen)
	context.AfterFunc(open, func() { time.AfterFunc(listenGrace, cancel) })
	sess.srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if method != methodSubscriptionsListen {
				return next(ctx, method, req)
			}
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(open, cancel)()
			return next(ctx, method, req)
		}
	})
	var now atomic.Pointer[core.Principal] // the caller as the last check found it
	rights := make(chan struct{}, 1)       // a check found other rights than the one before
	last := sess.p                         // read here: the stream's watch changes it
	go func() {
		defer end()
		defer w.Close()
		for {
			p, err := w.Check(ctx)
			if err != nil {
				if open.Err() == nil && kelso.CodeOf(err) != problem.Unauthenticated {
					sess.s.cfg.Log.InfoContext(ctx, "mcp listen: ended", "err", err)
				}
				return
			}
			if !hasAny(p, mcpScopes) {
				return
			}
			now.Store(&p)
			if !core.SameAccess(last, p) {
				select {
				case rights <- struct{}{}:
				default:
				}
			}
			last = p
			for !w.Stale() {
				if w.Wait(open, nil, sess.s.maxListen) != nil {
					return
				}
			}
		}
	}()
	go sess.watch(open, changed, rights, sess.acked(), &now)
	return ctx, func() { end(); cancel() }, nil
}

// watch keeps a listen stream current until ctx ends: every ListenPoll, on every CatalogChanged and once the access check
// finds other rights, it re-reads the principal's catalog and installs what changed, which the protocol layer announces to
// the stream as notifications/tools/list_changed. now is the principal as the access check last found it: a lost role or
// scope changes the tools like any other change.
//
// changed is the change signal taken before the session read its tools; acked closes once the protocol layer has
// registered the stream's subscription (it sends notifications/subscriptions/acknowledged after that). No rebuild
// runs before then: a notification sent earlier would reach no subscriber, and the rebuild that installed the
// change would leave nothing for the next one to announce. A change seen before the ack is rebuilt right after it.
func (sess *session) watch(ctx context.Context, changed, rights, acked <-chan struct{}, now *atomic.Pointer[core.Principal]) {
	t := time.NewTicker(sess.s.cfg.ListenPoll)
	defer t.Stop()
	ready, pending := false, false
	defer func() {
		if ready {
			sess.s.listening.Add(-1)
		}
	}()
	// The session's tools were read for this request; the first rebuild waits for a reason. The change signal is
	// taken before each rebuild, so a change during one wakes the next.
	for {
		select {
		case <-ctx.Done():
			return
		case <-acked:
			acked, ready = nil, true
			sess.s.listening.Add(1)
			if !pending {
				continue
			}
		case <-t.C:
		case <-changed:
			pending = true
		case <-rights:
			pending = true
		}
		changed = sess.s.changes()
		if !ready {
			continue // the change waits for the ack (pending)
		}
		pending = false
		if p := now.Load(); p != nil {
			sess.p = *p // only this goroutine uses it once the stream is open
		}
		sess.refresh(ctx)
	}
}

// refresh rebuilds the tool set and installs the difference, announced once it is all installed (listGate).
func (sess *session) refresh(ctx context.Context) {
	set, err := sess.build(ctx)
	if err != nil {
		if ctx.Err() == nil {
			sess.s.cfg.Log.WarnContext(ctx, "mcp listen: catalog", "err", err)
		}
		return
	}
	sess.mu.Lock()
	defer sess.mu.Unlock()
	if set.fingerprint() == sess.set.fingerprint() {
		return
	}
	sess.gate.begin()
	sess.install(ctx, set, sess.set)
	sess.set = set
	if err := sess.gate.end(); err != nil && ctx.Err() == nil {
		sess.s.cfg.Log.WarnContext(ctx, "mcp listen: tools/list_changed", "err", err)
	}
}

// acked returns a channel closed once the session has sent notifications/subscriptions/acknowledged, the first
// message of a listen stream, which the protocol layer sends after it registered the stream's subscriptions.
func (sess *session) acked() <-chan struct{} {
	ch := make(chan struct{})
	var once sync.Once
	sess.srv.AddSendingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			res, err := next(ctx, method, req)
			if method == notificationSubscriptionsAck {
				once.Do(func() { close(ch) })
			}
			return res, err
		}
	})
	return ch
}

const methodSubscriptionsListen = "subscriptions/listen"

// notificationSubscriptionsAck is the first message the protocol layer sends on a subscriptions/listen stream.
const notificationSubscriptionsAck = "notifications/subscriptions/acknowledged"
