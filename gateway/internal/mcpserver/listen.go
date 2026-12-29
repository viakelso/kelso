package mcpserver

import (
	"context"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// watch keeps a subscriptions/listen stream current until ctx ends. Every ListenPoll, and on every CatalogChanged,
// it checks that the token's lineage is still valid and re-reads the principal's catalog, installing what changed,
// which the protocol layer announces to the stream as notifications/tools/list_changed. A lineage that no longer
// holds (a revoked family or ancestor, an ended work session, an expired family) ends the stream through end, so
// revocation reaches an open stream within ListenPoll (at most MaxListenPoll), acknowledged or not.
//
// changed is the change signal taken before the session read its tools; acked closes once the protocol layer has
// registered the stream's subscription (it sends notifications/subscriptions/acknowledged after that). No rebuild
// runs before then: a notification sent earlier would reach no subscriber, and the rebuild that installed the
// change would leave nothing for the next one to announce. A change seen before the ack is rebuilt right after it.
func (sess *session) watch(ctx context.Context, end context.CancelFunc, changed <-chan struct{}, acked <-chan struct{}) {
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
		}
		changed = sess.s.changes()
		if !sess.alive(ctx) {
			end()
			return
		}
		if !ready {
			continue // the change waits for the ack (pending)
		}
		pending = false
		sess.refresh(ctx)
	}
}

// alive re-validates the token's family and every ancestor (core.TokenService.CheckLineage). Only a refusal of the
// action itself (the empty descriptor names no connection, which a connection-constrained family refuses) keeps
// the stream; any other failure ends it, and the client reconnects with a token that verifies.
func (sess *session) alive(ctx context.Context) bool {
	p := sess.p
	if p.Family == "" {
		return false
	}
	_, err := sess.s.cfg.Tokens.CheckLineage(ctx, p.Workspace, p.Family,
		core.Descriptor{Workspace: p.Workspace, Principal: p, Now: sess.s.cfg.Clock.Now()})
	if err == nil || kelso.CodeOf(err) == problem.PolicyDenied {
		return true
	}
	if ctx.Err() == nil && kelso.CodeOf(err) == problem.Internal {
		sess.s.cfg.Log.WarnContext(ctx, "mcp listen: lineage check", "err", err)
	}
	return false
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

// notificationSubscriptionsAck is the first message the protocol layer sends on a subscriptions/listen stream.
const notificationSubscriptionsAck = "notifications/subscriptions/acknowledged"
