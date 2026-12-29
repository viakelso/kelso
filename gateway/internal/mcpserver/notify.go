package mcpserver

import (
	"context"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// notificationToolListChanged is the notification the protocol layer sends when a session's tools change.
const notificationToolListChanged = "notifications/tools/list_changed"

// notifyTimeout bounds sending a held notification (the protocol layer's own bound for a notification).
const notifyTimeout = 10 * time.Second

// listGate makes one refresh of a session's tools one notifications/tools/list_changed, sent once the refresh is
// complete. The protocol layer announces tool changes itself, 10 ms after the last AddTool or RemoveTools; a refresh
// changes tool after tool, and when two of its changes are further apart than that (a loaded machine, -race) the
// protocol layer announced the refresh half-way and again at its end: a second notification for one change, and a
// client that listed on the first saw half of it.
//
// The gate holds what the protocol layer announces during a refresh. When the refresh ends it sends what it held,
// once, or, when nothing came during it, lets the next announcement (the one the refresh's last change set off)
// through. An announcement after that one has nothing left to announce and is dropped; announcements of refreshes
// that run back to back may become one, which still tells the client to list the tools it now has.
type listGate struct {
	mu         sync.Mutex
	refreshing bool
	due        bool              // a refresh ended and its notification hasn't been sent
	held       mcp.Request       // the last notification of the current refresh, sent when it ends
	send       mcp.MethodHandler // the handler held was given
}

// middleware is the session's sending middleware: it gates notifications/tools/list_changed.
func (g *listGate) middleware(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		if method != notificationToolListChanged {
			return next(ctx, method, req)
		}
		g.mu.Lock()
		switch {
		case g.refreshing:
			g.held, g.send = req, next
			g.mu.Unlock()
			return nil, nil
		case g.due:
			g.due = false
			g.mu.Unlock()
			return next(ctx, method, req)
		default:
			g.mu.Unlock()
			return nil, nil
		}
	}
}

// begin starts a refresh: what the protocol layer announces from now on waits for end.
func (g *listGate) begin() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.refreshing = true
}

// end ends a refresh: it sends the notification held during it, or lets the next one through. It returns the
// error of sending a held notification.
func (g *listGate) end() error {
	g.mu.Lock()
	g.refreshing = false
	held, send := g.held, g.send
	g.held, g.send = nil, nil
	g.due = held == nil
	g.mu.Unlock()
	if held == nil {
		return nil
	}
	// The context the protocol layer gave the held notification ended when its call returned.
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	defer cancel()
	_, err := send(ctx, notificationToolListChanged, held)
	return err
}
