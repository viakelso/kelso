package mcpshim

import (
	"context"
	"encoding/json"
	"time"
)

const (
	methodListen       = "subscriptions/listen"
	methodCancelled    = "notifications/cancelled"
	notifyAcknowledged = "notifications/subscriptions/acknowledged"
	notifyToolsChanged = "notifications/tools/list_changed"
)

// listenEvery is the least time between two openings of a stream, so that a gateway that ends each at once isn't asked
// without a pause.
const listenEvery = 5 * time.Second

// listening is one opening of the client's subscriptions/listen stream. The gateway ends a stream when its access token
// expires; the shim, which gets a new token by itself, opens the next one, and to the client it stays one stream.
type listening struct {
	again bool            // not the first: the client has its acknowledgement
	tools bool            // the gateway announces changed tools on it
	ended bool            // it came to its regular end
	over  <-chan struct{} // closed once the client no longer wants an answer
}

// listen serves a subscriptions/listen request until ctx ends, or until the gateway refuses a new stream: that answer is
// the client's.
func (s *Shim) listen(ctx context.Context, msg []byte, env envelope) {
	every := s.listenEvery
	if every == 0 {
		every = listenEvery
	}
	for again := false; ; again = true {
		next := time.NewTimer(every)
		env.listening = &listening{again: again, over: ctx.Done()}
		s.forward(ctx, msg, env)
		if env.listening.ended {
			select {
			case <-next.C:
				continue
			case <-ctx.Done():
			}
		}
		next.Stop()
		return
	}
}

func (l *listening) isOver() bool {
	if l == nil {
		return false
	}
	select {
	case <-l.over:
		return true
	default:
		return false
	}
}

// take looks at one message of the stream and returns what the client gets for it, nil for nothing. In place of a later
// stream's acknowledgement it is told that the tools may have changed, as they may have while there was no stream. That
// comes only now: a change from here on is announced.
func (l *listening) take(method string, line []byte, isResult bool) []byte {
	switch {
	case method == notifyAcknowledged:
		var ack struct {
			Params struct {
				Meta          json.RawMessage `json:"_meta"`
				Notifications struct {
					ToolsListChanged bool `json:"toolsListChanged"`
				} `json:"notifications"`
			} `json:"params"`
		}
		_ = json.Unmarshal(line, &ack)
		l.tools = ack.Params.Notifications.ToolsListChanged
		if !l.again {
			return line
		}
		if !l.tools {
			return nil
		}
		return mustJSON(map[string]any{"jsonrpc": "2.0", "method": notifyToolsChanged, "params": map[string]any{"_meta": ack.Params.Meta}})
	case isResult && l.tools:
		l.ended = true
		return nil
	}
	return line
}

// startListening makes the context of a subscriptions/listen request; end releases it. It is called in read order, so that
// a cancellation read later finds it.
func (s *Shim) startListening(ctx context.Context, env envelope) (_ context.Context, end func()) {
	ctx, cancel := context.WithCancel(ctx)
	key := string(compact(env.ID))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listens == nil {
		s.listens = map[string]context.CancelFunc{}
	}
	s.listens[key] = cancel
	return ctx, func() {
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		delete(s.listens, key)
	}
}

// cancelListening ends the stream that a notifications/cancelled names, and reports whether it named one. The gateway
// isn't told: it can't match the notification to another HTTP request, and the closed one says it.
func (s *Shim) cancelListening(env envelope) bool {
	var p struct {
		RequestID json.RawMessage `json:"requestId"`
	}
	_ = json.Unmarshal(env.Params, &p)
	s.mu.Lock()
	defer s.mu.Unlock()
	cancel, ok := s.listens[string(compact(p.RequestID))]
	if ok {
		cancel()
	}
	return ok
}

// endListening ends every stream: with the client gone, nothing else would.
func (s *Shim) endListening() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, cancel := range s.listens {
		cancel()
	}
}
