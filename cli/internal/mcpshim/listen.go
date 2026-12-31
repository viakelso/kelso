package mcpshim

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"math/big"
	"net/http"
	"time"
)

const (
	methodListen       = "subscriptions/listen"
	methodCancelled    = "notifications/cancelled"
	notifyAcknowledged = "notifications/subscriptions/acknowledged"
	notifyToolsChanged = "notifications/tools/list_changed"
)

const (
	// listenEvery is the least time between two openings of a stream, so that a gateway that ends each at once isn't asked
	// without a pause.
	listenEvery = 5 * time.Second
	// listenRetryMax is the most the shim waits to try again by itself; a gateway may ask for more.
	listenRetryMax = time.Minute
	// listenMax ends an opening that the gateway should have ended: it does so after 10 minutes at most, and the stream has no
	// sign of life in between. So a connection that is dead, but that the system's TCP keep-alives don't find dead, is noticed.
	listenMax = 11 * time.Minute
)

// listening is one opening of the client's subscriptions/listen stream. The gateway ends a stream when its access token
// expires; the shim, which gets a new token by itself, opens the next one, and to the client it stays one stream.
type listening struct {
	acked  bool            // the client has its acknowledgement, from this opening or an earlier one
	opened bool            // this opening was acknowledged
	tools  bool            // the gateway announces changed tools on it
	ended  bool            // it came to its regular end
	failed string          // why it ended otherwise, where trying again can help
	after  time.Duration   // what the gateway asked to wait then
	over   <-chan struct{} // closed once the client no longer wants an answer
	open   func()          // called at the acknowledgement
}

// listen serves a subscriptions/listen request until ctx ends, or until the gateway refuses a new stream: that answer is
// the client's. What only keeps the gateway from answering now is no refusal, once the client has its acknowledgement.
func (s *Shim) listen(ctx context.Context, msg []byte, env envelope) {
	every, limit := s.listenEvery, s.listenMax
	if every == 0 {
		every = listenEvery
	}
	if limit == 0 {
		limit = listenMax
	}
	acked, fails := false, 0
	for {
		next := time.Now().Add(every)
		l := s.listenOnce(ctx, limit, acked, msg, env)
		acked = l.acked
		if l.opened {
			fails = 0
		}
		switch {
		case ctx.Err() != nil, !l.ended && l.failed == "":
			return
		case l.failed != "":
			if fails == 0 {
				s.logf("kelso mcp: the stream that announces changed tools was interrupted (%s); trying again", l.failed)
			}
			next = time.Now().Add(retryWait(every, l.after, fails))
			fails++
		}
		t := time.NewTimer(time.Until(next))
		select {
		case <-t.C:
		case <-ctx.Done():
			t.Stop()
			return
		}
	}
}

// listenOnce is one opening. Until the acknowledgement it has the time of any other request, and then until limit.
func (s *Shim) listenOnce(ctx context.Context, limit time.Duration, acked bool, msg []byte, env envelope) *listening {
	octx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	l := &listening{acked: acked, over: ctx.Done(), open: func() {}}
	if s.HTTP.Timeout > 0 {
		t := time.AfterFunc(s.HTTP.Timeout, cancel)
		defer t.Stop()
		l.open = func() { t.Stop() }
	}
	env.listening = l
	s.forward(octx, msg, env)
	return l
}

// retryWait is the wait after the nth failure in a row: what the gateway asked for, at least every, and a random part that
// grows, so that the clients of a gateway that restarted don't all come back in one second.
func retryWait(every, asked time.Duration, n int) time.Duration {
	spread := max(min(every<<min(n, 10), listenRetryMax-every), 1)
	more, err := rand.Int(rand.Reader, big.NewInt(int64(spread)))
	if err != nil { // crypto/rand.Reader never returns one
		return max(every, asked) + spread
	}
	return max(every, asked) + time.Duration(more.Int64())
}

// interrupted reports whether the opening failed in a way that passes, which is then no answer for the client: the stream
// goes on. A 502 or 504 is a proxy's word for a gateway that isn't there.
func (l *listening) interrupted(status int, code string, retryAfter *int) bool {
	if l == nil || !l.acked {
		return false
	}
	switch status {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
	default:
		if code != "unavailable" && code != "temporarily_unavailable" {
			return false
		}
	}
	l.failed = code
	if retryAfter != nil {
		l.after = time.Duration(min(*retryAfter, 24*60*60)) * time.Second
	}
	return true
}

// httpClient is the client for a request: http.Client.Timeout covers reading the answer, which a stream never finishes in
// time, so a stream has its limits in its context (listenOnce).
func (s *Shim) httpClient(env envelope) *http.Client {
	if env.listening == nil {
		return s.HTTP
	}
	c := *s.HTTP
	c.Timeout = 0
	return &c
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
		again := l.acked
		l.acked, l.opened = true, true
		l.open()
		if !again {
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
	own := &cancel
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listens == nil {
		s.listens = map[string]*context.CancelFunc{}
	}
	s.listens[key] = own
	return ctx, func() {
		cancel()
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.listens[key] == own { // a client may have reused the id, against the protocol
			delete(s.listens, key)
		}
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
		(*cancel)()
	}
	return ok
}
