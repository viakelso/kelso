package mcp

import (
	"context"
	"sync"
	"time"
)

// Budget is a request rate: a burst, then one more request each Every.
type Budget struct {
	Burst int
	Every time.Duration
}

// ClientBudget is the rate the relay and the bridge keep to. The gateway's /mcp has a request budget per principal
// (mcpserver.DefaultRequestLimit: a burst of 120, then one each 100ms), and the suite sends its scenarios back to
// back. A request past that budget gets 429 with a Retry-After of at least a second, and a few of the suite's checks
// give a stream under a second to produce frames (subscriptions/listen gets 800ms), so a refusal there fails a
// check that has nothing to do with rate limits. Keeping below the budget, with room for requests `kelso mcp` makes
// of its own, means waiting a little before a request instead of a second after it. Retrying on 429 stays as the
// fallback.
var ClientBudget = Budget{Burst: 100, Every: 125 * time.Millisecond}

// pacer hands out requests at a Budget: wait returns when the next request may go.
type pacer struct {
	b      Budget
	mu     sync.Mutex
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newPacer(b Budget) *pacer {
	if b.Burst <= 0 || b.Every <= 0 {
		b = ClientBudget
	}
	return &pacer{b: b, tokens: float64(b.Burst), now: time.Now}
}

// reserve takes one request from the budget and returns how long to wait before sending it. Reservations queue:
// the budget may go below zero, and each waits its turn.
func (p *pacer) reserve() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if !p.last.IsZero() {
		p.tokens = min(float64(p.b.Burst), p.tokens+float64(now.Sub(p.last))/float64(p.b.Every))
	}
	p.last = now
	p.tokens--
	if p.tokens >= 0 {
		return 0
	}
	return time.Duration(-p.tokens * float64(p.b.Every))
}

// wait blocks until a request may go, or ctx ends.
func (p *pacer) wait(ctx context.Context) error {
	d := p.reserve()
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
