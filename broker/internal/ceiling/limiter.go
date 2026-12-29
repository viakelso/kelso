package ceiling

import (
	"errors"
	"math"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// Limiter enforces the ceiling's rate (requests per second with a burst), the concurrency per connection, and the
// broker-wide in-flight cap (06 Ceiling: defaults 5 rps, burst 20, 4 concurrent; laptop brokers cap the broker at
// 32). It is safe for concurrent use.
type Limiter struct {
	now func() time.Time

	mu          sync.Mutex
	maxInflight uint
	inflight    uint
	conns       map[string]*connState
	streams     streams // streaming sub-limits (files.go)
}

type connState struct {
	tokens   float64
	last     time.Time
	inflight uint
}

// NewLimiter returns a limiter with a broker-wide in-flight cap (broker settings max_inflight). now defaults to
// time.Now.
func NewLimiter(now func() time.Time, maxInflight uint) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{now: now, maxInflight: maxInflight, conns: map[string]*connState{}}
}

// SetMaxInflight changes the broker-wide cap (after a settings change). Work in flight continues.
func (l *Limiter) SetMaxInflight(n uint) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.maxInflight = n
}

// Inflight returns the number of acquired, unreleased slots (Health.inflight).
func (l *Limiter) Inflight() uint {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.inflight
}

func limited(reason string) error {
	return &grant.Error{Code: grant.RefusalRateLimited, Reason: reason}
}

// BusyRetry is the wait a refusal for concurrency or the broker's in-flight cap carries: a slot frees when a
// request in flight ends, which the broker can't foresee, so the caller retries shortly (every rate_limited
// refusal carries a wait).
const BusyRetry = 250 * time.Millisecond

// limitedFor is a rate_limited refusal with the wait until the request would fit.
func limitedFor(reason string, wait time.Duration) error {
	return &WaitError{Wait: max(wait, time.Millisecond), err: limited(reason)}
}

// Reason returns the reason of a rate_limited refusal ("rate", "concurrency", "rate group", …), or "".
func Reason(err error) string {
	var ge *grant.Error
	if errors.As(err, &ge) {
		return ge.Reason
	}
	return ""
}

// Acquire takes one request token and one concurrency slot for connection con under rate r, or refuses with
// rate_limited (a *grant.Error). The returned release frees the concurrency slot; it is safe to call more than
// once. A refused Acquire takes nothing.
//
// The bucket starts full (burst tokens) and refills at r.RPS per second. A narrowed rate applies from the next call;
// tokens above a lowered burst are dropped.
func (l *Limiter) Acquire(con string, r brokerlocal.Rate) (func(), error) {
	release, _, err := l.AcquireWithin(con, r, 0)
	return release, err
}

// AcquireWithin is Acquire for a request that may be held up to hold for its rate token (06 Held requests). When
// the bucket has no token now but will within hold, the request takes the next one ahead of its time (the bucket
// goes into debt, so whoever comes later waits behind it: calls, polls and other held requests alike) and the
// returned Hold says how long until it is due. The request must not run before then; Hold.Cancel gives the token
// back when it doesn't run at all. A refusal for concurrency or the broker's cap is never held: those slots free
// when a request in flight ends, which the broker can't foresee. A refused AcquireWithin takes nothing.
func (l *Limiter) AcquireWithin(con string, r brokerlocal.Rate, hold time.Duration) (func(), Hold, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	cs := l.conns[con]
	if cs == nil {
		cs = &connState{tokens: float64(r.Burst), last: now}
		l.conns[con] = cs
	}
	if el := now.Sub(cs.last).Seconds(); el > 0 {
		cs.tokens += el * float64(r.RPS)
	}
	cs.last = now
	cs.tokens = min(cs.tokens, float64(r.Burst))
	var h Hold
	switch {
	case l.inflight >= l.maxInflight:
		return nil, h, limitedFor("broker in-flight cap", BusyRetry)
	case cs.inflight >= r.Concurrency:
		return nil, h, limitedFor("concurrency", BusyRetry)
	case cs.tokens < 1:
		wait := BusyRetry // a rate of 0 never refills: the ceiling allows no requests now
		if r.RPS > 0 {
			wait = time.Duration(math.Ceil((1-cs.tokens)/float64(r.RPS)*1e3)) * time.Millisecond
		}
		if r.RPS <= 0 || wait > hold {
			return nil, h, limitedFor("rate", wait)
		}
		h = Hold{Wait: wait, Reason: "rate", undo: func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			cs.tokens = min(cs.tokens+1, float64(r.Burst))
		}}
	}
	cs.tokens--
	cs.inflight++
	l.inflight++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			cs.inflight--
			l.inflight--
		})
	}, h, nil
}

// Forget drops the limiter state of a deleted connection.
func (l *Limiter) Forget(con string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cs := l.conns[con]; cs != nil && cs.inflight == 0 {
		delete(l.conns, con)
	}
}
