package ceiling

import (
	"errors"
	"maps"
	"math"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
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
	back     float64 // what background requests may still take, refilled at BackgroundShare of the rate
	last     time.Time
	inflight uint
	calls    callsWaiting         // for a token
	slots    callsWaiting         // for a slot
	polls    map[string]time.Time // refused polls by source: when each is due again
	took     time.Duration        // how long the longest background request of late ran (tookFor)
	tookAt   time.Time            // when that one ended
	starved  starved
}

// tookFor is how long the longest background request counts for how long the next may take. Forgetting it with each faster
// one would forget it within seconds: a slow one often comes among many fast ones.
const tookFor = 10 * time.Minute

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
	release, _, err := l.AcquireWithin(con, r, "", 0)
	return release, err
}

// AcquireWithin is Acquire for a request of the call named call that may be held up to hold for its rate token (06 Held requests). When
// the bucket has no token now but will within hold, the request takes the next one ahead of its time (the bucket
// goes into debt, so whoever comes later waits behind it: calls, polls and other held requests alike) and the
// returned Hold says how long until it is due. The request must not run before then; Hold.Cancel gives the token
// back when it doesn't run at all. A refusal for concurrency or the broker's cap is never held: those slots free
// when a request in flight ends, which the broker can't foresee. A refused AcquireWithin takes nothing.
func (l *Limiter) AcquireWithin(con string, r brokerlocal.Rate, call string, hold time.Duration) (func(), Hold, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cs := l.conn(con, r)
	var h Hold
	switch {
	case l.inflight >= l.maxInflight:
		return nil, h, limitedFor("broker in-flight cap", BusyRetry)
	case cs.inflight >= r.Concurrency:
		cs.slots.refused(call, BusyRetry, cs.last)
		return nil, h, limitedFor("concurrency", BusyRetry)
	case cs.tokens < 1:
		wait := BusyRetry // a rate of 0 never refills: the ceiling allows no requests now
		if r.RPS > 0 {
			wait = time.Duration(math.Ceil((1-cs.tokens)/float64(r.RPS)*1e3)) * time.Millisecond
		}
		if r.RPS <= 0 || wait > hold {
			cs.calls.refused(call, wait, cs.last)
			return nil, h, limitedFor("rate", wait)
		}
		h = Hold{Wait: wait, Reason: "rate", undo: func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			cs.tokens = min(cs.tokens+1, float64(r.Burst))
		}}
	}
	cs.tokens--
	cs.calls.served(call)
	cs.slots.served(call)
	return l.slot(cs), h, nil
}

// AcquirePoll is Acquire for a request of a poll of source src. When a refused one is about to ask again (PollDue),
// background requests leave the only slot, or the only token, of the connection to it.
func (l *Limiter) AcquirePoll(con, src string, r brokerlocal.Rate) (func(), error) {
	release, _, err := l.AcquireWithin(con, r, src, 0)
	if err != nil {
		l.PollDue(con, src, l.now().Add(RetryAfter(err)))
		return nil, err
	}
	l.PollDue(con, src, time.Time{})
	return release, nil
}

// PollDue says when the refused poll of source src asks again. It waits from shortly before that time
// (pollWait) until it is served, or until claimGrace after it. The zero time ends it: the source is gone.
func (l *Limiter) PollDue(con, src string, due time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cs := l.conns[con]
	switch {
	case cs == nil: // nothing was refused
	case due.IsZero():
		delete(cs.polls, src)
	default:
		if cs.polls == nil {
			cs.polls = map[string]time.Time{}
		}
		cs.polls[src] = due
		cs.calls.served(src) // a poll waits for its time, not as a call
		cs.slots.served(src)
	}
}

// pollWait reports whether a refused poll is due before a background request that starts now is likely to end, and how long
// until the last such poll is. That is the time the longest one of late took, at least claimGrace. Before that background
// requests may run: the waits of many sources together would keep them out for good.
func (cs *connState) pollWait() (time.Duration, bool) {
	cs.forgetTook(cs.last)
	maps.DeleteFunc(cs.polls, func(_ string, due time.Time) bool { return !cs.last.Before(due.Add(claimGrace)) })
	wait, waits, ahead := time.Duration(0), false, max(claimGrace, cs.took)
	for _, due := range cs.polls {
		if in := due.Sub(cs.last); in <= ahead {
			wait, waits = max(wait, in), true
		}
	}
	return wait, waits
}

// forgetTook drops the longest length after tookFor, also when no background request has ended since: a long one may be what
// keeps the others out.
func (cs *connState) forgetTook(now time.Time) {
	if now.After(cs.tookAt.Add(tookFor)) {
		cs.took = 0
	}
}

// conn returns the state of con, refilled to now under r. Callers hold l.mu.
func (l *Limiter) conn(con string, r brokerlocal.Rate) *connState {
	now, burst := l.now(), float64(r.Burst)
	cs := l.conns[con]
	if cs == nil {
		cs = &connState{tokens: burst, back: backBurst(burst), last: now}
		l.conns[con] = cs
	}
	if el := now.Sub(cs.last).Seconds(); el > 0 {
		cs.tokens += el * float64(r.RPS)
		cs.back += el * float64(r.RPS) * manifest.BackgroundShare
	}
	cs.last = now
	cs.tokens, cs.back = min(cs.tokens, burst), min(cs.back, backBurst(burst))
	return cs
}

// slot takes a concurrency slot and returns its release. Callers hold l.mu.
func (l *Limiter) slot(cs *connState) func() {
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
	}
}

// NoRoomError refuses background work that the ceiling never leaves room for, however long it waits: a *grant.Error with
// ceiling_denied through errors.As. Its text names the setting.
type NoRoomError struct{ setting string }

func (e *NoRoomError) Error() string {
	return "the connection's ceiling leaves no room for a background read: " + e.setting
}

// Unwrap returns the *grant.Error.
func (e *NoRoomError) Unwrap() error { return denied("no room for background work") }

// AcquireBackground is Acquire for a request that is background work (manifest.Op.Background). All of them together take at
// most half of the rate. They leave one slot and half of the burst to calls and polls, less when that would leave no room
// for one request; then they go after the calls and polls that wait (callsWaiting, PollDue). The only slot of a connection
// they take when nothing runs and nothing waits. Such a request is never held. refund gives its token back when another
// limit refuses it; call it at most once, beside release.
func (l *Limiter) AcquireBackground(con string, r brokerlocal.Rate) (release, refund func(), err error) {
	switch {
	case r.RPS < 1:
		return nil, nil, &NoRoomError{"its rps must be at least 1"}
	case r.Burst < 1:
		return nil, nil, &NoRoomError{"its burst must be at least 1"}
	case r.Concurrency < 1:
		return nil, nil, &NoRoomError{"its concurrency must be at least 1"}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cs := l.conn(con, r)
	burst := float64(r.Burst)
	due, polls := cs.pollWait()
	keep := backReserve(burst*(1-manifest.BackgroundShare), burst, polls || cs.calls.waiting(cs.last))
	short := max((keep+1-cs.tokens)/float64(r.RPS),
		(1-cs.back)/(float64(r.RPS)*manifest.BackgroundShare))
	switch {
	case l.inflight >= l.maxInflight:
		return nil, nil, limitedFor("broker in-flight cap", BusyRetry)
	case r.Concurrency > 1 && cs.inflight+1 >= r.Concurrency,
		r.Concurrency == 1 && (cs.inflight > 0 || cs.slots.waiting(cs.last)):
		return nil, nil, limitedFor("concurrency", BusyRetry)
	case r.Concurrency == 1 && polls:
		return nil, nil, limitedFor("concurrency", max(due, BusyRetry))
	case short > 0:
		return nil, nil, limitedFor("rate", time.Duration(math.Ceil(short*1e3))*time.Millisecond)
	}
	cs.tokens--
	cs.back--
	start, ran, free := cs.last, true, l.slot(cs)
	release = sync.OnceFunc(func() {
		free()
		l.mu.Lock()
		defer l.mu.Unlock()
		if ran {
			now := l.now()
			if cs.forgetTook(now); now.Sub(start) >= cs.took {
				cs.took, cs.tookAt = now.Sub(start), now
			}
		}
	})
	return release, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		ran = false
		cs.tokens, cs.back = min(cs.tokens+1, burst), min(cs.back+1, backBurst(burst))
	}, nil
}

// Forget drops the limiter state of a deleted connection.
func (l *Limiter) Forget(con string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if cs := l.conns[con]; cs != nil && cs.inflight == 0 {
		delete(l.conns, con)
	}
}
