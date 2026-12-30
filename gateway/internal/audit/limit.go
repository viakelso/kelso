package audit

import (
	"context"
	"sync"
	"time"
)

type spentKey struct{}

// spent is how long a request has been in detached writes. Writes at the same time count once.
type spent struct {
	mu      sync.Mutex
	total   time.Duration // up to since
	running int
	since   time.Time // total counts up to here while writes run
}

// OneLimit returns a context whose detached writes (Ran, Step, Refused, Outlive) together take at most DetachedTimeout,
// however many there are, and those of Ran a reserve more: each gets what is left, and one that gets nothing fails at
// once (an entry is then counted as lost). The entry points of requests and of calls that run on their own use it; without it every write has
// a limit of its own.
func OneLimit(ctx context.Context) context.Context {
	return context.WithValue(ctx, spentKey{}, &spent{})
}

// Outlive returns a context for a short write that must follow something that happened though the caller has gone, and
// that is no audit entry (a grant given back, a stage deleted): ctx's values without its cancellation or deadline,
// bounded by DetachedTimeout.
func Outlive(ctx context.Context) (context.Context, context.CancelFunc) {
	limit, done := begin(ctx, DetachedTimeout, 0)
	out, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	return out, func() { cancel(); done() }
}

// begin returns what ctx's request has left of limit and reserve for one more write, at most limit, and the function
// that ends the write.
func begin(ctx context.Context, limit, reserve time.Duration) (left time.Duration, done func()) {
	s, _ := ctx.Value(spentKey{}).(*spent)
	if s == nil {
		return limit, func() {}
	}
	return min(limit, limit+reserve-s.run(1)), sync.OnceFunc(func() { s.run(-1) })
}

// run counts the time until now, then n more writes as running, and returns the total.
func (s *spent) run(n int) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.running > 0 {
		s.total += now.Sub(s.since)
	}
	s.since = now
	s.running += n
	return s.total
}
