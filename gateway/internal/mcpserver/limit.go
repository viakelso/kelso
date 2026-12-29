package mcpserver

import (
	"sync"
	"time"
)

// maxLimiterKeys bounds a limiter's memory; when full, full buckets are dropped first, then half of the rest.
const maxLimiterKeys = 10000

type bucket struct {
	tokens float64
	at     time.Time
}

// limiter is a token bucket per key.
type limiter[K comparable] struct {
	mu   sync.Mutex
	l    RateLimit
	keys map[K]*bucket
}

func newLimiter[K comparable](l RateLimit) *limiter[K] {
	if l.Burst <= 0 {
		l.Burst = 1
	}
	if l.Every <= 0 {
		l.Every = time.Second
	}
	return &limiter[K]{l: l, keys: map[K]*bucket{}}
}

// allow takes one token for k at now; without one it reports false and how long until the next.
func (l *limiter[K]) allow(k K, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.keys[k]
	if !ok {
		if len(l.keys) >= maxLimiterKeys {
			l.evict(now)
		}
		b = &bucket{tokens: float64(l.l.Burst), at: now}
		l.keys[k] = b
	}
	if el := now.Sub(b.at); el > 0 {
		b.tokens = min(float64(l.l.Burst), b.tokens+float64(el)/float64(l.l.Every))
		b.at = now
	}
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) * float64(l.l.Every))
	}
	b.tokens--
	return true, 0
}

// evict drops the buckets that have refilled (they are as good as new) and, if still full, half of the rest.
func (l *limiter[K]) evict(now time.Time) {
	for k, b := range l.keys {
		if b.tokens+float64(now.Sub(b.at))/float64(l.l.Every) >= float64(l.l.Burst) {
			delete(l.keys, k)
		}
	}
	for k := range l.keys {
		if len(l.keys) < maxLimiterKeys/2 {
			break
		}
		delete(l.keys, k)
	}
}

// gauge counts what a key holds open (approval waits, listen streams) against a cap per key.
type gauge[K comparable] struct {
	mu  sync.Mutex
	max int
	n   map[K]int
}

func newGauge[K comparable](limit int) *gauge[K] { return &gauge[K]{max: limit, n: map[K]int{}} }

// acquire takes one slot for k; release gives it back. It reports false when k holds max already.
func (g *gauge[K]) acquire(k K) (release func(), ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.n[k] >= g.max {
		return nil, false
	}
	g.n[k]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			if g.n[k]--; g.n[k] <= 0 {
				delete(g.n, k)
			}
		})
	}, true
}
