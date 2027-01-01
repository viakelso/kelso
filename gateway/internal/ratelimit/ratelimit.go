// Package ratelimit bounds in memory what one client address or principal asks for, and what it holds open.
package ratelimit

import (
	"sync"
	"time"
)

// Limit is a token bucket: Burst at once, one more every Every.
type Limit struct {
	Burst int
	Every time.Duration
}

// maxKeys bounds a limiter's memory; when full, full buckets are dropped first, then half of the rest.
const maxKeys = 10000

type bucket struct {
	tokens float64
	at     time.Time
}

// Limiter is a token bucket per key.
type Limiter[K comparable] struct {
	mu   sync.Mutex
	l    Limit
	keys map[K]*bucket
}

// New returns a Limiter without any key yet.
func New[K comparable](l Limit) *Limiter[K] {
	if l.Burst <= 0 {
		l.Burst = 1
	}
	if l.Every <= 0 {
		l.Every = time.Second
	}
	return &Limiter[K]{l: l, keys: map[K]*bucket{}}
}

// Allow takes one token for k at now; without one it reports false and how long until the next.
func (l *Limiter[K]) Allow(k K, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.keys[k]
	if !ok {
		if len(l.keys) >= maxKeys {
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
func (l *Limiter[K]) evict(now time.Time) {
	for k, b := range l.keys {
		if b.tokens+float64(now.Sub(b.at))/float64(l.l.Every) >= float64(l.l.Burst) {
			delete(l.keys, k)
		}
	}
	for k := range l.keys {
		if len(l.keys) < maxKeys/2 {
			break
		}
		delete(l.keys, k)
	}
}

// Gauge counts what a key holds open against a cap per key.
type Gauge[K comparable] struct {
	mu  sync.Mutex
	max int
	n   map[K]int
}

// NewGauge returns a Gauge that lets each key hold limit.
func NewGauge[K comparable](limit int) *Gauge[K] { return &Gauge[K]{max: limit, n: map[K]int{}} }

// Acquire takes one slot for k; release gives it back. It reports false when k holds max already.
func (g *Gauge[K]) Acquire(k K) (release func(), ok bool) {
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
