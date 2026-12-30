package httpapi

import (
	"net/netip"
	"sync"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// RateLimit is a token bucket per key: Burst requests at once, refilled at one per Every.
type RateLimit struct {
	Burst int
	Every time.Duration
}

// DefaultDeviceLimit bounds device authorization requests per client address (RFC 8628 §5.2: brute force of user
// codes needs many codes in flight; 10 per address at once, one more every 30 s).
var DefaultDeviceLimit = RateLimit{Burst: 10, Every: 30 * time.Second}

// DefaultCeremonyLimit bounds the unauthenticated ceremonies that start a web session (enrolment and sign-in, with
// their options) per client address: each verifies a DPoP proof and spends its jti before any credential is checked.
var DefaultCeremonyLimit = RateLimit{Burst: 20, Every: 10 * time.Second}

// DefaultCallbackLimit bounds connection OAuth callbacks per client address. The route is public, and a state the
// gateway didn't hand out is routed to the broker it names (06 State routing): each such callback costs a database
// lookup, a signed grant and a tunnel round trip. A person completes a consent every few seconds at most.
var DefaultCallbackLimit = RateLimit{Burst: 10, Every: 6 * time.Second}

// DefaultCallbackGlobalLimit bounds the callbacks whose state the gateway didn't hand out, from all addresses
// together, so many addresses can't add up to a flood of the brokers. A state it did hand out takes nothing from this
// budget: whoever floods the callback can't keep the people who come back from a provider out.
var DefaultCallbackGlobalLimit = RateLimit{Burst: 60, Every: time.Second}

// maxKeys bounds the limiter's memory; when full, the oldest buckets are dropped.
const maxKeys = 10000

type bucket struct {
	tokens float64
	at     time.Time
}

// buckets are the token buckets of one RateLimit, one per key.
type buckets[K comparable] struct {
	mu   sync.Mutex
	l    RateLimit
	keys map[K]*bucket
}

func newBuckets[K comparable](l RateLimit) *buckets[K] {
	if l.Burst <= 0 {
		l.Burst = 1
	}
	if l.Every <= 0 {
		l.Every = time.Second
	}
	return &buckets[K]{l: l, keys: map[K]*bucket{}}
}

// limiter limits per client address, or per network where one client holds a whole one (core.AddrGroup).
type limiter struct{ buckets *buckets[netip.Addr] }

func newLimiter(l RateLimit) *limiter { return &limiter{newBuckets[netip.Addr](l)} }

// allow takes a token for addr; it reports false and how long to wait when there is none.
func (l *limiter) allow(addr netip.Addr, now time.Time) (bool, time.Duration) {
	return l.buckets.allow(core.AddrGroup(addr), now)
}

// allow takes a token for k; it reports false and how long to wait when there is none.
func (l *buckets[K]) allow(k K, now time.Time) (bool, time.Duration) {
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

// evict drops full buckets (they are as good as new) and, if still full, half of the rest.
func (l *buckets[K]) evict(now time.Time) {
	for k, b := range l.keys {
		if b.tokens+float64(now.Sub(b.at))/float64(l.l.Every) >= float64(l.l.Burst) {
			delete(l.keys, k)
		}
	}
	n := 0
	for k := range l.keys {
		if len(l.keys) < maxKeys/2 {
			break
		}
		delete(l.keys, k)
		n++
	}
}
