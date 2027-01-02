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

// DefaultConnectMissLimit bounds, per client address, the requests to the connect page that find no session: each costs
// database transactions, and anybody can send them. Only such requests use it up, so an office or a mobile network full of
// people with valid links never does. Its strangers and its old links can, and then everybody at that address waits. That
// is why it is far above what people with old links need, while two misses a second are nothing to the database. Links
// are 256 random bits, so no limit has to keep anybody from guessing one.
var DefaultConnectMissLimit = RateLimit{Burst: 120, Every: 500 * time.Millisecond}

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

// left is allow without taking a token; spend takes it, once the request turned out to be one that counts.
func (l *limiter) left(addr netip.Addr, now time.Time) (bool, time.Duration) {
	return l.buckets.left(core.AddrGroup(addr), now)
}

func (l *limiter) spend(addr netip.Addr, now time.Time) { l.buckets.spend(core.AddrGroup(addr), now) }

// allow takes a token for k; it reports false and how long to wait when there is none.
func (l *buckets[K]) allow(k K, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(k, now)
	ok, wait := l.has(b)
	if ok {
		b.tokens--
	}
	return ok, wait
}

// left reports whether k has a token, and how long to wait when it has none. It keeps nothing for a key it doesn't know.
func (l *buckets[K]) left(k K, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.keys[k] == nil {
		return true, 0
	}
	return l.has(l.bucket(k, now))
}

// spend takes a token of k even when none is left: requests sent all at once pass left together, and pay for it with a
// longer wait, of at most one more Burst.
func (l *buckets[K]) spend(k K, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(k, now)
	b.tokens = max(b.tokens-1, -float64(l.l.Burst))
}

func (l *buckets[K]) has(b *bucket) (bool, time.Duration) {
	if b.tokens < 1 {
		return false, time.Duration((1 - b.tokens) * float64(l.l.Every))
	}
	return true, 0
}

// bucket is k's bucket as of now, a full one for a new key.
func (l *buckets[K]) bucket(k K, now time.Time) *bucket {
	b := l.keys[k]
	if b == nil {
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
	return b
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
