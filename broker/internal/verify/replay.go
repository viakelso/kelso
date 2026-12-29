package verify

import (
	"sync"
	"time"

	"viakelso.com/kelso/pkg/grant"
)

// MaxReplayEntries bounds the replay cache. Grants live at most 60 s plus skew, and the ceiling's rates bound how
// many arrive, so the cache stays far below this; if it is ever full of live entries the broker refuses new grants
// (rate_limited) rather than forget one.
const MaxReplayEntries = 1 << 20

// replayCache remembers grant ids until exp + 30 s (06 Verification order step 4). Grants issued before the broker
// booted fail step 3, so an in-memory cache is enough across restarts.
//
// Entries are also filed by the second they expire in, so expiry costs O(expired entries), never a scan of the
// cache.
type replayCache struct {
	mu     sync.Mutex
	seen   map[[16]byte]time.Time
	byExp  map[int64][][16]byte // unix second of expiry → gids
	oldest int64                // no bucket is older than this second
}

func newReplayCache() *replayCache {
	return &replayCache{seen: map[[16]byte]time.Time{}, byExp: map[int64][][16]byte{}}
}

// expire drops every entry whose expiry second is before now's. Callers hold c.mu.
func (c *replayCache) expire(now time.Time) {
	sec := now.Unix()
	if sec <= c.oldest {
		return
	}
	drop := func(s int64) {
		for _, k := range c.byExp[s] {
			if until, ok := c.seen[k]; ok && until.Unix() <= s {
				delete(c.seen, k)
			}
		}
		delete(c.byExp, s)
	}
	if sec-c.oldest > int64(len(c.byExp)) { // a long gap: walk the buckets, not the seconds
		for s := range c.byExp {
			if s < sec {
				drop(s)
			}
		}
	} else {
		for s := c.oldest; s < sec; s++ {
			drop(s)
		}
	}
	c.oldest = sec
}

// claim records gid as used until keep and reports nil, or the refusal if it was seen or the cache is full.
func (c *replayCache) claim(gid []byte, keep, now time.Time) error {
	var k [16]byte
	if len(gid) != len(k) {
		return &grant.Error{Code: grant.RefusalGrantInvalid, Reason: "gid size"}
	}
	copy(k[:], gid)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expire(now)
	if until, ok := c.seen[k]; ok && !now.After(until) {
		return &grant.Error{Code: grant.RefusalGrantReplayed}
	}
	if len(c.seen) >= MaxReplayEntries {
		return &grant.Error{Code: grant.RefusalRateLimited, Reason: "replay cache full"}
	}
	c.seen[k] = keep
	s := max(keep.Unix(), c.oldest)
	c.byExp[s] = append(c.byExp[s], k)
	return nil
}

// bucket is a token bucket: rate tokens a second up to burst.
type bucket struct {
	rate, burst float64
	tokens      float64
	last        time.Time
}

func (b *bucket) take(now time.Time) bool {
	if b.last.IsZero() {
		b.tokens = b.burst
	} else if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens = min(b.burst, b.tokens+dt*b.rate)
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Refusal receipt budget: refusals before the rate limiter (steps 5 and 6) get their own receipt within this
// broker-wide budget, and are tallied beyond it, so a gateway can't grow the receipt log faster than this.
const (
	RefusalReceiptRate  = 10
	RefusalReceiptBurst = 100
)

// Keyset refresh limits (step 1): an unknown kid triggers at most one KeysetRequest per kid a minute, and at most
// one a second over all kids.
const (
	refreshPerKid   = time.Minute
	refreshAny      = time.Second
	maxRefreshKids  = 1024
	refreshKidBytes = 64
)

// gates holds the executor's small rate limits.
type gates struct {
	mu       sync.Mutex
	refusals bucket
	kids     map[string]time.Time
	anyKid   time.Time
}

func newGates() *gates {
	return &gates{refusals: bucket{rate: RefusalReceiptRate, burst: RefusalReceiptBurst}, kids: map[string]time.Time{}}
}

// refusalReceipt reports whether a pre-limiter refusal may have its own receipt.
func (g *gates) refusalReceipt(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refusals.take(now)
}

// refresh reports whether an unknown kid may trigger a keyset refresh now.
func (g *gates) refresh(kid string, now time.Time) bool {
	if kid == "" || len(kid) > refreshKidBytes {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if now.Sub(g.anyKid) < refreshAny {
		return false
	}
	if last, ok := g.kids[kid]; ok && now.Sub(last) < refreshPerKid {
		return false
	}
	if len(g.kids) >= maxRefreshKids {
		for k, t := range g.kids {
			if now.Sub(t) >= refreshPerKid {
				delete(g.kids, k)
			}
		}
		if len(g.kids) >= maxRefreshKids {
			return false
		}
	}
	g.kids[kid], g.anyKid = now, now
	return true
}
