package authn

import (
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// limiter counts failures per key (a client address, or a user for the hand-off) in a sliding window. It is in
// memory and per gateway instance: a coarse brake on guessing enrol codes and replaying ceremonies, not a quota.
// Its size is bounded: keys whose failures all left the window are dropped when the map grows.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	fails  map[string][]time.Time
}

const limiterMaxKeys = 10000

var errBadClientAddr = errors.New("authn: ClientInfo.RemoteAddr is not an IP address")

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, fails: map[string][]time.Time{}}
}

func (l *limiter) recent(key string, now time.Time) []time.Time {
	list := l.fails[key]
	i := 0
	for i < len(list) && now.Sub(list[i]) >= l.window {
		i++
	}
	list = list[i:]
	if len(list) == 0 {
		delete(l.fails, key)
	} else {
		l.fails[key] = list
	}
	return list
}

// Prefixes of the keys that count per user rather than per client address.
const (
	keyStepUp  = "step-up:"
	keyHandOff = "hand-off:"
	keyIssue   = "issue:"
)

// limitKey normalises a limiter key. A user key (keyStepUp, keyHandOff, keyIssue prefix) is used as is. Anything
// else is a client address: a port is dropped, IPv4 counts per address and IPv6 per /64, so a client can't get a
// fresh budget per connection or per address of its prefix. An empty or unparsable address is refused rather than
// sharing one global budget.
func limitKey(key string) (string, bool) {
	for _, p := range []string{keyStepUp, keyHandOff, keyIssue} {
		if strings.HasPrefix(key, p) {
			return key, len(key) > len(p)
		}
	}
	host := strings.TrimSpace(key)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(host, "["), "]"))
	if err != nil {
		return "", false
	}
	return core.AddrGroup(a).String(), true
}

// check returns rate_limited when key has max failures in the window, and internal for a key that is not a client
// address (a wiring error: ClientInfo.RemoteAddr must be the peer IP).
func (l *limiter) check(key string, now time.Time) error {
	key, ok := limitKey(key)
	if !ok {
		return internal("rate limit", errBadClientAddr)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if n := len(l.recent(key, now)); n >= l.max {
		oldest := l.fails[key][0]
		return &kelso.Error{Code: problem.RateLimited, RetryAfter: l.window - now.Sub(oldest)}
	}
	return nil
}

// fail records a failure and reports whether it is within the cap (so it is worth an audit entry: failed
// assertions are logged rate-capped, 12 What is logged).
func (l *limiter) fail(key string, now time.Time) bool {
	key, ok := limitKey(key)
	if !ok {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.fails) >= limiterMaxKeys {
		for k := range l.fails {
			l.recent(k, now)
		}
		if len(l.fails) >= limiterMaxKeys {
			// Still full of live keys: forget an arbitrary one rather than grow without bound.
			for k := range l.fails {
				delete(l.fails, k)
				break
			}
		}
	}
	list := append(l.recent(key, now), now)
	l.fails[key] = list
	return len(list) <= l.max
}
