package watch

import (
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// Budgets (23 Cadence, budgets and backoff). Polls draw from their connection's rate group, and only from its poll
// share (default 50 %): each (connection, rate group) has a token bucket refilling at share × rate, where rate is
// the smaller of the group's rate and the connection ceiling's, holding one poll of each source that draws from it
// (burstOf). The bucket is the polls' own: a poll never takes a
// token or a concurrency slot of the call limiter (package ceiling), so a call never waits behind a poll, and the
// requests polls make stay within their share of what the service allows.

type budgetKey struct{ con, group string }

type bucket struct {
	rate, burst float64 // tokens a second, at most burst
	tokens      float64
	last        time.Time
}

// pollRate returns the poll share of a connection's rate group, in requests a second.
func pollRate(m manifest.Manifest, group string, ceil brokerlocal.Rate) float64 {
	rate := float64(ceil.RPS)
	share := manifest.DefaultPollShare
	if g, ok := m.RateGroups[group]; ok {
		g = g.ForCeiling(ceil) // a group without a published rate runs at the ceiling's
		if g.RPS > 0 && (rate == 0 || g.RPS < rate) {
			rate = g.RPS
		}
		if g.PollShare > 0 {
			share = g.PollShare
		}
	}
	return rate * share
}

// refill brings the bucket to now under rate and burst (which may have changed with the record).
func (b *bucket) refill(now time.Time, rate, burst float64) {
	if b.last.IsZero() {
		b.tokens = burst
	} else if dt := now.Sub(b.last).Seconds(); dt > 0 {
		b.tokens += dt * rate
	}
	b.rate, b.burst, b.last = rate, burst, now
	b.tokens = min(b.tokens, burst)
}

// carry carries what was taken from bucket b into the bucket at k (ShareBudget): b's shortfall from its burst is
// taken from it, both brought to the later of their times. A new bucket at k starts full at burst (one poll of
// every source that draws on it, burstOf) less that shortfall, at b's rate and time.
func carry(budgets map[budgetKey]*bucket, k budgetKey, b *bucket, burst float64) {
	t := budgets[k]
	if t == nil {
		budgets[k] = &bucket{rate: b.rate, burst: burst, tokens: burst - max(b.burst-min(b.tokens, b.burst), 0), last: b.last}
		return
	}
	at := t.last
	if b.last.After(at) {
		at = b.last
	}
	short := b.burst - min(b.tokens+at.Sub(b.last).Seconds()*b.rate, b.burst)
	t.tokens = min(t.tokens+at.Sub(t.last).Seconds()*t.rate, t.burst) - max(short, 0)
	t.last = at
}

// take takes n tokens if the bucket has them; otherwise it reports how long until it will. A bucket with no rate
// never fills (wait is the longest a scheduler waits before it looks again).
func (b *bucket) take(n float64) (bool, time.Duration) {
	if b.tokens >= n {
		b.tokens -= n
		return true, 0
	}
	if b.rate <= 0 {
		return false, time.Hour
	}
	return false, time.Duration(math.Ceil((n-b.tokens)/b.rate*1e3)) * time.Millisecond
}

// debit takes tokens a poll used beyond what it reserved; the bucket may go negative, which delays the next poll.
func (b *bucket) debit(n float64) { b.tokens -= n }

// Hints (23 Cadence, budgets and backoff: "Retry-After, X-RateLimit-*, X-Poll-Interval and similar headers named
// in the manifest set the next poll time").

// MaxHint bounds how far a provider hint can push a source's next poll.
const MaxHint = 24 * time.Hour

// pollInterval is hintDelay's reason for a service's own poll interval, which never degrades a source.
const pollInterval = "poll_interval"

// hintDelay returns the longest delay the response's hints ask for, and the hint that asked for it ("" for none).
// Retry-After, X-RateLimit-Remaining/-Reset and X-Poll-Interval always count; extra are the manifest's hints. A
// hint is read by its kind (manifest.HintKindOf): seconds to wait; a reset, which waits only while the remaining of
// the same prefix is 0; a remaining or a limit, which sets no wait of its own.
func hintDelay(h http.Header, extra []string, now time.Time) (time.Duration, string) {
	var d time.Duration
	reason := ""
	use := func(x time.Duration, why string) {
		if x > d {
			d, reason = min(x, MaxHint), why
		}
	}
	if v := h.Get("Retry-After"); v != "" {
		if s, ok := seconds(v); ok {
			use(s, "retry_after")
		} else if t, err := http.ParseTime(v); err == nil {
			use(t.Sub(now), "retry_after")
		}
	}
	for _, name := range append([]string{"X-Poll-Interval", "X-RateLimit-Reset"}, extra...) {
		switch k, prefix := manifest.HintKindOf(name); k {
		case manifest.HintSeconds:
			if s, ok := seconds(h.Get(name)); ok {
				use(s, pollInterval)
			}
		case manifest.HintReset:
			if strings.TrimSpace(h.Get(prefix+"-Remaining")) != "0" {
				continue
			}
			if t, ok := manifest.ResetHint(h.Get(name), now); ok {
				use(t.Sub(now), "rate_limit")
			}
		case manifest.HintRemaining, manifest.HintLimit:
			// No wait of its own: a remaining gates its reset, a limit is the window's size.
		}
	}
	return d, reason
}

// seconds parses a non-negative whole number of seconds.
func seconds(v string) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(min(n, int64(MaxHint/time.Second))) * time.Second, true
}
