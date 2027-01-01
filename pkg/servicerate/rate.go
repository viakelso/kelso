// Package servicerate reads provider rate advice without issuing requests or retaining response bodies.
package servicerate

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// DefaultRetryAfter is the fallback wait in seconds when a rate refusal gives no usable advice.
const DefaultRetryAfter = 60
const maxRetryAfter = 24 * 60 * 60

// Limited recognizes a 403 that is really a rate limit (GitHub's primary and secondary limits).
func Limited(h http.Header) bool {
	return h.Get("Retry-After") != "" || h.Get("X-RateLimit-Remaining") == "0"
}

// RetryAfter returns the seconds to wait before a retry: Retry-After as delta-seconds or an HTTP date, else an
// X-RateLimit-Reset epoch when X-RateLimit-Remaining is 0, else DefaultRetryAfter. The result is in [1, 86400].
func RetryAfter(h http.Header, now time.Time) int {
	clamp := func(s int64) int { return int(min(max(s, 1), maxRetryAfter)) }
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= 0 {
			return clamp(n)
		}
		if at, err := http.ParseTime(v); err == nil {
			return clamp(int64(at.Sub(now).Seconds() + 0.999))
		}
		return DefaultRetryAfter
	}
	if h.Get("X-RateLimit-Remaining") == "0" {
		if n, err := strconv.ParseInt(strings.TrimSpace(h.Get("X-RateLimit-Reset")), 10, 64); err == nil {
			if n <= now.Unix() {
				return 1
			}
			if n >= now.Unix()+maxRetryAfter {
				return maxRetryAfter
			}
			return clamp(n - now.Unix())
		}
	}
	return DefaultRetryAfter
}

// SecondaryLimit recognizes the documented GitHub secondary-limit and abuse-detection wording.
func SecondaryLimit(message string) bool {
	lower := strings.ToLower(message)
	return strings.Contains(lower, "secondary rate limit") || strings.Contains(lower, "abuse detection")
}
