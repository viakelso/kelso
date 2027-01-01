package servicerate_test

import (
	"net/http"
	"strconv"
	"testing"
	"time"

	"viakelso.com/kelso/pkg/servicerate"
)

func TestRetryAdviceHasAFiniteBound(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name, retry, reset string
		want               int
	}{
		{"delta", "30", "", 30},
		{"date", now.Add(90 * time.Second).Format(http.TimeFormat), "", 90},
		{"reset", "", strconv.FormatInt(now.Unix()+120, 10), 120},
		{"huge delta", "9223372036854775807", "", 86400},
		{"huge reset", "", "9223372036854775807", 86400},
		{"past reset", "", "-9223372036854775808", 1},
		{"nonsense", "tomorrow", "", 60},
		{"overflow", "999999999999999999999999", "", 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.Header{}
			if tc.retry != "" {
				h.Set("Retry-After", tc.retry)
			}
			if tc.reset != "" {
				h.Set("X-RateLimit-Remaining", "0")
				h.Set("X-RateLimit-Reset", tc.reset)
			}
			if got := servicerate.RetryAfter(h, now); got != tc.want {
				t.Fatalf("wait %d, want %d", got, tc.want)
			}
		})
	}
}

func FuzzRetryAdviceStaysBounded(f *testing.F) {
	f.Add("30", "0", "1893456120")
	f.Add("", "0", "-9223372036854775808")
	f.Add("9223372036854775807", "0", "9223372036854775807")
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, retry, remaining, reset string) {
		h := http.Header{}
		h.Set("Retry-After", retry)
		h.Set("X-RateLimit-Remaining", remaining)
		h.Set("X-RateLimit-Reset", reset)
		if got := servicerate.RetryAfter(h, now); got < 1 || got > 86400 {
			t.Fatalf("retry delay escaped its bound: %d", got)
		}
	})
}
