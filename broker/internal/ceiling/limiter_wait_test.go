package ceiling_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// Every rate_limited refusal of the limiter carries a wait, so the gateway can pace a run and a
// caller can back off: the rate's is until the next token, concurrency's and the broker cap's a short fixed retry.
func TestLimiterRefusalsCarryAWait(t *testing.T) {
	clock := testkit.NewClock(time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC))
	l := ceiling.NewLimiter(clock.Now, 3)
	r := brokerlocal.Rate{RPS: 4, Burst: 1, Concurrency: 1}
	rel, err := l.Acquire("a", r)
	if err != nil {
		t.Fatal(err)
	}
	_, err = l.Acquire("a", r)
	if grant.RefusalCode(err) != grant.RefusalRateLimited || ceiling.RetryAfter(err) != ceiling.BusyRetry {
		t.Fatalf("concurrency: %v, wait %v", err, ceiling.RetryAfter(err))
	}
	rel()
	clock.Advance(100 * time.Millisecond) // 0.4 of a token: the next is 150 ms away
	_, err = l.Acquire("a", r)
	if grant.RefusalCode(err) != grant.RefusalRateLimited || ceiling.RetryAfter(err) != 150*time.Millisecond {
		t.Fatalf("rate: %v, wait %v", err, ceiling.RetryAfter(err))
	}
	if ceiling.Reason(err) != "rate" {
		t.Fatalf("reason %q", ceiling.Reason(err))
	}
	l2 := ceiling.NewLimiter(clock.Now, 0)
	if _, err := l2.Acquire("a", r); ceiling.RetryAfter(err) != ceiling.BusyRetry {
		t.Fatalf("broker cap: %v", err)
	}
}
