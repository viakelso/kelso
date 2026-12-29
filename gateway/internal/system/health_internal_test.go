package system

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"
)

func TestSecondsToDuration(t *testing.T) {
	for _, tc := range []struct {
		in   float64
		want time.Duration
	}{
		{0, 0},
		{-5, 0},
		{math.Inf(-1), 0},
		{0.25, 250 * time.Millisecond},
		{31, 31 * time.Second},
		{math.NaN(), math.MaxInt64},
		{math.Inf(1), math.MaxInt64},
		{1e300, math.MaxInt64},
		{float64(math.MaxInt64) / float64(time.Second), math.MaxInt64},
	} {
		if got := secondsToDuration(tc.in); got != tc.want {
			t.Errorf("secondsToDuration(%v) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// Whatever the database answers, the lag is a duration that is never negative and never wraps.
func FuzzSecondsToDuration(f *testing.F) {
	for _, s := range []float64{0, -1, 1, 0.5, 9.3e9, math.MaxFloat64} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s float64) {
		d := secondsToDuration(s)
		if d < 0 {
			t.Fatalf("%v → %v", s, d)
		}
		if s > 1 && !math.IsInf(s, 0) && d < time.Second {
			t.Fatalf("%v → %v", s, d)
		}
	})
}

type fakePgErr struct{ code, msg string }

func (e fakePgErr) Error() string    { return e.msg }
func (e fakePgErr) SQLState() string { return e.code }

// The reasons OnChange sees are a fixed text, a timeout or a well-formed SQLSTATE, never the error's message.
func TestRedact(t *testing.T) {
	secret := "password=hunter2 host=10.0.0.1"
	for _, tc := range []struct {
		in   error
		want string
	}{
		{nil, ""},
		{errors.New(secret), errUnreachable.Error()},
		{fmt.Errorf("begin: %w", fakePgErr{"57P01", secret}), "postgres error SQLSTATE 57P01"},
		{fakePgErr{"57P0\n", secret}, errUnreachable.Error()},
		{fakePgErr{"hunter2", secret}, errUnreachable.Error()},
		{fakePgErr{"", secret}, errUnreachable.Error()},
		{fmt.Errorf("%s: %w", secret, context.DeadlineExceeded), errTimeout.Error()},
		{context.Canceled, errTimeout.Error()},
	} {
		got := redact(tc.in)
		if (got == nil) != (tc.want == "") || (got != nil && got.Error() != tc.want) {
			t.Errorf("redact(%v) = %v, want %q", tc.in, got, tc.want)
		}
		if got != nil && strings.Contains(got.Error(), "hunter2") {
			t.Errorf("redact leaks: %v", got)
		}
	}
	if got := keyReason(errors.New(secret)); strings.Contains(got.Error(), "hunter2") {
		t.Errorf("keyReason leaks: %v", got)
	}
}
