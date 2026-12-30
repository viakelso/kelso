package keeper_test

import (
	"context"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"viakelso.com/kelso/gateway/internal/keeper"
)

// A request waits for its follow-up up to the limit and no longer, also for a part that doesn't heed its context (an audit
// entry that waits for the database). The follow-up outlives the caller, and a panic in it doesn't end the gateway.
func TestFollowUp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		caller, gone := context.WithCancel(t.Context())
		gone()
		if n, ok := keeper.FollowUp(caller, time.Minute, nil, func(ctx context.Context) int {
			time.Sleep(59 * time.Second)
			if ctx.Err() != nil {
				t.Error("it ended with the caller")
			}
			return 7
		}); n != 7 || !ok {
			t.Errorf("%d %v", n, ok)
		}
		var finished atomic.Bool
		start := time.Now()
		if _, ok := keeper.FollowUp(t.Context(), time.Minute, nil, func(ctx context.Context) int {
			<-ctx.Done()
			time.Sleep(30 * time.Second)
			finished.Store(true)
			return 7
		}); ok || time.Since(start) != time.Minute {
			t.Errorf("waited %s, %v", time.Since(start), ok)
		}
		time.Sleep(time.Minute)
		if !finished.Load() {
			t.Error("the rest was cut off")
		}
		if n, ok := keeper.FollowUp(t.Context(), time.Minute, nil, func(context.Context) int { panic("x") }); n != 0 || ok {
			t.Errorf("after a panic: %d %v", n, ok)
		}
	})
}
