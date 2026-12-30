package keeper

import (
	"context"
	"fmt"
	"log/slog"
	"time"
)

const (
	// FollowUpTime is how long a request waits for what follows a stop it has committed: the drafts, the brokers and the
	// records of both. RequestLimits.Time and twice TellTime fit into it.
	FollowUpTime = 10 * time.Second
	// TellTime is how long a request that also deletes drafts waits for a broker to confirm a stop. A broker can be
	// connected and never answer; the background work tells it again (Config.TellBroker).
	TellTime = 2 * time.Second
)

// FollowUp runs fn, which goes on with something that is already committed, and returns what it returned. fn's context
// outlives the caller and ends after limit. What fn does may outlive that too, such as an audit entry that waits for the
// database, so FollowUp doesn't wait for fn any longer than limit: ok is then false, and fn finishes by itself. fn must
// share nothing with the caller that either writes.
func FollowUp[T any](ctx context.Context, limit time.Duration, log *slog.Logger, fn func(ctx context.Context) T) (out T, ok bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), limit)
	done := make(chan T, 1)
	go func() {
		defer cancel()
		defer close(done)
		defer func() { // no request's handler is above it to catch a panic
			if v := recover(); v != nil && log != nil {
				log.Error("the follow-up of a stopped connection panicked", "type", fmt.Sprintf("%T", v))
			}
		}()
		done <- fn(ctx)
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case out, ok = <-done:
	case <-t.C:
	}
	return out, ok
}
