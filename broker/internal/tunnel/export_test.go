package tunnel

import "time"

// SetStreamLimits shortens the streaming watchdog's limits for a test; the returned func restores them. Tests call
// it before starting a client and restore after it stopped.
func SetStreamLimits(creditIdle, window time.Duration, minRate uint64, tick time.Duration) func() {
	old := limits
	limits = streamLimits{creditIdle: creditIdle, window: window, minRate: minRate, tick: tick}
	return func() { limits = old }
}
