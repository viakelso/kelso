//go:build linux || darwin

package deadline

import (
	"math"
	"time"

	"golang.org/x/sys/unix"
)

func read(clock int32) time.Duration {
	var ts unix.Timespec
	if err := unix.ClockGettime(clock, &ts); err != nil {
		return math.MaxInt64 // no clock: every lease is over
	}
	return time.Duration(ts.Nano())
}
