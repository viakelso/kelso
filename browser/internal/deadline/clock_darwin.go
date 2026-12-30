package deadline

import (
	"time"

	"golang.org/x/sys/unix"
)

// Now is the time since the machine started, including the time it slept, which this clock counts on macOS. For
// development only: browser hosts run Linux.
func Now() time.Duration { return read(unix.CLOCK_MONOTONIC) }
