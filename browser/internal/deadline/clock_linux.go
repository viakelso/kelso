package deadline

import (
	"time"

	"golang.org/x/sys/unix"
)

// Now is the time since the machine started, including the time it slept. All its processes agree on it, those in
// containers too. time.Now doesn't count sleep, so a lease measured with it would run on after a suspend.
func Now() time.Duration { return read(unix.CLOCK_BOOTTIME) }
