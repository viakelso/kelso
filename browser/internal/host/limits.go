package host

import (
	"errors"
	"fmt"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/browser/internal/deadline"
)

// The defaults and bounds of the limits of 38 Streams: at most so many Carry streams, each with a window unread, and a
// reserve on top for Connect. A connection's window as large as all of them together means that data nobody reads never
// holds up the renewals, a Want or an end. HTTP/2 allows no window above MaxConnection.
const (
	DefaultStreams, MinStreams, MaxStreams = 32, 1, 256
	DefaultWindow, MinWindow, MaxWindow    = 1 << 20, 64 << 10, 16 << 20
	MaxConnection                          = 1<<31 - 1
)

// CheckLimits reports an error for limits outside the bounds, zeros taken as the defaults.
func CheckLimits(l *v1.Limits) error {
	streams, window, control := int64(l.GetStreams()), int64(l.GetStreamWindow()), int64(l.GetControl())
	if streams == 0 {
		streams = DefaultStreams
	}
	if window == 0 {
		window = DefaultWindow
	}
	if control == 0 {
		control = DefaultWindow
	}
	if streams < MinStreams || streams > MaxStreams || window < MinWindow || window > MaxWindow || control < MinWindow ||
		control > MaxWindow {
		return fmt.Errorf("host: streams must be %d to %d, the windows %d to %d bytes", MinStreams, MaxStreams, MinWindow, MaxWindow)
	}
	if streams*window+control > MaxConnection {
		return errors.New("host: streams times the stream window plus the reserve is more than one HTTP/2 window can hold")
	}
	return nil
}

// checkLease reports an error for a lease of Settings outside 1 to 10 minutes. None is the default.
func checkLease(l time.Duration) error {
	if l < deadline.Min || l > deadline.Max {
		return fmt.Errorf("host: a lease must be %v to %v, not %v", deadline.Min, deadline.Max, l)
	}
	return nil
}
