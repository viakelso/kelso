package cdp

import (
	"sync"
	"sync/atomic"
)

// Fence lets what one holder of control does through to the browser until it is closed. Close returns only once nothing
// more of it can arrive: what was being sent has been sent, or its connection was cut. So whoever gets control next is
// acknowledged after Close, and never meets a late command of the one before.
type Fence struct {
	closed atomic.Bool
	mu     sync.Mutex // held for the last check and the send, one step

	cutMu sync.Mutex
	cuts  []func()
}

// Cut has a connection closed when the fence closes, which ends a send that waits for the browser. It reports false, and
// closes it at once, if the fence is closed already.
func (f *Fence) Cut(close func()) bool {
	f.cutMu.Lock()
	defer f.cutMu.Unlock()
	if f.closed.Load() {
		close()
		return false
	}
	f.cuts = append(f.cuts, close)
	return true
}

// Pass sends, unless the fence is closed. It reports whether it did.
func (f *Fence) Pass(send func() error) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed.Load() {
		return false, nil
	}
	return true, send()
}

// Close closes the fence, and returns once nothing passes any more. It doesn't wait for anything but a send that has
// begun, and cuts that one short.
func (f *Fence) Close() {
	f.cutMu.Lock()
	f.closed.Store(true)
	cuts := f.cuts
	f.cuts = nil
	f.cutMu.Unlock()
	for _, c := range cuts {
		c()
	}
	f.mu.Lock() // a send that has begun is over
	defer f.mu.Unlock()
}
