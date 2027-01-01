package streams

import "viakelso.com/kelso/pkg/brokerlocal"

// SetReconcileGate sets a function the host runs before each reconcile (nil: none), so a test can hold stored
// sources back from the runners.
func (h *Host) SetReconcileGate(f func()) {
	h.mu.Lock()
	h.reconcileGate = f
	h.mu.Unlock()
}

// Ended reports whether no stream is left, once those that were ended have cleaned up.
func (h *Host) Ended() bool {
	h.mu.Lock()
	n := len(h.runs)
	h.mu.Unlock()
	if n > 0 {
		return false
	}
	h.wg.Wait()
	return true
}

// HeldBack counts the long-poll answers the host's streams left unconfirmed for a source not taken up yet.
func (h *Host) HeldBack() int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	var n int64
	for _, r := range h.runs {
		n += r.heldBack.Load()
	}
	return n
}

// Kept counts the long-poll updates the host's streams keep for a source taken up later (replay.go).
func (h *Host) Kept() int {
	h.mu.Lock()
	runs := make([]*runner, 0, len(h.runs))
	for _, r := range h.runs {
		runs = append(runs, r)
	}
	h.mu.Unlock()
	n := 0
	for _, r := range runs {
		r.mu.Lock()
		n += len(r.recent)
		r.mu.Unlock()
	}
	return n
}

// SetListed sets what runs between the reading of the stored sources and their publication (Host.Changed).
func (h *Host) SetListed(f func()) {
	h.reading.Lock()
	defer h.reading.Unlock()
	h.listed = f
}

// Present returns a source as the host goes by it now.
func (h *Host) Present(id string) (brokerlocal.SourceRecord, bool) { return h.present(id) }
