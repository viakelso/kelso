package tunnelhub

import (
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// SetExpiryTimer lets a test make the timer that fires when a session's certificate expires.
func (c *Config) SetExpiryTimer(f func(time.Duration) *time.Timer) { c.expiryTimer = f }

// SessionOf identifies the broker's session that calls go to now, nil when it has none.
func (h *Hub) SessionOf(wsp core.WorkspaceID, brk core.BrokerID) any {
	if s := h.live(wsp, brk); s != nil {
		return s
	}
	return nil
}

// Attempts is how many attempts to open a session began.
func (h *Hub) Attempts() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.attempts
}
