package tunnelhub

import (
	"context"
	"errors"

	"connectrpc.com/connect"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
)

// refusal is why the hub refuses a broker's sessions. The attempts of one broker overlap, and an old one can end after a
// newer one was accepted, so what they say counts in the order they began.
type refusal struct {
	reason   string          // "": not refused
	attempt  uint64          // the one refused for reason
	accepted uint64          // the newest one accepted
	logged   map[string]bool // the reasons the log has: a refused broker comes again and again
}

// attempt numbers a broker's attempt to open a session, as it begins.
func (h *Hub) attempt() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.attempts++
	return h.attempts
}

// refusalOf returns the broker's entry, with h.mu held.
func (h *Hub) refusalOf(k sessionKey) *refusal {
	r := h.refusals[k]
	if r == nil {
		r = &refusal{logged: map[string]bool{}}
		h.refusals[k] = r
	}
	return r
}

// noteRefusal keeps why the hub refused p's attempt n, unless a later one was accepted, and logs each reason once, if err is a refusal: something that stays
// until somebody changes the broker, its state here or the gateway's load. The broker is told as well, but the gateway's
// operator may not see its log.
func (h *Hub) noteRefusal(ctx context.Context, p peer, n uint64, err error) {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return
	}
	switch ce.Code() { //nolint:exhaustive // every other end is a failure, a broken protocol or a session's ordinary end
	case connect.CodeFailedPrecondition, connect.CodePermissionDenied, connect.CodeResourceExhausted:
	default:
		return
	}
	k, reason := sessionKey{p.wsp, p.brk}, ce.Message()
	h.mu.Lock()
	r := h.refusalOf(k)
	if n < r.accepted {
		h.mu.Unlock()
		return
	}
	if n >= r.attempt {
		r.reason, r.attempt = reason, n
	}
	known := r.logged[reason]
	r.logged[reason] = true
	h.mu.Unlock()
	if known {
		return
	}
	ctx, cancel := audit.Outlive(ctx) // the broker may be gone already
	defer cancel()
	var name string
	if row, err := h.brokerRow(ctx, p.wsp, p.brk); err == nil {
		name = row.Name
	}
	h.cfg.Log.WarnContext(ctx, "broker refused", "workspace", string(p.wsp), "broker", string(p.brk), "name", name, "reason", reason)
}

// accepted forgets why the broker's attempts up to ss's were refused: a later refusal is news again.
func (h *Hub) accepted(ss *session) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r := h.refusalOf(ss.key())
	if ss.attempt <= r.accepted { // not its first report, or a newer session's came first
		return
	}
	r.accepted = ss.attempt
	if r.attempt < ss.attempt {
		r.reason = ""
		clear(r.logged)
	}
}

// Refused returns why this gateway refused the broker's last session, or "" when it didn't or the broker is connected.
func (h *Hub) Refused(wsp core.WorkspaceID, brk core.BrokerID) string {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := sessionKey{wsp, brk}
	if r := h.refusals[k]; r != nil && h.sessions[k] == nil {
		return r.reason
	}
	return ""
}
