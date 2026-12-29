package events

import (
	"sync"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
)

// Audit events of the workspace limit settings (core.LimitSettings): a principal or the workspace reached four fifths
// of a limit (…limit_near, logged in the transaction that crossed it, so once per crossing), or was refused at it
// (…limit_reached, logged after the refusal, at most once per LimitReachedEvery for the same principal and setting:
// a client that retries doesn't flood the log). Each entry names the principal whose create it was, a workspace
// limit's too, and a …limit_reached entry counts the refusals of that principal and setting left unaudited since its
// previous one (suppressed), so the throttle hides no refusal's number or author.
const (
	EventWatchLimitNear           = "watch.limit_near"
	EventWatchLimitReached        = "watch.limit_reached"
	EventSubscriptionLimitNear    = "subscription.limit_near"
	EventSubscriptionLimitReached = "subscription.limit_reached"
	LimitReachedEvery             = time.Hour
)

// limitExceeded is the refusal at a limit setting: limit_exceeded naming the limit (detail) and the setting with its
// value, so the caller can tell an admin what to raise.
func limitExceeded(detail, setting string, limit int) error {
	e := kelso.New(problem.LimitExceeded, detail)
	e.Setting, e.Limit = setting, limit
	return e
}

// limitHit is one limit a create ran into or came near: the setting, its value, the count it is checked against
// (before the create) and the principal whose create it is (for a workspace limit too: the count is the workspace's,
// the principal who ran into it is named all the same).
type limitHit struct {
	setting string
	limit   int
	count   int
	owner   core.OwnerKey
}

// fields is the audit entry's fields.
func (h limitHit) fields() map[string]any {
	f := map[string]any{"setting": h.setting, "limit": h.limit, "count": h.count}
	if h.owner.Root != "" {
		f["principal"], f["client"] = string(h.owner.Root), h.owner.Client
	}
	return f
}

// near reports whether a create that brings the count from h.count to h.count+1 crosses four fifths of the limit.
func (h limitHit) near() bool { return h.count+1 == core.NearLimit(h.limit) }

// limitNotes throttles the …limit_reached audit entries per workspace, setting and principal, counting the refusals
// it leaves unaudited.
type limitNotes struct {
	mu   sync.Mutex
	last map[string]limitNote
}

// limitNote is when a refusal of one key was last audited and how many refusals came since without an entry.
type limitNote struct {
	at         time.Time
	suppressed int
}

func noteKey(wsp core.WorkspaceID, h limitHit) string {
	return string(wsp) + "\x00" + h.setting + "\x00" + string(h.owner.Root) + "\x00" + h.owner.Client
}

// forget undoes what due recorded for h, so a refusal whose entry couldn't be written is audited at the next one,
// with the refusals it reported still counted.
func (n *limitNotes) forget(wsp core.WorkspaceID, h limitHit, suppressed int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.last[noteKey(wsp, h)] = limitNote{suppressed: suppressed + 1}
}

// due reports whether a refusal at h in wsp is to be audited now and, if so, records it and returns how many
// refusals of the same key went unaudited since the previous entry; otherwise it counts this one. The throttle is
// per gateway instance: N instances write at most N entries an hour for the same principal and setting.
func (n *limitNotes) due(wsp core.WorkspaceID, h limitHit, now time.Time) (bool, int) {
	key := noteKey(wsp, h)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.last == nil {
		n.last = map[string]limitNote{}
	}
	t, ok := n.last[key]
	if ok && !t.at.IsZero() && now.Sub(t.at) < LimitReachedEvery {
		t.suppressed++
		n.last[key] = t
		return false, 0
	}
	// Keep the map small: forget the keys past the window with nothing left to report. One with refusals still
	// unreported stays, so its next entry carries them (at most one per principal and setting).
	for k, v := range n.last {
		if v.suppressed == 0 && now.Sub(v.at) >= LimitReachedEvery {
			delete(n.last, k)
		}
	}
	n.last[key] = limitNote{at: now}
	return true, t.suppressed
}
