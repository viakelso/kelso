// Package notify tells a person that approvals wait for them (and, KindKeepFailing, KindKeepReleased, KindKeepEnded and KindKeepLeft,
// that kelso can't renew an item it keeps alive, stopped keeping one, ended one or left some at the service), through a channel the person owns (ADR-0054): their
// own Telegram bot, an ntfy topic or a Standard Webhooks endpoint. A notification carries a count, a link to the
// approvals page and, only at the opt-in "names" level, who asked and the action categories: never a preview, an
// argument, a summary, a target or any text a service supplied. It never carries a decision token; approving stays
// on the approval page with a passkey (08 Delivery).
//
// The package has three parts:
//
//   - the Notifier seam of 15 Interfaces, which the adapters here implement (Channels);
//   - the settings: one sealed destination per user and workspace (notify_settings), read and written through
//     Service.Get, Put, Prefs, Delete and Test;
//   - the dispatcher (Service.Dispatch, Run): it coalesces a burst of new pending approvals into one message, keeps a
//     minimum interval between messages, sends one reminder after the user's reminder time, and, when asked, a
//     follow-up when nothing waits any more. A per-user lease in the database keeps several gateway instances from
//     sending the same message.
package notify

import (
	"context"
	"errors"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
)

// Kind is what a notification says.
type Kind string

// Notification kinds.
const (
	KindPending  Kind = "pending"  // requests appeared that no notification covered yet
	KindReminder Kind = "reminder" // the same requests still wait after the reminder time
	KindResolved Kind = "resolved" // nothing waits any more (the follow-up; Retract)
	KindTest     Kind = "test"     // "Send a test notification"
	// KindKeepFailing: kelso can't renew an item it keeps alive (gateway/internal/keeper; drafts), and keeps trying.
	// Keep says which, by ids and a code.
	KindKeepFailing Kind = "keep_failing"
	// KindKeepReleased: kelso stopped keeping an item the service says is no longer its to keep (a draft the person
	// rescheduled to post sooner); it ends by itself at its own time. Keep says which, by ids.
	KindKeepReleased Kind = "keep_released"
	// KindKeepEnded: kelso ended an item, because the connection may not be used for it any more (40). Keep says which, by ids.
	KindKeepEnded Kind = "keep_ended"
	// KindKeepLeft: a connection ended, and kelso couldn't end the items it kept with it, so the service acts on each by
	// itself (a draft posts). Keep.Left names them, by ids, times and codes.
	KindKeepLeft Kind = "keep_left"
	// KindEnding: agents, apps or devices of the person's stop working soon (05 The clock). Count says how many and Ends when
	// the first does; who they are only at DetailNames.
	KindEnding Kind = "ending"
)

// Detail levels (ADR-0054 §3).
const (
	DetailMinimal = "minimal" // the count and the link
	DetailNames   = "names"   // plus, per request, who asked and the action categories
)

// Line is one waiting request at the "names" level: who asked (an app's or agent's registered name, cleaned by
// CleanName) and the call's action categories and service, all from kelso's own records.
type Line struct {
	Who        string   `json:"who"`
	Categories []string `json:"categories,omitempty"`
	Service    string   `json:"service,omitempty"`
	// Ends is when Who stops working (KindEnding), without a category or a service.
	Ends *time.Time `json:"ends_at,omitempty"`
}

// Notification is what a Notifier delivers: ids, a count, a link and, at the names level, Lines. It never holds
// approval content.
type Notification struct {
	Workspace core.WorkspaceID
	User      core.UserID
	Kind      Kind
	Count     int    // requests waiting for the user (0 for KindResolved and KindTest)
	More      bool   // Count is a lower bound (the scan stopped)
	Link      string // the approvals page; carries no approval id or token
	Lines     []Line // only at DetailNames, at most MaxLines
	Others    int    // at DetailNames, the waiting requests beyond Lines ("and N more")
	Time      time.Time
	Ends      *time.Time // the first end (KindEnding)
	// IdleLimit is the workspace's longest time without use, when one of these ends comes from it (KindEnding).
	IdleLimit time.Duration
	// OfWorkspace is how many of these are of agents of the workspace, which the user looks after with others (KindEnding).
	OfWorkspace int
	// ID is the same when a message is sent again because nobody knows whether it arrived; empty where that isn't known.
	ID string
	// Keep is what kelso can't renew, released, ended or left (KindKeep…): ids, times
	// and codes.
	Keep *core.KeepNotice
	// Dest is where the open adapters deliver: the user's destination, opened from its seal for this call only. A
	// Notifier with registrations of its own ignores it.
	Dest Destination
}

// DeliveryID names a delivered notification to its Notifier (a Telegram message, an ntfy message id, a webhook
// message id), for the follow-up. It is opaque and never secret.
type DeliveryID string

// Notifier delivers notifications to people (15 Interfaces). The open default is Channels (Telegram, ntfy, webhook).
type Notifier interface {
	// Channels names the destination kinds this Notifier delivers to.
	Channels() []string
	// Notify delivers n and returns its delivery id. A failure is an *Error with a code safe to show.
	Notify(ctx context.Context, n Notification) (DeliveryID, error)
	// Retract tells the user that the requests a delivered notification announced no longer wait (the follow-up):
	// it edits that message where the channel can, and sends a short one otherwise. n is of KindResolved.
	Retract(ctx context.Context, id DeliveryID, n Notification) error
}

// Error codes of a failed delivery (ADR-0054 §5). They name what happened, never a URL, a response body or a secret.
const (
	CodeUnauthorized = "unauthorized" // 401/403: the bot token or access token was refused
	CodeNotFound     = "not_found"    // 404: no such bot, chat or topic
	CodeRateLimited  = "rate_limited" // 429
	CodeRejected     = "rejected"     // another 4xx
	CodeUnavailable  = "unavailable"  // 5xx
	CodeTimeout      = "timeout"
	CodeBlocked      = "blocked"     // the address is private or forbidden (netguard)
	CodeUnreachable  = "unreachable" // DNS, TCP or TLS failed
	CodeInvalid      = "invalid"     // the destination doesn't open or is malformed
)

// Error is a failed delivery.
type Error struct {
	Code string
	err  error // the cause, for logs only; never shown
}

func (e *Error) Error() string { return "notify: delivery failed: " + e.Code }
func (e *Error) Unwrap() error { return e.err }

// CodeOf returns the code of a delivery failure, CodeUnreachable for any other error.
func CodeOf(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return CodeUnreachable
}
