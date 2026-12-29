// Package latency holds the latency classes of events and the fixed vocabulary of event types
// (docs/design/23-events-and-watches.md, Latency classes and caps, Normalisation; 13 Events).
//
// Every service event type has a latency class, and every class a cap: the longest time from a change at the
// service to the event in the subscriber's queue while the source is healthy and polled. A manifest may tighten a
// class's cap for an event type, never loosen it; a source's cap is the smallest cap of the event types its watches
// ask for. The broker's scheduler keeps every poll interval at most cap − the recent poll duration − 5 s.
//
// The same table is published as api/schemas/latency-classes.json for other implementations and the conformance
// kit; a test keeps the two equal. This package is a public contract (docs/design/36-contracts.md):
// standard library only, so the broker can import it.
package latency

import (
	"errors"
	"slices"
	"time"
)

// Class is a latency class.
type Class string

// The classes (23 Latency classes and caps).
const (
	Chat     Class = "chat"
	Comment  Class = "comment"
	Mail     Class = "mail"
	Activity Class = "activity"
	Document Class = "document"
)

// Classes lists the classes from the tightest cap to the loosest.
var Classes = []Class{Chat, Comment, Mail, Activity, Document}

var caps = map[Class]time.Duration{
	Chat:     30 * time.Second,
	Comment:  60 * time.Second,
	Mail:     60 * time.Second,
	Activity: 300 * time.Second,
	Document: 900 * time.Second,
}

// Margin is what the scheduler keeps free under a cap beyond the recent poll duration (23 Latency classes and caps).
const Margin = 5 * time.Second

// Cap returns a class's cap when polled; false for an unknown class.
func Cap(c Class) (time.Duration, bool) {
	d, ok := caps[c]
	return d, ok
}

// MaxInterval is the longest poll interval that still meets cap: cap − pollDuration − Margin, never below zero.
func MaxInterval(capDur, pollDuration time.Duration) time.Duration {
	return max(capDur-pollDuration-Margin, 0)
}

// RequestAllowance is how long admission assumes one request of a poll takes (PollRate).
const RequestAllowance = 500 * time.Millisecond

// PollRate is the requests a second one source needs when it is polled as its cap requires. The scheduler polls an
// idle source every cap − its poll's duration − Margin (MaxInterval); admission can't know the duration, so it
// assumes RequestAllowance per request: requestsPerPoll every MaxInterval(cap, requestsPerPoll × RequestAllowance),
// at least every second. Admission and the sources_at_cap lint count it (23 Cadence, budgets and backoff); counting
// requestsPerPoll ÷ cap instead let in sources whose polls then waited for budget past their caps.
func PollRate(requestsPerPoll int, capDur time.Duration) float64 {
	return float64(max(requestsPerPoll, 1)) / PollInterval(requestsPerPoll, capDur).Seconds()
}

// SourcePollRate is the requests a second a source with cadence max maxS needs: the scheduler polls an idle source
// every MaxInterval(cap, its poll's duration) but never slower than max_s (a source's cadence), so it is
// requestsPerPoll every min(PollInterval(requestsPerPoll, cap), maxS). Admission counts it: a source whose max_s is
// tighter than its cap's room polls at max_s, and a source with no max_s (0) at its cap's room (PollRate).
func SourcePollRate(requestsPerPoll int, capDur, maxS time.Duration) float64 {
	iv := PollInterval(requestsPerPoll, capDur)
	if maxS > 0 && maxS < iv {
		iv = max(maxS, time.Second)
	}
	return float64(max(requestsPerPoll, 1)) / iv.Seconds()
}

// PollInterval is the longest interval between polls that still meets capDur when a poll takes RequestAllowance per
// request: MaxInterval(capDur, requestsPerPoll × RequestAllowance), at least a second. A watch kind's cadence max_s
// stays within it (manifest lint watch_cadence_cap), and the gateway clamps a source's max_s to it, so no kind
// polls at a cadence that leaves its cap no room for the poll and Margin.
func PollInterval(requestsPerPoll int, capDur time.Duration) time.Duration {
	n := max(requestsPerPoll, 1)
	return max(MaxInterval(capDur, time.Duration(n)*RequestAllowance), time.Second)
}

// Service event types: a fixed vocabulary per subject. Connectors map service-specific changes onto it and put
// the rest in the event's "changes".
var serviceTypes = map[string]Class{
	// chat platforms and bots
	"message.created": Chat,
	"message.edited":  Chat,
	"message.reacted": Chat,
	"message.deleted": Chat,
	// a bot's own membership in a chat (added, promoted, removed): no message, nothing to answer at chat speed
	"membership.changed": Activity,
	// mail
	"mail.received": Mail,
	"mail.sent":     Mail,
	// issues and tickets
	"issue.created":   Activity,
	"issue.updated":   Activity,
	"issue.closed":    Activity,
	"issue.reopened":  Activity,
	"issue.deleted":   Activity,
	"issue.commented": Comment,
	// pull requests and merge requests (one subject for both)
	"pull.created":   Activity,
	"pull.updated":   Activity,
	"pull.closed":    Activity,
	"pull.reopened":  Activity,
	"pull.merged":    Activity,
	"pull.commented": Comment,
	// notifications of code hosts: mentions and review requests are comments, anything else activity
	"notification.mentioned":        Comment,
	"notification.review_requested": Comment,
	"notification.updated":          Activity,
	// calendars
	"calendar.event.created":   Activity,
	"calendar.event.updated":   Activity,
	"calendar.event.cancelled": Activity,
	"calendar.event.deleted":   Activity,
	// pages and databases of document tools
	"page.created":     Document,
	"page.updated":     Document,
	"page.deleted":     Document,
	"page.commented":   Comment,
	"database.updated": Document,
}

// System event types: kelso's own events (13 Events), delivered through subscriptions that name them in
// system_types. They have no latency class: they are enqueued in the transaction of the change they report.
var systemTypes = []string{
	"approval.requested", "approval.decided", "approval.expired", "approval.executed", "approval.failed",
	"approval.cancelled",
	"call.completed",
	"content.withheld",
	"connection.state.changed", "connection.granted",
	"broker.connected", "broker.disconnected", "broker.pending_approval",
	"policy.published",
	"token.revoked", "session.closed",
	"audit.checkpoint",
	"watch.paused", "watch.resumed",
	"subscription.gap",
	"change_set.proposed", "change_set.confirmed", "setup_mode.opened", "setup_mode.ended", // 30 Agent-driven setup
}

// ErrUnknownType is returned for an event type outside the vocabulary.
var ErrUnknownType = errors.New("latency: unknown event type")

// ClassOf returns the default class of a service event type.
func ClassOf(eventType string) (Class, error) {
	c, ok := serviceTypes[eventType]
	if !ok {
		return "", ErrUnknownType
	}
	return c, nil
}

// ServiceTypes returns the service event types, sorted.
func ServiceTypes() []string {
	out := make([]string, 0, len(serviceTypes))
	for t := range serviceTypes {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

// SystemTypes returns kelso's own event types, sorted.
func SystemTypes() []string {
	out := slices.Clone(systemTypes)
	slices.Sort(out)
	return out
}

// IsSystemType reports whether t is one of kelso's own event types.
func IsSystemType(t string) bool { return slices.Contains(systemTypes, t) }

// ErrLooser is returned by Effective when a manifest's cap would loosen its class's cap.
var ErrLooser = errors.New("latency: a manifest may tighten a class's cap, never loosen it")

// Effective returns the cap of an event type in a manifest: the class's cap, or the manifest's tighter capS when
// it is set (capS > 0). The class must be the type's default class or a tighter one.
func Effective(eventType string, class Class, capS uint32) (time.Duration, error) {
	def, err := ClassOf(eventType)
	if err != nil {
		return 0, err
	}
	c, ok := Cap(class)
	if !ok {
		return 0, ErrUnknownType
	}
	dc, _ := Cap(def)
	if c > dc {
		return 0, ErrLooser
	}
	if capS > 0 {
		m := time.Duration(capS) * time.Second
		if m > c {
			return 0, ErrLooser
		}
		c = m
	}
	return c, nil
}

// SourceCap is a source's cap: the smallest cap among the event types its watches ask for.
func SourceCap(caps []time.Duration) time.Duration {
	if len(caps) == 0 {
		return 0
	}
	return slices.Min(caps)
}
