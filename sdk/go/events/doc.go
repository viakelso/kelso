// Package events consumes a kelso subscription: the durable, per-consumer queue of events from services and kelso's
// own system events (docs/design/23-events-and-watches.md, Subscriptions and delivery).
//
// A Consumer reads one subscription by long-poll (GET …/events?wait=) or by server-sent events (GET …/stream),
// hands each event to a Handler in queue order, and acknowledges what the handler processed (POST …/ack). Delivery is
// at least once: an event is acknowledged only after its handler returned nil, so a crash, a dropped stream or a
// gateway restart delivers it again, never loses it. Duplicates therefore happen and carry stable ids; Once wraps a
// Handler so that each event id is processed once, given a Store that remembers the ids it processed. Once also
// makes a partly processed long-poll page safe: a page is acknowledged whole, so when Run stops inside a page (a
// handler error, ctx ended) the events before that point are delivered again, and Once skips them.
//
// Reading has effects even without acknowledging (Options.NoAck): each read counts as a delivery, and an event
// delivered 50 times without an acknowledgement moves to the subscription's dead letters; and a subscription has one
// stream at a time, so opening one replaces any other consumer's stream (which ends with ErrReplaced). A peek that
// must not disturb the subscription's real consumer reads by long-poll and stops after a few events (Options.Max).
//
// The consumer survives a dropped connection and a gateway restart on its own: it reconnects with exponential
// backoff and full jitter, honours Retry-After, and resumes after the last event its handler processed. On an SSE
// reconnect it sends that event's cursor as Last-Event-ID with ack=on_resume, so the new stream acknowledges exactly
// what was processed; a cursor the gateway no longer accepts makes it start again at the oldest unacknowledged event.
//
// Errors that retrying can't fix end Run: the subscription is gone or not this caller's (subscription_gone,
// not_found), the token is refused (unauthenticated, insufficient_scope), another consumer took over the stream
// (ErrReplaced), or the handler returned an error. Run returns them as *kelso.Problem (or wrapped), so callers can
// branch on kelso.ProblemCode.
package events
