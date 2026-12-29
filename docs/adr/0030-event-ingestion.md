# ADR-0030: Watch services at the broker, put events through the call pipeline, and deliver them from durable per-subscriber queues

- Status: accepted
- Date: 2026-12-06
- Deciders: owner, maintainers
- Related: [23 Events from services](../design/23-events-and-watches.md),
  [02](../design/02-architecture.md#events-from-services),
  [13 Events](../design/13-public-api-and-integrations.md#events),
  [ADR-0019](0019-public-api-rest-openapi-webhooks.md), [ADR-0031](0031-registered-app-clients.md)

## Context

The first design left monitoring (watches, copies, feeds) for after the core, with a seam in 02: webhook ingest in
the gateway, push streams at the broker, and the monitor as an ordinary API client that polls read ops with its own
token. A third-party app that shows a person's work in one place, and runs fully on kelso, needs to learn about
changes in issue trackers, code hosts, chat, mail and calendars without holding credentials and without polling
every service itself.

The seam doesn't serve that well:

- a client that polls read ops pays a grant, a policy decision and a full pipeline run per poll, even when nothing
  changed, and can't use the services' cheap change signals (conditional requests, sync tokens, long-poll, sockets);
- each app would implement cursors, backoff and deduplication again;
- webhook ingest needs a public URL, and many gateways have none: they are reachable only on a private network;
- thin events with no content ([ADR-0019](0019-public-api-rest-openapi-webhooks.md)) make every event cost a fetch.

## Decision

1. **Watches.** Apps, agents with the `events:watch` scope, and admins create watches on a connection for a watch
   kind the connector's manifest declares. Each kind reuses a read op's route, projection and field map. Policy
   evaluates that read op for the owner's chain at creation and at every policy activation; only `allow` keeps a
   watch running.
2. **The broker polls.** Watches with equal canonical arguments share a **source**, a broker-local record created by
   a `ChangeProposal` of kind `SOURCE`, bounded by the connection's ceiling, the manifest's declarative **poll spec**
   and an `exp` the gateway renews. The broker schedules polls per source (cadence within the spec's limits, shared
   rate budget with calls first, provider hints, exponential backoff with jitter), keeps the provider cursor, and
   uses long-poll and WebSocket streams where the service offers them. It runs no connector code: poll specs are
   data from the manifest it already enforces. Every poll runs verification steps 5–12 of 06 and produces a receipt.
   A source belongs to exactly one chain root: watches of different roots never share one. Stream messages are
   filtered at the broker by the sources' targets and the ceiling's target rules before anything is batched.
3. **One pipeline.** The gateway's connector code normalises batches into events with stable ids. Each event's item
   goes through the same content pipeline as a read op result, for the subscriber's principal: field maps, data rules
   and locks, OTP, auth-link and secret removal, markers, injection screening hooks and taint by provenance.
   **Taint follows the reader, not the subscription**:
   - intake records each event's taint; a session is raised only when an event is delivered to it;
   - each subscription has a reader session its deliveries raise. For agents, PATs and apps registered as
     `automated` it is their own family's session. For apps registered as `interactive` it is one reader session per
     app family that no token writes under, and it also takes the taint of the app's own op reads: neither events
     nor op reads raise the app's own user-action session;
   - an agent minted by an app gets a **child session** whose taint is the highest of its parent's, the app's floor,
     and the events and op-read items the app names in the token exchange (`kelso_taint_from`); an unknown or
     foreign reference refuses the exchange. The agent is then tainted by its own reads, as in R1;
   - `automation` is the admin's attestation: required at registration (apps without it count as `automated`),
     audited, and loosening it needs step-up. For an `interactive` app, writes under the app's own token never meet
     the taint of what that token read; the admin accepts that with the registration.

   The rejected alternative, one session per subscription inherited by every agent, makes a board app ask on nearly
   every write after its first untrusted comment, which pushes users to `permissive` mode and loses the protection.
4. **Durable per-subscriber queues, at least once.** Events are stored encrypted under the tenant key per
   subscription until acked or expired (default 3 days, at most 7), with size caps and an explicit gap event. The
   broker commits a source cursor only after the gateway acknowledges the batch, which it does only after the events
   are committed. Batches carry a persisted broker epoch and a hash, so a restarted broker never reuses a sequence
   number for a different batch. Delivery to apps: pull with long-poll and server-sent events over the public API in
   R2, with cumulative, explicit acks (an SSE reconnect resumes but doesn't ack unless the consumer opts in);
   outbound webhooks (Standard Webhooks) in R2b, from the same queue. A subscription belongs to its creating chain
   (user and app, PAT or agent), and only that chain may read or ack it.
5. **Events carry screened content.** An event contains the item as the subscriber's own read would return it.
   Subscriptions with `content: none` keep the thin form. This amends ADR-0019 for service events: its reason against
   fat events (leaking content to subscribers with weaker rights) is met by the per-subscriber pipeline and a policy
   check at delivery.
6. **Webhook ingress is designed, not built.** A verified webhook will only *poke* the matching sources to poll now;
   its body is never content. The broker keeps the verification secret and verifies requests over the raw body
   (size-capped), since HMAC schemes can't be checked from a hash. It is built once a gateway is reachable from
   services, directly or through a relay.
7. **The queue is not a store.** Copies and history beyond its TTL belong in a separate component, and so does a relay
   that brings webhooks to a private gateway.
8. **Latency caps.** Every event type has a latency class with a cap when polled: chat 30 s, comments and mail 60 s,
   other activity 300 s, documents 900 s. Idle slowdown never passes the cap; a stream source whose stream is
   missing or down is polled at its cap. The gateway admits a source only while the poll budget of its rate group
   holds at the caps of all its sources, and a source pushed past its cap by the service reports `source.degraded`.
   Streams give about a second where the service offers them.

## Consequences

- An app gets board changes and approvals from one subscription, with cursors and acks, and never sees a credential.
- Brokers gain a scheduler, per-source state and two new frames (`WatchBatch`, `WatchAck`), and must keep working
  while the gateway is down (polls pause when unacked batches reach a bound).
- The gateway now keeps service content beyond a call: queued events, encrypted, deleted at ack or expiry. 01's
  non-goal is restated: still not a sync engine, no copies beyond the queue.
- Connectors grow watch kinds and normalisers; the conformance kit grows watch tests against each fake.
- Policy and audit grow `ctx.watch`, `watch.*` and `subscription.*` entries; reconcile covers polls, empty ones
  through periodic poll summaries.
- App registration grows `automation` and `mint_taint_floor`, and the token exchange `kelso_session=child` and
  `kelso_taint_from`. An app is trusted to name the events and items it hands to an agent, and an `interactive`
  app is trusted that no model reads under its own token; both are recorded with the registration, audited, and
  narrowed by the floor.
- A watch that would break its connection's poll budget at the caps is refused rather than polled slower.

## Alternatives considered

- **Keep the seam: the monitor is a client that polls read ops.** Simple, but costly per poll, no cheap change
  signals, cursors and backoff in every app. Rejected.
- **The gateway polls through ordinary grants.** No broker change, but a grant every few seconds per source, the
  gateway's clock drives a service's quota, and streams still need the broker. Rejected.
- **Connector code at the broker.** Normalisation next to the poll would save traffic, but puts connector code in
  the broker's trust base. Rejected; the broker runs declarative specs only.
- **Webhooks first.** Lowest latency, but impossible on a private network, and a webhook body is unauthenticated
  content in practice. Kept for later, as pokes.
- **A message broker (NATS, Kafka) for the queues.** Another stateful service for self-hosters. Postgres already
  holds the outbox design; the volumes in scope fit it.
