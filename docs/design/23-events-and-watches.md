# 23. Events from services: watches, polling at the broker, delivery to apps

> **State:** built ([ADR-0030](../adr/0030-event-ingestion.md)), except [webhook ingress](#webhook-ingress-later) and
> [outbound webhooks](#outbound-webhooks-to-apps-r2b).

An app that shows a person's work on kelso (issues, merge requests, messages, mail, calendar entries in one place, with
agents working on them) needs to **learn that something changed** in a service without calling every service every
few seconds itself. This document designs how kelso watches services for the app, and how it hands the changes over,
without the app ever holding a service credential and without the changes skipping the controls that calls get.

## Words

| Word | Meaning |
|---|---|
| **Watch** | a standing request: "tell me about changes of this kind on this connection" (`gitlab.issue.changed` on project 42), made by an app or an admin, owned by a principal |
| **Source** | what the broker actually polls: one connection, one watch kind, one canonical argument set, one chain root and app, and one use where the service has a rule about agents. Several watches that agree in all of them share one poll |
| **Poll spec** | the manifest's declarative description of how to poll a watch kind: request template, cursor, change detection, item ids, cadence limits ([09](09-connectors.md#watch-specs)) |
| **Batch** | what one poll (or one stream message) returns: raw items, the new provider cursor, and a receipt |
| **Event** | one normalised change (`issue.updated`, `message.created`), after the content pipeline, ready for subscribers |
| **Subscription** | a durable queue of events for one subscriber principal, filtered by what that principal may see |
| **Ack** | the subscriber's statement that it has processed events up to a point; only then are they deleted |
| **Latency class** | the delivery promise of an event type: `chat` 30 s, `comment` 60 s, `mail` 60 s, `activity` 300 s, `document` 900 s when polled; about a second over a working stream ([Latency](#latency-classes-and-caps)) |
| **Reader session** | the work session that a subscription's deliveries (and, for an interactive app, the app's own op reads) taint; it is not the session the app's user actions or its agents write under ([Taint](#taint-who-read-what)) |

## Goals and limits

- **Same controls as calls.** Every item an event carries went through the field maps, data rules, OTP and secret
  removal, taint by provenance and the injection-screening hooks of [10](10-content-pipeline.md), exactly as the
  result of a read op would, and every poll is a broker execution with a grant check, a fence, a leak scan and a
  receipt ([06](06-broker-protocol-and-grants.md#verification-order-at-the-broker)).
- **No credential leaves the broker.** The broker polls with the connection's credential. The gateway and the app
  never see it.
- **At-least-once to the app**, with cursors and acks. Duplicates are possible and carry stable ids; loss is not
  silent: a gap is an event.
- **Near-real-time where the API allows** (long-poll, WebSocket, streaming), polling elsewhere, and **a latency cap per
  event type** that idle sources never exceed: conversations arrive within 30–60 s even when polled.
- **Bounded cost.** Polls share the connection's rate budget with calls, and calls win.
- **Not a sync engine.** kelso keeps events only until they are acked or expire. It doesn't keep a copy of a
  service, and it doesn't answer "what did this list look like last week". Copies would be a separate component.
  [Long reads](39-long-reads.md) (proposed) ask the service for what was written since a time.

## Overview

```mermaid
flowchart LR
  subgraph Broker
    SCH[Scheduler<br/>per-source cadence, budgets,<br/>backoff, jitter] --> EX[Execute poll spec<br/>verification order 5–12,<br/>credential injected]
    ST[Streams<br/>WebSocket, long-poll] --> EX
    EX --> CUR[(Source cursor<br/>committed on ack)]
  end
  subgraph Gateway
    IN[Watch batch in] --> NORM[Connector code:<br/>normalise items into events]
    NORM --> PIPE[Content pipeline<br/>filters, taint, screening hooks]
    PIPE --> AUD[Audit: watch.batch]
    PIPE --> Q[(Per-subscription queues<br/>encrypted, TTL)]
    Q --> API[/v1/subscriptions/…/events<br/>long-poll, SSE/]
  end
  EX -- WatchBatch frames --> IN
  IN -- WatchAck --> CUR
  API --> APP[Third-party app]
  HOOK[Webhook ingress, later:<br/>verified poke → poll now] -.-> SCH
```

## Watches

A watch is created through the API (`POST /v1/watches`) by an app acting for a user, by an agent with the
`events:watch` scope, or by an admin for the workspace:

```json
{
  "connection": "con_gitlab_main",
  "kind": "gitlab.issue.changed",
  "args": { "project": 42, "labels": ["board"] },
  "events": ["issue.created", "issue.updated", "issue.closed", "issue.commented"],
  "subscription": "sub_board"
}
```

- **Kinds come from the manifest.** A connector declares its watch kinds next to its ops; each kind names the read
  op whose result shape it reuses (`gitlab.issue.changed` reuses `gitlab.issue.list@1`), so field maps, targets and
  projections are shared, and policy sees an ordinary read.
- **Policy decides at creation, and keeps deciding.** Creating a watch builds the request descriptor of that read
  op for the owner's chain, with `ctx.watch = true`, and evaluates it. Only `allow` creates the watch; `ask`,
  `ask_judge` and `deny` refuse it (`watch_not_allowed`): a standing read can't wait for an approval per poll. When
  a policy version is activated, every active watch is re-evaluated; one that no longer gets `allow` is paused with a
  `watch.paused` event to its subscribers. Each watch stores the policy version it was last evaluated under, and
  the gateway evaluates every watch whose stored version isn't the active one, so a watch created or changed while
  an activation is being applied is evaluated too. In a
  [managed workspace](37-managed-workspaces.md#policy-within-the-ceiling) a changed ceiling counts like a new policy
  version. A watch that can't be evaluated (its owner can't be rebuilt, or
  evaluation keeps failing) is paused: enforcement fails closed.
- **Ownership and visibility.** A watch belongs to its owner principal and its act chain, like a token. Revoking the
  owner's token family ([the end of its access](05-identity-and-tokens.md#the-clock) revokes it too; a family that ended alone for lack
  of a renewal doesn't count), narrowing it so it no longer carries `events:watch`,
  disabling the connection or removing the owner's membership pauses it, within one enforcement interval (15 s by
  default): these changes don't call the watch service; the gateway's per-workspace enforcement run finds them.
  So does closing the work session of an agent with a login of its own, which stops the agent for good; a session that only
  ran out pauses nothing. Once per round, bounded pages of watches check the current connection selection and member list for each distinct root and connection,
  including changes made by another gateway. Each lookup takes at most a fifth of the page’s remaining budget (at most 3 s by default), leaving time to split a failed or slow batch so that its other decisions still take effect;
  failures are reported by the round, without pausing a watch merely because a lookup failed. Losing visibility pauses the watches and releases their sources.
  Each round also asks the [live check](05-identity-and-tokens.md#the-live-check) what the access of the watch may do now.
  If that or [the policy's version](05-identity-and-tokens.md#the-policys-version) changed, the watch is evaluated again,
  and one that may no longer run pauses with the reason `policy`. When its access ends, the living one of the same owner
  that read the subscription last takes the watch over, under its own rights; one without `events:watch` doesn't count.
  Without such a one the watch is paused (`revoked`) until one reads. One that the policy had paused before is handed over
  too, and stays paused if the policy refuses the new owner as well. A handover sends no event: it is only in the audit log
  (`watch.updated` with the reason `access_ended`).
  What a pause does to the events that already wait:
  - `policy` holds them back: they stay in the queue until their normal end of life, whatever the reader itself may do, and
    come after the watch goes on, behind what is queued by then. A reader isn't stuck behind them, and an ack doesn't take them.
  - Every other pause (`revoked`, also after a close; `user`, `connection`, a stop) holds nothing back: the reader's own
    rights decide. A reader with only `events:read` gets what a watch that may run found.
  - They go when no watch of the subscription is left on their source, or without the app's consent for the connection.
  Where the subscription goes too (an app revoked or disabled, a user removed), its watches are deleted with it.
  Ending a workspace agent records revocation immediately; the queue sweep deletes its subscriptions and watches, retrying
  until they are gone. Stopping the agent never waits for that cleanup.
  Until then the source may poll and enqueue, but the queued events can only be read with a live token of the same
  owner. In team mode a watch on a personal connection can only belong to the connection's owner
  ([14](14-team-mode.md#shared-and-personal-connections)).
- **Canonical arguments.** The connector canonicalises `args` (sorted lists, normalised forms) so that equal watches
  **of the same chain root** share one source. Watches of different roots never share one, even on the same shared
  connection and target: each source's ceiling check, receipts and lifetime belong to exactly one root
  ([Source records](#source-records)). Targets are checked against the connection's partitions and the policy's
  target rules. Canonicalisation runs in the gateway, which holds no credential and can't call the
  service, so watch arguments are ids, not names (a repository id, not its name); an app resolves names first with
  a read op. The kinds' argument schemas say so.
- **Subscription.** A watch can feed only a subscription its own chain owns
  ([Who owns a subscription](#who-owns-a-subscription)); naming any other subscription is `not_found`, so ids of
  other chains can't be probed.
- **Limits.** Per workspace and per principal: watches, sources per connection (default 50, and never more than the
  connection's poll budget admits at the sources' caps, [Latency](#latency-classes-and-caps)), watches per source
  (32, which bounds the screening work per batch), event kinds per watch. Exceeding one is `limit_exceeded`, never
  silent. See [Limit settings](#limit-settings) for the watches per principal and per workspace.

### Limit settings

The counts of watches and subscriptions a principal (a chain root and the client at its top: a user, an agent, an
app such as a board) or the whole workspace may hold are workspace settings with plain defaults, not caps fixed in
code. An admin sees and changes them in the admin's workspace settings (`GET`/`POST /v1/admin/workspace-settings`,
`kelso workspace settings` and `kelso workspace set --watches-per-principal <n>`, with a step-up); 0 puts one back
to its default.

| setting | default | what it counts |
|---|---|---|
| `watches_per_principal` | 500 | watches of one principal, paused ones too |
| `watches_per_workspace` | 5 000 | watches of the workspace |
| `subscriptions_per_principal` | 20 | subscriptions of one principal, system-types-only ones too |
| `subscriptions_per_workspace` | 500 | subscriptions of the workspace |
| `pending_approvals_per_principal` | 20 | pending approvals of one requester (a chain's leaf) ([08](08-approvals.md#state-machine) rule 4) |
| `joiners_per_approval` | 16 | chains from other leaves joined to one identical pending approval |

The two approval limits are settings of the same kind, with one difference: raising either is a widening (more open
requests in front of the approvers, the reason for the default of 20), so while the two-person rule holds the raise
is held for a second owner or admin and answered with `202` and the approval (`kelso.settings.limits@1`); lowering
goes ahead at once. A request past `pending_approvals_per_principal` is `too_many_pending` with `setting` and
`limit`.

What they protect, and why the defaults are what they are. Watches share sources (one per connection, kind,
arguments, chain root and app, and [use](#source-records) where a service has a rule about agents), and the broker's polling is bounded by sources, not watches: sources per connection and
the poll budget of each rate group ([Latency](#latency-classes-and-caps)). A watch costs a row, a re-evaluation on
each policy change and screening fan-out, which watches per source bounds. So a watch count guards against a runaway
client, not a scarce session or budget: 500 fits a board with about ten connections watching mail, chat and issues
on each many times over (a cap of 50 fixed in code once refused such a board's new mail watches, so its mail came
only on its re-reads, up to 30 minutes late), and the workspace's 5 000 leaves room for ten such clients. Sources
per connection (50) stay the gateway's own: they guard the connection's poll budget, which admission enforces
anyway, and watches with distinct arguments on one connection reach that bound first. A subscription costs a row, a
data key and a queue, whose bytes queue storage bounds; its defaults are the queue's of before.

Each is visible before it bites:

- **The refusal names the setting.** `limit_exceeded` keeps its detail (`watches`, `subscriptions`) and adds
  `setting` and `limit`, the value in force; the CLI's hint names `kelso workspace set --<setting> <n>`.
- **The admin highlights it.** The settings list each limit with its value, default and use (the workspace's count,
  or the largest principal's), and the principals at four fifths of a per-principal limit or past it; the admin's
  workspace settings mark a limit near or reached. Who holds how many is a workspace admin's to see: a member, who
  may read the settings (`admin:personal_connections`), sees the limits and the workspace's counts, but the
  per-principal use of their own chain root alone.
- **The audit records it.** `watch.limit_near` and `subscription.limit_near` when a create brings a count to four
  fifths of its limit (once per crossing, in the create's transaction), `watch.limit_reached` and
  `subscription.limit_reached` when one is refused (at most once an hour for a principal and setting, so a client
  that retries doesn't flood the log), each with the setting, its value, the count and the principal whose create
  it was, for a workspace limit too. The throttle hides no refusal: a `…limit_reached` entry counts in `suppressed` the
  refusals of that principal and setting left unaudited since its previous one, and a workspace limit is throttled per
  principal, so one client's retries can't mask another running into it. A change of a setting is
  `workspace.settings_changed` with its value before and after, by an admin or owner with a step-up (no app, agent
  or delegated token).

The long-polls and SSE streams per principal stay the gateway's own: they bound connections each gateway instance
holds open, a resource of the instance, not of the workspace.

## Sources and the broker

The gateway tells the broker which sources exist; the broker polls them. Polling at the broker is the owner's
decision ([ADR-0030](../adr/0030-event-ingestion.md)): the broker already holds the credential, enforces the fence
and the rate limits, and is often the only component that can reach a service on a private network.

### Source records

A source is broker-local state like a connection record
([06](06-broker-protocol-and-grants.md#broker-local-state-and-the-trust-boundary)), created and removed by
`ChangeProposal` of a new kind `SOURCE`:

```text
source-record = {
  v: 1, id: "src_…", con: "con_…",
  kind: "gitlab.issue.changed",      ; a watch kind of the connection's manifest
  args: bstr,                        ; dCBOR of the canonical arguments
  cadence: { min_s: 30, max_s: 60 }  ; within the manifest's limits for the kind; max_s ≤ cap_s
  cap_s: 60,                         ; latency cap: no poll interval is longer, idle or not
  root: "usr_…",                     ; the one chain root, checked against the ceiling like a grant's: a person, or
                                     ; "agt_…" for an agent of the workspace; a broker also accepts "app_…", which
                                     ; nobody sends today
  exp: uint,                         ; a source lapses unless renewed (default 24 h, renewed hourly)
  ? csm: "app_…"                     ; the app whose watches it feeds; absent for the workspace's own people
  ? wag: true                        ; no AI agent or model is behind these watches; absent: they count as an agent's
}
```

- **One root per source.** The source key is (connection, kind, canonical arguments, root, app, use; the last as below). Two users, or a user
  and an admin, watching the same target of a shared connection get two sources and pay two polls from the budget.
  Sharing across roots would attribute one user's polls to another's root, keep polling for a root that is gone, or
  end another user's watch with it; a set of roots per source was rejected as more state for little budget.
- **An app has its own.** Its watch never shares a source with another app's or with the person's own programs, also for
  the same user and arguments, because a product may be allowed less than the workspace itself
  ([40](40-oauth-app-use.md#the-consumer)). The broker takes the app for a source that named none, which polls on where
  it was, and refuses any other change of it. A broker that doesn't know the field (`consumer_protocol` below 2) isn't
  given an app's new source until it is updated. One that it already has goes on. Meanwhile the people's own source
  for the same target waits too: such a broker would take the two for one and refuse it. What waits is `pending` with
  the reason `broker_outdated`, isn't counted as failing, and starts when the updated broker connects.
- **One use per source, where a service has a rule about agents.** A service may let AI agents in only by another way than its API
  ([09](09-connectors.md#a-providers-rule)), and a poll uses the API. Then a source says for what
  [use](05-identity-and-tokens.md#the-use-of-a-caller) it reads, and watches of different uses share none: the rule ends the polls of
  an agent's watch and nobody else's. The use is that of the app or device that has the watch, read again every round like its rights.
  **What isn't known counts as an agent's**: so does a watch from before kelso kept this, until its next round finds what its
  app or device was stated to be.
  - **Without such a rule in the connector's manifest the use makes no difference.** The watches share a source whatever their use, it
    counts as an agent's, and a changed statement changes only what the watch shows. So nobody pays a second place and
    second polls, or needs a newer broker, for a distinction that nothing depends on.
  - **They part as soon as the manifest has the rule, not first on its date**, in the next round of the watches. So there is time to
    make room or to update a broker.
  - When the use changes then, the source goes on where it is and nothing is missed. If it also feeds a watch of the other use, or
    there is one for the new use already, the watch moves to that or to a new one, which begins then: what changed since the last
    poll of the old one may not be reported. The log says it (`watch.updated`, `use_changed`), and `covering_since` starts anew. The
    broker takes the use that is stored for each request and each message, also in a poll or a queue that began before.
  - Without room for one more source (sources per connection, the poll budget) the watches go on sharing one. **A source that an
    agent's watch reads by always counts as an agent's**, whoever else reads by it, and the broker is told when that changes. So
    the broker ends its polls on the rule's date even if the gateway is down then. The watch without an agent says
    `no_own_source`, and each round tries again. From the date on the agents' watches on such a source are paused (`provider_rule`), so
    that the others go on by it, and a new watch that has no room is refused (`limit_exceeded`).
  - A watch that moves to another source and was the last on its old one frees that one's room in the same step, so the old one
    isn't counted. If there is still no room, as when an agent's watch has to join a source that would have to poll faster for it,
    it is paused with `no_room`. Each round tries again, and it goes on by itself once there is room. From the rule's date on an
    agent's watch is paused with `provider_rule` instead.
  - A broker with a `consumer_protocol` below 4 can't be told of the use. A watch without an agent shares an agent's source then, and
    says `broker_outdated` until the broker is updated. A source that such a broker already has goes on.
  - A watch whose source has failed for a day because of the rule is paused with `provider_rule`, not `source_failing`. Such a
    watch goes on by itself once its person, or an admin for an app, states that no agent is behind it; if it finds no room, it waits
    for that (`no_room`). Nobody can state it of an agent, so the watch of an agent, also of one of the
    [workspace](05-identity-and-tokens.md#agents-of-the-workspace), stays paused while the rule holds. An owner or admin who lets a watch of the
    workspace's agent go on does so for the agent: the watch still reads for an agent's use, though they do it in a web session.
  - If a rule goes from a manifest again, sources that were split stay so, until their watches end or are resumed.
- **The ceiling applies.** A source is accepted only if the connection's ceiling allows the kind's read op for its
  root principal (access, ops glob, root principals), so a gateway can't make the broker poll more than the local
  operator allowed. Creating a source is not a widening of where credentials go: it uses a read route the manifest
  and the ceiling already allow.
- **Renewal.** The gateway renews each live source hourly with a `SourceRenew` (the source id and a new `exp`). It
  is not signed: it travels in the mutually authenticated tunnel session, which only the gateway the broker joined
  can hold, and it can only move `exp`, clamped to 24 hours after the broker receives it. The broker persists the
  clamped `exp` before applying it, so a restarted broker keeps it. It clamps the `exp` of a proposal too, and its
  outcome (`clipped`) brings the record it stored, whose `exp` the gateway takes. The source digest leaves `exp` out
  (it hashes the record with `exp` set to 0), so renewals move no state digest and log no change. A gateway that
  disappears leaves no poller behind for longer than a day.
  Before **every renewal or proposal**, the gateway successfully checks the source root's current connection visibility. Sources of
  one root and connection may share an answer only within that pass and for at most `min(EnforceInterval, SourceLifetime / 2)`
  (15 s with the defaults). A failed pair is not asked again in that pass, regardless of its age; the next pass retries it. A failed or negative lookup sends no lease extension; removals never wait for this check. Thus after the
  last successful check polling ends at the broker within at most the source lifetime plus this freshness bound (24 h + 15 s by
  default), even while the rest of the database still works. A lookup failure leaves healthy watches active. After checks recover,
  renewal and the ordinary lapsed-source proposal path restore their sources automatically, with the same gap and batch-deduplication
  rules as any source that ran out. Lookup failures reach the source and watch round runners like their other failures.
- **No grant per poll.** A grant lives at most 60 s ([06](06-broker-protocol-and-grants.md#grant-format)), which
  doesn't fit a standing poll. The source record is the standing authority, bounded by the ceiling, the manifest's
  poll spec and its own `exp`. Each poll still runs verification steps 5–12 (connection, ceiling, manifest route,
  fence, injection, response checks) and produces a receipt.

A managing app in its own managed workspace has the live authority of [37](37-managed-workspaces.md#the-ceiling-and-the-stop),
not an ordinary-app consent entry. Its users and their helpers retain their own scopes, connection selection and
account restrictions. The gateway checks live authority before source proposals and renewals, and checks batches
and delivery again. A stop removes the source when the broker can be reached; restarting the app does not resume
a watch ended by that stop. If the broker is disconnected, its standing source may continue reading at the service
until its lease ends (at most 24 hours), but the gateway hands none of that work out under the ended authority.
Ordinary apps still require the user's consent for the connection.

### Poll specs

The broker executes **only declarative poll specs from the manifest** it already loads; it runs no connector code
([09](09-connectors.md#watch-specs)):

```yaml
watches:
  gitlab.issue.changed:
    op: gitlab.issue.list@1                    # the read op whose route and projection it reuses
    request: { method: GET, path: "/projects/{args.project}/issues",
               query: { updated_after: "{cursor.since}", order_by: updated_at, sort: asc, per_page: 100 } }
    cursor:  { kind: since, from: "/*/updated_at", overlap_s: 5 }   # newest updated_at, re-read a 5 s overlap
    item:    { id: "/id", version: "/updated_at", version_order: time }   # dedupe key, change detector, how versions compare
    pages:   { style: link-header, max: 10 }
    cadence: { min_s: 30, default_s: 60, max_s: 300 }
    events:                                                        # what the normaliser may emit, with classes
      issue.created: activity
      issue.updated: activity
      issue.closed: activity
      issue.commented: comment                                     # notes on the issue: 60 s when polled
    requests_per_poll: 1                                           # expected requests, for the budget check
    rate_group: rest
```

Cursor kinds, a fixed set the broker implements once:

| Kind | Used for | Broker state |
|---|---|---|
| `since` | `updated_after`, JQL `updated >=`, GraphQL `updatedAt > $since` | newest timestamp seen, minus an overlap |
| `token` | sync tokens and history ids (calendar `syncToken`, mail `historyId`) | the opaque token; a `410`/expired token restarts from a fresh listing and marks a gap; a new source without a start request primes (below) |
| `offset` | update offsets (bot `getUpdates`) | last update id + 1 |
| `etag` | conditional requests on a list (`If-None-Match`, `If-Modified-Since`) | the validator; `304` means no change and costs little; a new source primes (below) |
| `stream` | changes only a stream carries, which no listing can find again (Slack's edits, deletions and reactions) | none: the kind is never polled, and what the stream misses is lost, with a gap ([Near real time](#near-real-time)) |

**A new etag or token source primes; it doesn't replay the listing.** An etag listing has no time filter, and a
token listing without a token is the full listing (a calendar's events), so a new source's first poll would deliver
everything the service lists. Instead it primes: its first listing is read for the validator or the first sync
token, and nothing of it is delivered. An etag source's items go to the seen-set, so its next `200` (after the
validator changed) delivers only what changed since; a token source's next poll lists only changes. A token listing
longer than a poll's pages keeps priming until the token arrives, an etag listing until it ends. The cursor records
that the source primed (`primed`), so a service that sends no validator still delivers from the second poll on. A
token kind with a start request (`cursor.start`, mail's profile history id) never lists to prime, and a listing after
an expired token is delivered with its gap, as before. A source created just after a change doesn't report that
change (an etag or token kind has no `start_s`); the first change after the first poll is reported.

A poll that takes a new source's start without delivering anything (a priming listing, a start request's first
token, a descending since source seeding its cursor) stores its cursor and seen-set as committed at once, as an
acked batch's commit would: otherwise a restart would find the source's empty committed cursor, start it over, and
drop what changed between the first start and the restart. Only sources created since the broker records creations
(below) prime: an older source with an empty cursor may be in the middle of its first listing (a token listing
continued over polls) or have a service that sends no validator, and priming would swallow the rest of that listing
or a poll's changes, so it delivers its listing as before. An etag cursor that holds a validator and doesn't
continue a listing, without `primed`, was stored before the flag existed (by a broker that recorded a creation at a
source's first load, after its first listing was delivered): it doesn't prime either.

A `since` cursor may also say how its value is sent and where a new source starts:

- `render: absolute` (the default) sends the newest value seen less the overlap, in the value's own form (RFC 3339
  in UTC, a timestamp with a numeric offset kept in that offset, or a decimal); `render: relative_minutes` sends
  `-<N>m`, the whole minutes from that instant to the poll rounded up, for services that read absolute times in an
  account time zone the broker doesn't know (JQL dates). A relative rendering needs timestamp values and `start_s`.
  `render: unix` is for services whose since values are decimal unix seconds (chat message timestamps): values must
  be decimals, and with `start_s` the first poll sends its start (creation − `start_s`) as decimal unix seconds with
  six fraction digits.
- `start_s` makes a new source's first poll read that many seconds back from the source's creation at the broker
  instead of sending no value (a full listing within the page limit). The broker records a source's creation in the
  transaction that applies its record, on the watch scheduler's clock (its poll clock); counting from it, not from
  the poll, means a source that has delivered nothing yet (its cursor is committed only with a batch) still reads
  every change made since it was created when the broker was down in between, however long, also when it was down
  before the source's first poll or the first polls failed. A source stored before the broker recorded creations has
  none, so it starts as it did before (`start_s` before each first poll until it commits a cursor): treating it as
  having no `start_s` would make its first poll list the listing's history for every kind that had `start_s`
  already, which is worse than the gap it leaves (changes made while the broker was down across the upgrade, before
  the source's first batch, more than `start_s` before that poll). An ascending since cursor needs `{cursor.since}`
  in its request (lint `watch_cursor_since`): an unfiltered listing would list the items below the cursor again on
  every poll, and once the seen-set is pruned to the cursor they would be delivered again. A first poll that finds
  nothing keeps that start (creation − `start_s`) as its cursor value, so the next poll reads from there and not
  from its own now − `start_s`. Without `start_s`, a new ascending source's first poll lists everything the listing
  holds (up to `pages.max` pages) and delivers each item as an event: the listing's history, not changes. Every
  ascending since kind of the shipped manifests declares `start_s` (GitHub `github.issue.changed` since github
  1.4.2: 300 s), so a new watch reports only what changes after it (and in the `start_s` before it).
- A GraphQL body takes the page token as `{cursor.page}` (a whole string value, `null` on the first page), in place
  of `pages.param`: `pages.style: cursor` needs `next` and either `param` or `{cursor.page}` in the request (lint
  `watch_pages_cursor`).
- A body template (GraphQL) takes `{args.*}` and `{cursor.*}` only as whole JSON string values (filled with the typed
  value) or inside strings under keys other than `query`; a placeholder inside the GraphQL document is refused
  (lint `watch_request_body`), so arguments travel as variables.

**Since listings are ascending unless declared descending.** By default a since listing must be ascending by the
cursor's field (oldest first, as `sort: asc` above). The broker detects an undeclared descending listing (a value
lower than the one before it): one that ends within the page limit is delivered whole, but one cut off at the page
limit marks the batch `gap`, because the items past the limit are older than the new cursor and no later poll reads
them. Detection compares each page with the pages before it (a value below an earlier page's newest), and within a
page only for page-number or offset listings: a service may list each page newest first while its pages run oldest
to newest (opaque tokens toward newer items), which is still complete.

A service with no ascending time-filtered listing (notes listed newest first) declares `cursor.order: descending`
(the default is `ascending`; lint `watch_cursor_order`: since cursors only, and `from` must point into
`item.list`, `<list>/*/<field>`, so each item carries its value). Such a poll starts at the newest page every time
and reads pages until it reads a value below the **floor**, the committed value less `overlap_s` (at least 1 s; a
minute more for a relative rendering), because rows that become visible late carry a timestamp the last poll already
passed and sort below the committed value. It is **complete** when it passes the floor or the listing ends, and a
**gap** when it stops at `pages.max` (or a full batch) first, since the unread pages may hold items at or above the
floor. The gap is reported **once per cursor value**: when more pages of items sit inside the overlap than a poll
reads, the floor stays out of reach, and the polls that stop short again without moving the value and without
finding new items report no new gap until a newer item moves the cursor (a poll that finds new items under the same
value reports it again: the listing moved under the window). The cursor becomes the newest value read. Items below
the floor aren't delivered again, so the seen-set can be pruned as for ascending listings.

A new declared descending source (no committed value) doesn't replay the listing's history. With `start_s` its first
poll reads down to its start (creation − `start_s`) as its floor (a gap if `pages.max` runs out first), delivers
nothing older, and takes at least the start + `overlap_s` as its value, so the next poll's floor is the start.
Without `start_s` it reads only the newest page, delivers nothing, takes the newest value read, and puts the items
it read in the seen-set (`pollspec.Result.Items` of a poll without pages), so the next poll's overlap doesn't
deliver them.

The broker keeps, per source, the **committed** cursor and a short window of item ids and versions it delivered
since that cursor, so the overlap doesn't produce duplicates in the normal case. The window is pruned to the
committed cursor's overlap at every poll (an item older than the next request's lower bound can't come back) and is
bounded hard at 5 000 entries and 128 KiB, oldest first; it is stored with the cursor in the same transaction.
`token` and `offset` cursors are exact and keep no window. The window only suppresses items, so an eviction can only
deliver an item again (the gateway's per-event-id dedupe absorbs it), never lose one.

An item without a usable id or version at the spec's pointers, or with one over 512 bytes, doesn't fit the window: an
id alone would hide its later changes. (A spec that names no version needs none.) The broker remembers it, for every
kind of cursor, by a digest of its content (HMAC-SHA-256 with a `mac` key of the broker's own store, over the source,
a fan-out's container and the item's JSON): it is delivered once, and once more when its content changes, also after a
restart. Most connectors can make no event of such an item, so without that it would be a gap at every poll. A source
keeps at most 128 digests, stored with the cursor in the same transaction. Items beyond that are left out of the
pages, and the batch says `gap`. From then on a source leaves new ones out and says `gap` at most once an hour, until
an hour passes without a new one. A gap that is owed is stored by itself before the poll that owes it counts, without
the cursor, and cleared only when the batch that says it is acked, so it is told although the service no longer lists
the items or the broker restarts. If the store refuses it, the source keeps owing the gap in memory and tries again
before each poll; it is lost only if the broker stops before the store takes it.

An item whose time isn't one (a time or a number, as the cursor's value is) doesn't move the cursor and stays in the
window.

#### Fan-out over containers

A service with no account-wide listing (a user's direct conversations, each with its own history) declares `each`
on a since kind: each poll lists the containers with `each.request` (`each.list`, `each.id`, `each.pages`), then
runs the kind's request for up to `each.max` of them with `each.arg` set to the container id. Containers take turns
in id order; every container of a cycle is asked from one since value, the previous cycle's start less 60 s, so a
message that lands in a container between its turns is still read (the container-qualified seen-set absorbs the
overlap). The broker writes the container id into each page's `each.into` member, so the normaliser never trusts
the service for it. With n containers each is read every ceil(n / `max`) polls; `requests_per_poll` must cover
1 + `max` (lint `watch_each_budget`). The seen-set stays bounded as for any since kind (5 000 entries, 128 KiB,
oldest first), so a cycle longer than that window can only deliver an item again, never lose one.

A fault is the container's, not the source's: a container whose answer is too large, isn't a page, or is refused
with a 4xx other than 401, 403 and 429 is skipped and the batch marked `gap`, and the other containers keep their
turns. Transport errors, 401, 403, 429 and 5xx fail the poll as for any kind (backoff). A listing that isn't a
listing (Slack's `ok: false`) fails the poll; a listing cut at its page limit, or one naming an unusable id, marks
every poll `gap` while it lasts, because the containers past the cut are never read. So does a listing answer over
the response cap (the manifest's `max_response_bytes`, at most a page's 4 MiB: Mattermost's `/users/me/channels` for
an account in thousands of channels): the broker answers that one request in part instead of refusing it, its first
bytes leak-scanned like any answer, and when the listing is the array itself (`each.list: ""`) the containers those
bytes hold whole are read in their turns; a listing inside an object can't be read in part and lists none. No other
request of a poll is answered in part, and never one whose route pins the account.

**Recency first (`each.first`).** A fan-out may declare one more request a poll that lists recent items with
their containers (a search sorted newest first), as a route of its own read op (`each.first.op`, which may be
another op than the kind's; the broker checks that route and that the connection's ceiling allows that op for the
source's root, and refuses the request otherwise). A listed container with an item at or after the cycle's since
value that the seen-set doesn't hold is read in that poll, out of its turn and from the cycle's value like every
read; the turns take `max` less those reads, at least one. Reading out of turn changes neither the cycle's position
nor its value, so the turns' guarantee (every container once a cycle, nothing lost) holds whatever the recency
answer says, including none at all: a refused, failed, rate-limited or unreadable answer leaves the poll to the
turns, with no gap and no failure. A 429 also stops the recency request until its `Retry-After` has passed (a
minute without one, at most an hour; kept in the source's cursor), so a rate-limited search isn't repeated every
poll. A container read out of turn whose answer can't be delivered reports no gap: its turn reads it again. The
answer only orders reads; nothing of it is delivered. `requests_per_poll` must cover 2 + `max`. A broker that
predates `each.first` keeps to the turns. When the service limits the recency request's method apart from the
reads (Slack: `search.messages` is Tier 2, `conversations.history` Tier 3), `each.first.rate_group` names the group
it draws from: one request a poll is charged there and the rest of `requests_per_poll` to the kind's group
(`manifest.GroupRequests`). The broker reserves that request from its group's poll budget beside the poll's own
reservation; when the group has none left the poll runs without it (it never waits for it), so a search the service
would refuse isn't sent. The lint's `sources_at_cap` check and the gateway's admission weigh every kind in every
group it draws on (`manifest.GroupPollRate`), so the group's budget holds all of its users together (Slack's DM
sources beside its mention sources), and a fan-out source is refused when either group is full.

**Account-wide chat kinds.** Four optional additions serve the kinds that watch a chat account as a whole rather
than one channel:

- `each.where` (`{pointer, types}`): a fan-out reads only the listed containers whose value at the pointer is one
  of the types (Mattermost's direct and group channels, `D` and `G`, among all of the account's channels); the
  others are not the kind's, are not read, and are no gap. `each.list` may be `""` when the listing is the array.
- `each.at`: a listed container's latest activity, in the cursor's since form (Mattermost's `last_post_at`). A
  container whose value is at or after the cycle's since value and newer than every item of it the seen-set holds
  is read in this poll, out of its turn, newest first, as `each.first`'s recent containers are, at no extra request.
  So a message arrives within a poll or two however many containers the account has. Not with `each.first`.
- `item.scope`: a pointer to an item's container, for a listing across containers whose ids are unique only within
  one (a search's matches: a Slack message's ts within its channel, `/channel/id`). The seen-set qualifies ids by
  it as a fan-out qualifies by its container; it stands for the op identity's scope argument.
- A **stream match without targets**, for a kind without arguments on a stream of the connection's own (a
  Mattermost WebSocket, not a shared socket-mode socket): every message the match's filter passes goes to the
  kind's sources on that connection. The mechanisms whose streams are a connection's own are allow-listed
  (`websocket`, `long_poll`; `manifest.OwnStream`): the lint refuses a targetless match on any other, and the broker
  passes such a source nothing on one, so a shared mechanism added later fails closed until it is reviewed.

**For policy authors: account-wide watches have no channel to match.** The account-wide kinds
(`mattermost.post.dm_created`, `mattermost.post.mention_created`, `mattermost.post.account_changed`,
`slack.dm.message.created`, `slack.message.mention_created`, `slack.message.account_changed`,
`slack.message.account_reacted`) read every channel and direct conversation the account is in, including ones it
joins after the watch was created, and deliver what the kind keeps from them. Policy decides the watch once, on the
read op's input, which names no channel: Mattermost's `mattermost.account.post.list` gets `channels: direct` or
`channels: all`, Slack's DM kind `slack.dm.message.list` with only `oldest`, the mention kind
`slack.search.messages` with `mentions` (the account's own user), and the two change kinds `slack.search.messages`
with no input at all. A rule on channel ids (`channel_id`, `channel`
targets) therefore never matches these watches and doesn't narrow what they read: a policy that keeps agents out of
a channel must also deny the account-wide kinds (by op, or by `channels: all` / `direct` for Mattermost) for the
principals it applies to. The per-channel kinds (`mattermost.post.created`, `slack.message.created`, the
`…mentioned` kinds) keep their channel as a target and are constrained as before. The broker's ceiling on the read
op is the other bound: it allows or refuses the op as a whole.

**No silent loss: read everything or say gap.** A since poll either proves it read every item between the committed
cursor and the newest item it delivers, or its batch carries `gap` (the gateway emits a gap event for the source).
A poll that reaches `pages.max` advances the cursor to the newest value it read, and the next poll lists from there;
because the listing is ascending, that reads everything in between, so a burst larger than `pages.max` arrives
whole over several polls without a gap.

Within a poll, a since listing paged by position (Link-header page numbers, offsets) **pages by keyset** when its
request sends `{cursor.since}`: each next page is the filtered query again from the newest value read, never page 2
of the first query, because page numbers shift when an item on a page already read is updated during the walk (it
moves to the end, and the item behind it would be skipped). Opaque page tokens (`pages.style: cursor`) are followed
as they are. Only when a query from the newest value itself doesn't move it (more items share that value than a page
holds) does the walk follow the service's next page; such a positional page, and any since listing without
`{cursor.since}`, marks the poll `gap` when it meets an item it read before with another version, the sign that the
listing shifted. When the overlap's items alone fill the page limit, the next poll asks again from the newest value
itself (tight); only if more items share one value than a poll's pages hold does a poll resume at the page position
the previous poll saved, and such a poll is marked `gap`, because the listing may have shifted between the two
polls.

The since filter is assumed **inclusive** (items at or after the value sent). A service whose filter is exclusive
("updated after") declares `cursor.exclusive: true` (lint `watch_cursor_exclusive`: since cursors only); the tight
re-poll and the keyset pages then step back one second instead of sending the value itself, so the items at that
value aren't skipped, and the seen-set absorbs the re-read.

A since value more than 10 minutes past the poll's time (a service clock or a bug) never moves the cursor: a
timestamp, or a decimal of unix seconds when the cursor renders `unix`. An undeclared descending listing cut off at
the page limit, and a declared descending poll that stops at `pages.max` before it passes the committed value less
the overlap, are marked `gap` (above). Connectors therefore need no private time windows of their own.

**An offset poll confirms.** Services with update offsets delete everything below the offset a poll sends, so the
broker never polls past an unacked batch of an offset source: it polls from the committed offset, holds at most one
unacked batch, and polls again only after its ack. A crash before the ack re-reads the same updates under the new
epoch; nothing is confirmed at the service before the gateway has it.

### Latency classes and caps

Every event type has a **latency class**, and every class a cap: the longest time from a change at the service to
the event in the subscriber's queue while the source is healthy.

| Class | Event types | Cap when polled | Over a working stream |
|---|---|---|---|
| `chat` | `message.created`, `message.edited`, `message.deleted`, `message.reacted` | 30 s | about 1 s |
| `comment` | `*.commented`, note and comment creation, mentions and review requests in notifications | 60 s | about 1 s |
| `mail` | `mail.received`, `mail.sent` | 60 s | — (push needs webhook ingress) |
| `activity` | `*.created`, `*.updated`, `*.closed`, `*.reopened`, `*.deleted` of issues, merge requests, pulls, calendar entries; a bot's `membership.changed` | 300 s | about 1 s |
| `document` | page and database changes | 900 s | — |

- A manifest may **tighten** a class's cap for an event type, never loosen it. A source's cap is the smallest cap of
  the event types its watches ask for, so a board that wants `issue.commented` gets the 60 s cap on that source, and
  one that wants only `issue.closed` lets it poll every 300 s.
- **An owner may accept a looser latency** on a watch (`max_latency_s`, from the events' cap up to 900 s; 0 or
  absent: the events' caps). The watch's cap is then that value, so its source polls at the looser cap: its `max_s`
  follows the cap's room (`latency.PollInterval`) past the kind's `max_s`, and it takes less of the poll budget.
  That is how a watch fits a budget that is used up (`fit_cap_s` below), and it suits a kind whose stream carries
  the events and whose poll is mostly the backstop. Brokers accept a source cap looser than its kind's event caps
  (up to the record's 900 s), never a tighter one. A stored `max_latency_s` that the events' cap has since reached
  (other events in an update that doesn't name it, or a manifest that loosened a cap) gives way to the events' cap:
  it is dropped, not an error, so neither the update nor a policy re-evaluation fails the watch over it.
- The cap includes the poll interval, the poll's own time and the gateway's intake, so the scheduler keeps the
  interval at most `cap_s` − the source's recent poll duration − 5 s. The interval, `min_s` and `max_s`
  count from the start of one poll to the start of the next, so one slow poll doesn't make the next one late. Where a
  slow poll leaves less than `min_s` under the cap, `min_s` holds and the source reports that it is late.

### Cadence, budgets and backoff

- **Per-source cadence** between the spec's `min_s` and the source's `max_s` (never above the longest interval that
  still meets its cap: the cap less the poll, taken as 0.5 s a request, and the 5 s margin, `latency.PollInterval`),
  set by the gateway from the watches on it (the tightest wins, never below `min_s`). The manifest lint holds every
  kind's `max_s` within that interval for its loosest cap and its `min_s` within it for its tightest
  (`watch_cadence_cap`), so no kind's idle polls can deliver past its cap. Sources that returned nothing slow down
  step by step to `max_s` and speed up again after a change. **Idle slowdown stops at the cap**: the first message
  after a quiet hour arrives within the same 30 or 60 s as during a busy one.
- **One budget per connection, or per app.** Polls draw from the same rate groups as calls
  ([09](09-connectors.md#manifest), `rate_groups`), with a share reserved for calls (default: polls may use at most
  50 % of a group). The poll share of a connection's group is a bucket that holds one poll of each source drawing
  from it, so a large poll (a fan-out of 6 requests) is not cut down to a small one's size by the channel watches
  beside it. A call never waits behind a poll. Each op names its group (`rate_group`; a route may override it, raw
  requests that match no op route and raw GraphQL draw from the raw tier's group, and a manifest with a single group
  binds everything to it), and the broker keeps one bucket per (connection, rate group) at the group's rate, holding
  the group's burst (`burst`, the burst the service allows; by default 10 s of the rate): every request of a call
  takes one request, or its `rate_cost` where the service weighs them (refused with `rate_limited` and the wait when the bucket is empty, as the ceiling's rate
  refuses), and a poll takes the requests it expects only while what is left keeps the calls' reserve, (1 − poll
  share) of the bucket, so calls and polls together stay within the group's rate. Requests a poll used beyond its
  expectation are charged to the group only down to the calls' reserve (and in full to the poll share), so they
  never take it. Polls keep a floor: a poll that would miss its source's cap waiting for the calls' reserve claims
  its requests, and calls are refused (with the wait) below that claim until it runs, at most `requests_per_poll` ÷
  rate. So a connection's calls can't push its admitted watches past their caps; the price is that, while calls use
  the group's whole rate, a call may wait that long behind a poll at its cap. A request of an approved run is held
  for its token rather than refused ([06 Held requests](06-broker-protocol-and-grants.md#held-requests)): it takes
  the token when it arrives, ahead of its time, so the calls and polls after it wait behind it, and it keeps an
  urgent poll's claim. Admission is unchanged: a held request is a call, drawn from the calls' reserve.
- **Connections that share a service's limit share one budget.** The manifest says who does (`rate_share`): Slack counts
  an app's requests in each workspace, GitHub a user's, whatever token they carry
  ([Rate limits for the REST API](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)).
  The broker knows the account from its check of the credential. It knows the app from the service's answer to the
  sign-in, or for a pasted token from the connection's stream (Slack's socket hello,
  [Near real time](#near-real-time)); it asks the service nothing for it. From then on the polls of these connections
  also draw on one bucket per rate group together (`ShareBudget`, `ceiling.Groups.Share`). **Calls are counted there, but
  never refused for it:** a call goes by the budget of its own connection alone, so nobody's calls wait because another
  connection is busy. The polls give way instead, up to their caps: what a poll at its cap waits for, the calls of others
  don't use up. So calls and polls together can come to more than the service allows, and then the service itself refuses.
  A connection whose app isn't known shares no polls. When the service answers with a rate limit, only the connection that
  got the answer waits for it. What the connection's own buckets had spent is carried into the shared ones when it joins, so
  start-up isn't reserved twice: a new shared bucket starts full (one poll of every source on it) less that shortfall, an
  existing one is charged it. A connection that leaves the app goes by its own budget alone. The app that a stream named is
  that of the stream's token: it holds when only the token for the calls is replaced, and with a new stream token the
  connection has left the app until the new stream names one. If the two tokens are of different apps, the calls are counted
  in the budget of the stream's app, so the polls and background work of that app's other connections may run later. The broker tells the gateway (`BudgetShare`,
  [Batches over the tunnel](#batches-over-the-tunnel)) with an opaque key, so the gateway admits and reports against
  the same budget.
- **Admission, so caps hold.** A rate group declares its rate and the assumption behind it (the service's documented
  limit for the app type a self-hoster registers). The gateway admits a new source only while
  Σ (`requests_per_poll` ÷ min(`cap_s` − 5 − 0.5 × `requests_per_poll`, `max_s`)) over the group's sources stays
  within the poll share of the group's rate (`latency.SourcePollRate`: the broker polls an idle source every cap
  less the 5 s margin and less its poll's duration, which admission takes as 0.5 s a request, and never slower
  than its `max_s`, so that is the rate it needs). The sum runs over the sources of every connection that shares
  the connection's budget (the broker's last `BudgetShare`; under an advisory lock on the share, so two
  connections' admissions don't both take the last room). Otherwise the watch is refused with `limit_exceeded`
  (`poll_budget`, or `poll_budget_shared` when several connections share the budget), so the cap is never met by
  silently polling slower. The refusal carries `fit_cap_s`, the tightest cap at which the source would fit (none
  when no cap up to 900 s does): the owner can create the watch with that `max_latency_s`, or remove watches. (Until
  slack 1.9.0 admission counted `requests_per_poll` ÷ `cap_s`, which let in about 20 % more than the share serves:
  a full connection's polls then waited for budget past their caps, defect slack-dm-poll-budget. Until slack
  1.11.0 it counted the cap's room, not `max_s`, and each connection alone, while the broker polled the app's
  connections from one budget: a second connection's sources then waited past their caps.) Each manifest states
  how many sources fit at the caps (`sources_at_cap`, counted the same way), and the conformance kit checks the
  arithmetic.
- **Provider hints win.** `Retry-After`, `X-RateLimit-*`, `X-Poll-Interval` and similar headers named in the
  manifest set the next poll time. `429` and `5xx` back off exponentially with full jitter, up to `max_s` × 4;
  `401`/`403` pause the source and report `source.failing`, as a connection status change (`SourceStatus`,
  [Batches over the tunnel](#batches-over-the-tunnel)). When a hint or a backoff pushes a source past its cap, the
  source reports `source.degraded` (a connection status change with the expected latency) until it is back within
  its cap: a missed cap is visible, never silent. The exception is the service's own poll interval
  (`X-Poll-Interval` and the manifest's other seconds hints): the source follows it and stays `ok`, since the
  service won't answer sooner and nothing kelso can do would lower the latency.
- **Polls take from the ceiling, too.** Every poll request also takes a token and a concurrency slot from the
  connection ceiling's limiter (the one calls use, without waiting), so calls and polls together never exceed the
  ceiling's rate, its concurrency or the broker's in-flight cap; a refused poll backs off with reason `poll_budget`.
- **A starved source says so, and only then.** When the poll budget can't serve a source before it would miss its cap
  (more sources than the share holds, a burst of calls), it reports `source.degraded` with reason `poll_budget` (or
  `poll_budget_shared` when its connection shares a budget) and the latency it will meet. The measure is the
  cap itself: the wait since the last poll plus the poll's own time. A poll that waits past `max_s` or into the 5 s
  margin still delivers within the cap, and the source stays `ok`; so does one whose working stream delivers while its
  reconcile poll waits. The source is `ok` again after three polls in a row on time: sources of a full budget take
  turns at being late, and a state that ended with the first poll on time would change every minute. A poll that can't
  start for another reason (another poll holds the connection or the limit on parallel polls, batches wait for their
  acks), or doesn't end, makes the source `source.degraded` with reason `poll_late` when the cap passes, not when the
  poll runs at last; the same three polls end it. Until then the source is polled at its `min_s`, so that a source with a
  loose cap isn't degraded for three of its longest intervals after one late poll; such an early poll runs only when the
  poll budget is full, so it leaves every other source its part of the budget, and never before the time a service asked
  for. A source that is late again within ten of its caps after it was `ok` recovers at its own interval, so one that is
  held up again and again doesn't change its state every few minutes. A source with reason `poll_budget` keeps its
  interval: more polls would only make it later. The wait counts from the start of the session at the earliest: no poll
  runs without one, and a broker that was off is offline, not slow. The broker keeps a source's state and its count of
  polls on time with the source, so after a restart it announces what it last knew, not `ok`. Owners see the sharing: a watch and its connection's health report carry
  `budget_shared_connections` (how many connections share the budget), and sources slowed by a shared budget raise
  the health issue `watch_budget_shared` (a warning: it lasts until watches change; fix `loosen_watches`).
- **Jitter.** Every next-poll time gets ±10 % jitter so sources of one connection don't fire together.
- **Fairness.** The scheduler round-robins over sources per connection, so one busy board can't starve another.

### Near real time

Where the service offers it, the source uses it instead of a fixed cadence:

| Mechanism | How the broker uses it | Examples of where it applies |
|---|---|---|
| Long-poll | the request itself waits (`timeout` up to the spec's limit); the next starts when it returns | bot update APIs |
| WebSocket or socket mode | the broker holds the stream ([06](06-broker-protocol-and-grants.md#messages), `StreamControl`), filters its messages by target, turns them into batches, and reconnects with backoff; a periodic poll (`reconcile_s`) catches what a broken stream missed | chat platforms with WebSocket or socket-mode APIs |
| Conditional poll | cheap `304`s allow a short cadence (`min_s` 15–30 s) | code hosts' event lists |
| Webhook poke (later) | a verified webhook only schedules an immediate poll of the matching sources; its body is never trusted as content ([Webhook ingress](#webhook-ingress-later)) | any service with webhooks, once the gateway is reachable |

Streams need an app-level credential at some services. The manifest declares it as a separate credential slot
(`slot: stream`), so the ceiling and the fence treat it like any other slot.

- **Polling while the stream is missing or down.** A stream source whose `stream` slot is empty, or whose stream is
  down, is polled **at its cap** (30 s for chat) until the stream is up again; only a working stream lets the
  reconcile poll relax to `reconcile_s`. Connection setup and the web admin say it plainly: "real time needs the
  stream credential; without it, messages arrive within 30 s", with the latency the source currently meets.
- **Streams are filtered at the broker.** A WebSocket or socket-mode stream yields everything its credential sees
  (every channel the app is in), not only what a watch asked for. The stream spec declares where a message's target
  is (JSON pointers to the channel, team or chat). The broker passes a message on only if its target matches the
  canonical arguments of a source on that stream **and** the connection ceiling's target rules; everything else is
  dropped at the broker and only counted in the source's poll summary. No content for an unwatched or out-of-ceiling
  target leaves the broker.
- **A new target on a long-poll stream.** A long-poll stream confirms what it read (Telegram's `offset`), so an update
  dropped there is gone from the service for good. A watch's source reaches the broker a moment after the watch is
  created (the gateway proposes it, the broker stores it, the stream takes it up), and a message sent in that moment is
  not delivered to it. A poll source's first poll reads `start_s` back and finds such a change; a stream source can't,
  so the stream keeps it: every update it confirmed is kept in the broker's memory, with the sources it was delivered to
  (a later source may match an update another source already got: an account-wide kind beside a per-chat one, or a
  second watch of a chat), for 60 s (`ReplayWindow`, at most 1000 updates and 4 MiB, oldest dropped first; dropped when
  its window ends even on a quiet bot, its bytes zeroed), leak-scanned as a page carries it, and every source the stream
  takes up within that window gets the kept updates that match it (its target, its kind's own filter and the ceiling, as
  a live update) and it didn't get, once, as its first batch, before any live batch of it (the replay is registered in
  the same step that adds the source). Several watchers of one chat each get it. Nothing kept leaves the broker unless
  such a source matches it. The replay's receipt names the new source and is timed when the stream took it up, though
  the updates were read up to 60 s before (before the source existed), and names the account of the newest of them. When
  an update matches a stored source it hasn't taken up yet (stored while the request was held), the stream also confirms
  nothing of that answer, waits for its sources to change and reads the answer again, for at most 10 s
  (`PendingWindow`), so the update arrives in order with the source's live ones; after that the answer is confirmed and
  the update kept for the source, so a source that never comes up can't hold the bot's other chats. A kept update
  dropped before a stored source it matched got it makes that source's first batch report a gap: the loss is not silent.
- **The socket's address is checked.** A connect call returns the URL to dial. Its scheme must be `wss`, and its
  `https` form without the query must lie inside the stream slot's fence and not be the connect call's own URL;
  otherwise nothing is dialed and the sources fail with `stream_url_outside_fence`. The query is a single-use ticket:
  neither it nor the URL is logged, audited or put in a receipt, an error or a metric label.
- **A gap after an outage.** A stream without a resume point (Slack's) loses what was pushed while it was down. The
  first batch of each of its sources after the stream was missing, down or reconnected reports a gap even when the
  reconcile poll ran, because some events (Slack's thread replies) come only over the stream. So does the first batch
  of a source that joins such a stream while it is up (a new watch, or a lapsed source proposed again): what was
  pushed before it joined didn't reach it.
- **One consumer per bot.** A long-poll stream (Telegram's `getUpdates`) is held once per account and broker, never
  once per source. A second connection of the same bot fails with `stream_account_in_use`. While the stream is open
  the broker refuses, before sending, every call on the stream's route for that bot (`conflict`). A `409` from the
  service means another program uses the token: the sources fail with `bot_token_in_use` and are retried with
  backoff. All sources of one connection's long-poll kinds go to the same single broker of a group, or two brokers
  would end each other's polls.
- **The offset is the resume point.** It is stored only after every source's batch of an answer is committed. One older
  than 24 hours, how long Telegram keeps updates, gives every source of the stream a gap. The gap owed to a source whose
  event was dropped for want of a consent ([40](40-oauth-app-use.md)) is stored with it, until the gateway has the batch
  that reports it.
- **Sources don't block each other.** Each source of a socket has its own queue of 64 messages. A message that finds
  its source's queue full is dropped and the source's next batch reports a gap.
- **Reasons** a source reports (`SourceStatus.reason`): `retry_after`, `backoff`, `poll_budget`, `poll_budget_shared`,
  `poll_late`, `unauthorized`, `forbidden`, `ceiling_denied`, `stream_url_outside_fence`, `stream_account_in_use`,
  `bot_token_in_use`, `stream_unavailable` (a kind read only by a stream whose stream can't run, for example because
  its credential slot is empty), `stream_shared` and `stream_down` (below), `use_not_permitted` (the watch's
  consumer may not use the connection, [40](40-oauth-app-use.md#where-it-is-decided)) and `provider_rule` (the service lets AI
  agents in only by its MCP server, [09](09-connectors.md#a-providers-rule)).
- **Kinds only a stream carries** (cursor `stream`; lint `watch_cursor_stream`). Slack has no listing of what changed:
  `conversations.history` shows an edited message at its old `ts` and leaves a deleted one out. So
  `slack.message.changed`, `slack.message.reacted` and their account-wide forms are never polled, take no poll budget,
  and lose what the socket doesn't bring. What kelso can know of the loss shows:
  - every connect and reconnect of the stream gives each source a gap, and so does joining a stream already up;
  - a connection without the stream credential is failing with `stream_unavailable`: the watch exists, nothing arrives;
  - while the stream can't connect the source is degraded with `stream_down`, where a polled kind says `backoff` or
    `retry_after`: its events are lost, not late;
  - a change for the source's targets that Slack named another connection of the same app for gives the source a gap
    and makes it degraded with `stream_shared` until the socket next connects. Slack goes on naming that connection, so
    the watch belongs on the connection named (for a channel the bot is in, usually the bot). An account-wide source, or
    one that names a direct conversation, learns this way that some change was made for another connection of the app:
    once per socket session, and nothing of what or where.

  The broker can't see an app that doesn't subscribe to the events at Slack: the source is `ok` and nothing arrives. Nor
  can it see Slack holding events back past an app's 30,000 an hour in a workspace.
- **Inside the broker** the scheduler (polls) and the stream host share one batch emitter: it assigns the epoch and
  `seq`, bounds unacked batches per source, and commits the cursor on ack, so both paths have the same guarantees.

### Real-time direct messages for a Slack user

Recency first since slack 1.9.0, real time over socket mode since slack 1.10.0 (below).

**Problem.** `slack.dm.message.created` had no stream. Its fan-out poll reads a few direct conversations a poll at
the 30 s cap (the history rate group allows no more beside channel watches), so with 50 direct conversations each
was read about every 5 minutes. For conversations that is too slow.

**Recency first (1.9.0).** Each poll of the DM kind also searches the account's direct messages to it
(`search.messages`, `to:me`, newest first; a route of `slack.search.messages`, `each.first` above) and reads the
conversations with an undelivered message newer than the cycle's since value first, up to 3 a poll beside at least
one turn (`each.max` 4, `requests_per_poll` 6: the listing, the search and 4 reads every 22 s, 0.27 of the history
group's poll budget). A DM someone sends arrives within a poll or two (30–60 s) once Slack's search index has it,
however many direct conversations the account has. The turns still read every conversation (every ceil(n / 4)
polls at best) and catch what search misses: messages the owner sent (not `to:me`), a lagging index, a search the
ceiling doesn't allow (the connection's ceiling must allow `slack.search.messages` for the watch's root) or that
Slack refuses or rate-limits (Tier 2, about 20 a minute; one a poll per DM source). On a sign-in without `search:read` the broker
doesn't send it.

**What Slack offers** (its Events API and Socket Mode documentation, as of 2026-12):

- An app can subscribe to events **on behalf of users**: `message.im` and `message.mpim` reach the app for what an
  installing user can see, given the user scopes `im:history` and `mpim:history` (which `oauth_user_read` and
  `oauth_user` already ask for). The subscription is part of the Slack app's settings ("Subscribe to events on
  behalf of users"), which the self-hoster sets once.
- Socket Mode payloads are identical to Events API payloads; nothing restricts user events to HTTP request URLs.
- An event is delivered **once per app**, to one of its open sockets, whatever number of installations can see it.
  Its `authorizations` names **one** installation it is visible to (`team_id`, `user_id`, `is_bot`); listing the
  others takes `apps.event.authorizations.list` with the app-level token.

**Real time (1.10.0).**

1. **One socket per Slack app, shared.** The first connection whose stream slot opens a socket for an app holds it
   (`registry.joinApp`, keyed by the hello's `connection_info.app_id`). A later connection whose own app-level
   token's hello names the same app closes its socket and attaches to the holder's; before 1.10.0 it was refused
   (`stream_app_in_use`, no longer reported). Attaching needs the connection's own app-level token of that app, so
   it gains nothing its stream credential doesn't already reach: Slack would deliver the app's events to a socket
   it opened itself. A connection whose token names another app keeps its own socket and shares nothing. The
   host checks each socket session's stream credential at every rescan (and on every change): when the slot holds
   another credential, or none, the session ends, an attached runner detaches from the holder's socket, and its
   next session's hello validates the new token (another app's opens a socket of its own). While a newer runner of
   the holder's connection takes the socket over, what the older one's socket still reads reaches the attached
   runners too (`registry.peers` matches the holder by connection).
2. **Every connection on the socket matches with its own sources, by account.** The holder offers each envelope to
   the sources of every connection on the socket (`deliver`): each is matched by its own kind's stream match, its
   own connection's ceiling (read per envelope, so a narrowed ceiling or a disabled connection stops at the next
   one), and receipted for its own source and account; every copy is leak-scanned for the session's secrets and
   every connection's on the socket as stored now. A shared socket carries every installation's events, so every
   kind on a socket-mode stream has a stream match with an `account` (lint `watch_stream_match`; the broker gives
   a source without one nothing): an envelope reaches a connection's sources only when its first authorization
   names the connection's pinned account. The channel kind (`slack.message.created`) matches the authorization's
   account, its team and the channel, and `channel_type` `channel` or `group`: a direct conversation's events are
   never a channel source's, whatever id the source names, and its `Normalize` checks the account and the
   channel type again. A channel message Slack named another connection's account for doesn't reach a source on
   that channel over the stream: the source reports a gap once and is polled at its cadence (not `reconcile_s`)
   until the socket next drops, so its poll brings the message within the chat cap; thread replies come only over
   the stream and may be lost to it (the gap says so).
3. **The DM kind matches by account.** `slack.dm.message.created` gets `stream: slack.socket_mode` with a stream
   match of its own (`manifest.WatchStreamMatch`): `account: /payload/authorizations/0` (read with the manifest's
   account id pointers, `/team_id` and `/user_id`, as the identity probe reads `auth.test`) must be the source's
   connection's pinned account, `targets` its team, and `where` `channel_type` `im` or `mpim`. An account-wide
   source thus gets only what Slack names its own account for, never another user's direct messages from the
   shared socket. The canonical arguments don't change (`{team}`), so existing watches get real time too.
   `Normalize` checks the account and the conversation again and gives a streamed message the subject id and
   version the poll gives it, so the copy the backstop reads again is the same event (one id, one queue entry).
   Thread replies in direct conversations arrive over the stream only. Screening, taint, audit and the queue treat
   a streamed DM like any other event: it goes through the same intake.
4. **The poll stays the backstop at its cadence** (`keep_cadence`): the broker can't see whether the Slack app
   subscribes to user events, so a working socket proves nothing about DMs, and a DM source is never told the
   stream is up (it is never relaxed to `reconcile_s`). Without the subscription, or while the socket is down,
   messages arrive as they did with recency first; the source still reports the stream's gap at every
   (re)connect, as every source on a socket without a resume point does. Admission is unchanged: a streamed
   source is budgeted at its cap, against the app's one budget (every connection of the app on the broker draws
   on it). Since the poll is mostly the backstop with the subscription on, a DM watch is a natural place to accept
   a looser latency (`max_latency_s`) when the shared budget is used up.
5. **Handover.** When the holder's session ends (its connection disabled, its last source gone, the socket dropped),
   the attached runners are told, connect again after one to two seconds (jittered), and the first whose hello comes
   back holds the next socket; every source on it reports a gap. A connection that stays attached sends no
   `apps.connections.open` of its own.
6. **Setup.** Socket Mode on, `message.im` and `message.mpim` under events on behalf of users, and the app's
   app-level token (`connections:write`) in the user connection's stream slot (setup.yaml, the user variants).

**Not built: listing every authorization.** Slack names one installation per event, so in a group DM of two
connected users only the one Slack names gets the message over the stream; the other's poll delivers it within 30–60
s. The same holds for a channel several connections of one app watch (a bot and a user's sign-in): only the named
one gets it over the stream, the others by their polls at the cap. `apps.event.authorizations.list` would route it
to both, but it is a new URL in the stream slot's fence, a widening that needs a new manifest major
([06](06-broker-protocol-and-grants.md#manifest-versions)); it waits for slack major 2.

**Tests** (on the Slack fake, which delivers each envelope once per app to its oldest socket and names one
installation: `SetUserEvents`, `SetNamedFirst`): `TestSlackAppSharedSocket`, `TestSlackDMStreamed`,
`TestSlackDMRoutedByAuthorization` (the user's, the peer's, a channel's and nobody's message, a group DM named for
either user and polled for the other, receipts), `TestSlackDMNarrowedCeiling`, `TestSlackSocketHandover`,
`TestSlackOtherAppOwnSocket`, `TestSlackChannelKindByAuthorization` (a peer's channel source on the user's DM id or
a group DM gets nothing; a channel message named for the bot reaches the user's source by its poll),
`TestSlackAttachedCredentialChanged`, `TestSlackPeerSecretsRedactedInEveryCopy` (broker/internal/streams);
`TestNormalizeDMStreamed`, `TestNormalizeEnvelopes` (connectors/slack);
`TestSlackDMStreamedAndPolledAreOneEvent` (gateway/internal/events).

### Covering

A watch shows `covering_since`: from that time on, each change of its kind reaches it as an event, or shows as a gap
(`subscription.gap`). A client that also wants what was written before joins a read of the past to the watch there
([39](39-long-reads.md#from-reading-to-watching)). It is the gateway's clock, read when the news arrives, so it is never
earlier than the poll or the stream behind it.

| Kind | Covers from |
|---|---|
| polled, with or without a stream | the end of its first poll that worked. Where the first listing is only read for where to start (cursors `etag` and `token`), the end of the whole listing |
| read by a stream only (cursor `stream`, or a long poll) | the stream is up and has taken the source on. For a long poll: once the service has answered it |

- **A gap moves it** to when the gap's batch was accepted. A source that reports a gap with every poll moves it with
  every poll.
- **It ends** when the source lapses or another broker takes it over, and for a kind read by a stream only while the
  stream is down, fails or doesn't bring the source everything (`stream_shared`). A polled kind keeps it: its polls go
  on, and after a restart of the broker they go on from the stored cursor.
- **Only the broker that has the source can say it.** A report is checked and stored with the source's row locked, so one
  of the broker before that arrives late changes nothing.
- **A watch that joins a source** others had before it, is resumed, or gets other events or another subscription covers
  from then on at the earliest. That time is set after the watch's own commit, because a batch taken in before the
  commit passes the watch by. If that step is lost, the next round sets it.
- **Absent** means not yet: the watch is paused, the above has not happened, or the broker is older than the field. A
  client then waits, or reads again later. It never means that nothing is missing.
- **Not in it** is what the broker can't see: polls that fail for longer than the service keeps its history, where the
  service doesn't say so. Replies in a Slack thread reach `slack.message.created` only over the stream, and each connect
  of the stream is a gap.

### Batches over the tunnel

The exact limits, how a large batch is cut into chunks, and how streamed pages are receipted are in
[36](36-contracts.md#watch-batches-on-the-wire).

New tunnel frames, additive to [06](06-broker-protocol-and-grants.md#messages):

```proto
message WatchBatch {           // BrokerFrame 10
  string source_id = 1;
  uint64 seq = 2;              // per source and epoch, increasing; never reused within an epoch
  bytes cursor_after = 3;      // opaque to the gateway; the broker's proposed next cursor
  repeated bytes pages = 4;    // response bodies after the leak scan, target filter and size caps
  bool gap = 5;                // the broker knows it missed changes (expired token, overflow)
  bytes receipt = 6;           // COSE_Sign1(receipt) with op = the kind's read op, con, src
  uint64 epoch = 7;            // persisted, incremented at every broker start
  bytes batch_hash = 8;        // SHA-256 over cursor_after, pages and gap
}
message PollSummary {          // BrokerFrame 11: polls that produced no batch
  string source_id = 1;
  uint64 first_receipt = 2;    // receipt log positions covered, inclusive
  uint64 last_receipt = 3;
  uint32 polls = 4;            // polls in the range that sent no batch: empty, failed or refused
  uint32 stream_dropped = 5;   // stream messages dropped by the target filter
  bytes receipts_hash = 6;     // SHA-256 over the receipts in the range; empty when polls is 0
}
message WatchAck {             // GatewayFrame 10
  string source_id = 1;
  uint64 seq = 2;              // the batch is durably queued; the broker commits cursor_after
  uint64 epoch = 3;            // an ack for another epoch is ignored
}
message SourceRenew { string source_id = 1; int64 exp_unix = 2; }   // GatewayFrame 11
message SourceStatus {         // BrokerFrame 14: a source's health changed
  string source_id = 1;
  string state = 2;            // ok, degraded (past its cap), failing (401/403, refused poll; retried every max_s × 4), lapsed
  string reason = 3;           // a short code: retry_after, backoff, poll_budget, unauthorized, ceiling_denied, …
  uint32 expected_latency_s = 4;
  optional bool covering = 5;  // the source finds every change from now on; absent: no news (Covering)
}
message BudgetShare {          // BrokerFrame 17: which poll budget a connection's polls draw on
  string connection_id = 1;
  string share = 2;            // hex SHA-256 over what is shared (app and place, or account); "" for a budget of its own
}
```

The broker sends `SourceStatus` on every change of a source's state, at most once a minute per source (a return to
`ok` always goes out), and again at the start of each session for every source, `ok` included (so the gateway drops a
state it kept from before, such as one an older broker reported); the gateway records `source.failing` and
`source.degraded` from it as connection status changes, and a return to `ok` from either as `source.recovered`. A
source that leaves `failing` is proposed again: `failing` may be a proposal the broker refused while it still polls the
source as it had it, and a report that its polls are fine doesn't answer that refusal.

A change of `covering` goes out at once, and `covering` goes out again after each renewal, so that a lost report heals
within the hour.

The broker sends `BudgetShare` when a connection starts or stops sharing a budget, and at the start of each
session for every connection that shares one or has sources (`""` for a budget of its own, so the gateway drops a
share it kept from before). The key names no service id (the hash), and is equal on every broker for
the connections that share a limit. The gateway keeps one row per connection (`connection_budget_shares`), set only by the
broker that holds the connection, and admits and reports against it (above). `SourceStatus` and `BudgetShare`, like
`PollSummary`, take the session's summary queue, drained before batches: the broker re-sends neither before a change
or the next session, so they mustn't wait behind slow batches nor be dropped with them.

The broker commits a source's cursor **only after the gateway's `WatchAck`** for that batch, and the gateway sends
the ack only after the batch's events are committed to the queues in one transaction, the source's gap event among them
when the batch has one: a batch is never accepted without its gap, and copies of a batch, one after the other or at the
same time, give one gap. A crash anywhere repeats the
batch, never skips it. A broker that gets no ack within 60 s re-sends the batch, byte for byte, with the same epoch
and `seq`.

**Restarts don't reuse a sequence number.** A restarted broker re-polls from the committed cursor, and by then the
service may have more items, so the new batch differs from the one it lost. It is sent under a new epoch, which the
broker persists before its first poll. The gateway's dedupe key is (source, epoch, seq), and it stores the batch
hash with it: a batch whose key it has seen with **another** hash is processed anyway (the queue's per-event-id
dedupe absorbs the overlap) and logged as `watch.batch_mismatch`, which only a broker fault can produce.

**A rejected batch is skipped visibly.** An ack with `rejected` commits the batch's cursor and marks the source's next
batch `gap`; the broker stores the gap flag with the cursor in one transaction, so a restart keeps it.

**Polls without a batch produce receipts and summaries.** Every poll has a receipt, but a poll that found nothing
(`304`, an empty page), failed or was refused sends no `WatchBatch`. The broker counts each such receipt in the
source's open `PollSummary` and sends it every 15 minutes or 100 polls, whichever comes first; the gateway records it
as one `watch.polls` audit entry, and reconcile matches the receipt range with it. A summary that only counts dropped
stream messages (always so for a source read from its stream alone) has no receipts: its `polls`, `first_receipt` and
`last_receipt` are 0 and its `receipts_hash` is empty. The gateway refuses any other mix of the two forms. Open summaries and summaries not
yet sent are stored with the source, so a restart or a shutdown sends them later instead of losing them. The only
receipt reconcile can't match is the one of a batch lost in a crash before its ack: its poll is repeated under the
new epoch with a new receipt.

## In the gateway

### Normalisation

Connector code (gateway side, as for ops) turns a batch's pages into events:

```json
{
  "id": "evt_01J…",                     // kelso's id, stable per (connection, item type, item id, item version)
  "type": "issue.updated",
  "source": { "connection": "con_gitlab_main", "kind": "gitlab.issue.changed", "watch": "wat_…" },
  "subject": { "type": "gitlab.issue", "id": "gitlab:42#118", "version": "2026-12-06T09:12:03.000Z", "url": "https://…" },
  "time": "2026-12-06T09:12:03Z",       // the service's change time
  "seen": "2026-12-06T09:12:31Z",       // when kelso saw it
  "actor": { "id": "…", "trusted": false },
  "item": { … },                        // the read op's projection of the item, after the pipeline
  "changes": ["state", "labels"],       // fields that differ from the version kelso last saw, when known
  "screening": { … },                   // as in call results (10)
  "taint": "base"
}
```

- **Event types are a fixed vocabulary per subject**: `*.created`, `*.updated`, `*.closed`/`reopened`,
  `*.commented`, `*.deleted` where the service tells, `message.created`/`edited`/`reacted`, `mail.received`/`sent`,
  `calendar.event.*`. Connectors map service-specific changes onto it and put the rest in `changes`.
- **Ids are stable.** `id` = `evt_` + base32(SHA-256("kelso-event-v1" ‖ lp(connection) ‖ lp(item type) ‖
  lp(item id) ‖ lp(item version))[:16]). It doesn't include the source, so a re-sent batch, and two overlapping
  watches (different arguments, the same item) give the same id, and the subscription's queue keeps one copy.
- **Deletions** that the service doesn't report are not invented. A watch kind says whether it reports deletions.

### Item versions

The item version that the event id hashes is also given to the app:

- **`subject.version`** on service events, thin ones included: it is metadata, like `time` and `subject.id`, so data
  rules don't apply to it.
- **`screening.items[].version`** on the result of an op that reads one item and whose output carries the version
  (the ops of the table), beside the item's `ref`. It is read from the screened output, so a version a data rule
  masked or withheld is not repeated there. The field itself is shown in every `fields` preset.

It is a string: the service's value on an event, and on a result the op's output field, which may spell the same time
in another way (a number in its JSON spelling). A `time` version is always in RFC 3339 form: an offset the service
writes without its colon gets it (Jira's `+0000` shows as `+00:00`), and the event id still hashes the service's
spelling. kelso makes none up: an item type or op without one below has none, and a result's version that isn't
1 to 256 printable ASCII characters without spaces is left out. An event whose version isn't is not delivered (below),
unless the version is the item's id, as mail's is: then only `subject.version` is left out. How two versions compare is
declared beside the version pointer in the manifest (`watches.<kind>.item.version_order`, `ops[].identity.version_order`):

| `version_order` | Can two versions be ordered? |
|---|---|
| `time` | yes: a later time is newer. An RFC 3339 timestamp: compare them as instants, not as strings: offsets and fraction digits may differ |
| `number` | yes: a larger number is newer. Compare them as decimals of any length, not as floats |
| `equality` | no: different versions are different states, and which is newer can't be told |
| `fixed` | no: it is set when the item is created and an edit keeps it. It names the creation and says nothing about later changes |

Rules for an app:

- Compare versions of one item (one connection, `subject.type` and `subject.id`, or one `ref`) only.
- Compare an event's version with a result's only when both rows below have the same order. Where the event's is
  `fixed` and the result's isn't (a comment, a post), the kind reports creations only, and only results tell an edit.
- Where versions can be ordered, an older one is stale. An equal one means no change the service's clock could tell:
  two changes within one step of it (a second at GitHub, a minute at Notion) share a version.
- An event may name a version the service has already moved past, so a read after it can give a newer one.

The event id hashes this version too. Where one version gives two events that say different things, the id also
hashes a variant after it (`<version>#<variant>`; `kit.Event.Variant`), which `subject.version` leaves out. A variant is
a fixed word that the watch kind declares (`id_variants` in the manifest), with where the event shows it: by its type,
or in `changes`, which then names the word in a thin event too. So **an id is made only
of what every event with it shows**, whatever a data rule or `content: none` leaves out.

The gateway doesn't deliver an event it can't check: a type, item or variant the kind doesn't declare, a variant or a
version the event wouldn't show. It is no silent loss: the subscriptions the source feeds get a
[`subscription.gap`](#subscriptions-and-delivery) for the time since its last batch, without what was refused, and
`last_gap_at` of the watch says it. The batch's other events are delivered and the batch is accepted, since sending it
again would end the same way.

An item of the watch that a connector can make no event of is reported in the same way: one without a usable id, time or
version, or in a shape it can't read (`kit.UnusableItem`). An item the watch doesn't ask for (another type, another
target, no change of the kind's) is left out without a gap, since nothing is lost. An item that
the service goes on listing is reported once, and once more when it changes ([Poll specs](#poll-specs)).

| Variant | Kinds | Shown by |
|---|---|---|
| `left_involvement` | `atlassian.jira.issue.changed` | `changes` |
| `deleted` | `mattermost.post.changed`, `mattermost.post.account_changed` | the type, `message.deleted` |
| `reaction` | `mattermost.post.changed`, `mattermost.post.account_changed` | the type, `message.reacted` |

A Mattermost reaction's id therefore doesn't depend on who reacted, with which emoji, or whether the reaction was added or
removed, which an event may hide. **Two reactions to one post within the same millisecond are one event:** the queue
keeps the first, and nothing says that there was a second.

For an app, **a reaction event says that a post's reactions changed; it is no full record of the changes.** Read the post's
current reactions with the read op instead of adding up `added` and `removed`. Handle a state that was read before without
harm: two events may lead to the same one. An event read before can come once more under another id after an update of
kelso that changes how ids are made (the changelog names it).

| Item type | Where | Watch kinds or ops | Version field | Order | Notes |
|---|---|---|---|---|---|
| `atlassian.confluence.page` | result | `atlassian.confluence.page.get` | `/version` | `number` | the page's version number, one more for each published edit |
| `atlassian.jira.issue` | event | `atlassian.jira.issue.changed` | `/fields/updated` | `time` | milliseconds; the offset is the account's time zone, so compare instants |
| `atlassian.jira.issue` | result | `atlassian.jira.issue.get` | `/updated` | `time` | milliseconds; the offset is the account's time zone, so compare instants |
| `github.issue` | event | `github.issue.changed` | `/updated_at` | `time` | whole seconds; comments and labels move it too |
| `github.issue` | result | `github.issue.get`, `github.issue.parent.get` | `/updated_at` | `time` | whole seconds; comments and labels move it too |
| `github.issue` | result | `github.repo.activity.list` | `/version` | `time` | whole seconds; also for pull requests, comments and review comments, each under its own `type`. A review has none |
| `github.notification` | event | `github.notification.received` | `/updated_at` | `time` | whole seconds; the thread's last update |
| `github.pull` | event | `github.pull.changed` | `/updated_at` | `time` | whole seconds; comments and labels move it too |
| `github.pull` | result | `github.pull.get` | `/updated_at` | `time` | whole seconds; comments and labels move it too |
| `github.release.asset` | result | `github.release.asset.get` | `/updated_at` | `time` | whole seconds |
| `gitlab.issue` | event | `gitlab.issue.changed` | `/updated_at` | `time` | milliseconds |
| `gitlab.issue` | result | `gitlab.issue.get` | `/updated_at` | `time` | milliseconds |
| `gitlab.mr` | event | `gitlab.mr.changed` | `/updated_at` | `time` | milliseconds |
| `gitlab.mr` | result | `gitlab.mr.get` | `/updated_at` | `time` | milliseconds |
| `gitlab.note` | event | `gitlab.note.created` | `/created_at` | `fixed` | the note's creation; the kind reports new notes only |
| `gitlab.todo` | event | `gitlab.todo.changed` | `/created_at` | `fixed` | the to-do's creation; the kind reports it when raised, not when done |
| `google.calendar.event` | event | `google.calendar.event.changed` | `/etag` | `equality` | the event's etag |
| `google.calendar.event` | result | `google.calendar.event.get` | `/etag` | `equality` | the event's etag |
| `google.mail.draft` | result | `google.draft.get`, `google.draft.raw.get` | `/version` | `equality` | the draft's message id, replaced by every edit |
| `google.mail.message` | event | `google.mail.message.received` | `/id` | `number` | the history id of the change that added the message; `google.message.get` gives none |
| `linear.comment` | event | `linear.comment.created` | `/createdAt` | `fixed` | the comment's creation; the kind reports new comments only |
| `linear.comment` | result | `linear.comment.get` | `/updated_at` | `time` | milliseconds |
| `linear.issue` | event | `linear.issue.changed` | `/updatedAt` | `time` | milliseconds |
| `linear.issue` | result | `linear.issue.get` | `/updated_at` | `time` | milliseconds |
| `linear.notification` | event | `linear.notification.received` | `/createdAt` | `fixed` | the notification's creation |
| `mail.message` | event | `mail.message.received` | `/id` | `fixed` | the message reference (folder, UIDVALIDITY, UID), the item id itself; a message never changes, its flags aren't covered. Left out when the folder's name has a space or a non-ASCII character (`Sent Items`); `subject.id` is the same reference |
| `mattermost.file` | result | `mattermost.file.info` | `/update_at` | `number` | Unix milliseconds |
| `mattermost.post` | event | `mattermost.post.created`, `mattermost.post.mentioned`, `mattermost.post.dm_created`, `mattermost.post.mention_created` | `/create_at` | `fixed` | the post's creation, Unix milliseconds; the kinds report new posts only |
| `mattermost.post` | event | `mattermost.post.changed`, `mattermost.post.account_changed` | `/update_at` | `equality` | the change's own time, Unix milliseconds: `edit_at` of an edit, `update_at` of a reaction, and for a deletion the version deleted (`edit_at`, or `create_at` of a post never edited), since a pushed deletion carries no time. So they don't order; the event's `time` does |
| `mattermost.post` | result | `mattermost.post.get` | `/updated_at` | `time` | milliseconds; an edit moves it |
| `notion.block` | result | `notion.block.get` | `/last_edited_time` | `time` | to the minute, as for pages |
| `notion.database` | result | `notion.database.get` | `/last_edited_time` | `time` | to the minute, as for pages |
| `notion.page` | event | `notion.page.changed` | `/last_edited_time` | `time` | Notion keeps it to the minute, so two edits in one minute share a version |
| `notion.page` | result | `notion.page.get` | `/last_edited_time` | `time` | Notion keeps it to the minute, so two edits in one minute share a version |
| `slack.dm.message` | event | `slack.dm.message.created` | `/ts` | `fixed` | the message's `ts`, which an edit keeps |
| `slack.file` | result | `slack.file.info` | `/updated` | `number` | Unix seconds |
| `slack.message` | result | `slack.channel.activity.list` | `/version` | `equality` | message timestamp, or edit timestamp when present; not an RFC 3339 time |
| `slack.message` | event | `slack.message.created`, `slack.message.mentioned`, `slack.message.mention_created` | `/ts` | `fixed` | the message's `ts`, which an edit keeps |
| `slack.message` | event | `slack.message.changed`, `slack.message.reacted`, `slack.message.account_changed`, `slack.message.account_reacted` | `/event_ts` | `number` | the `ts` of the change itself, not of the message; compare as a decimal, not a float |
| `slack.thread` | event | `slack.thread.changed` | `/ts` | `number` | the `ts` of the reply the event is about; compare as a decimal, not a float |
| `slack.user` | result | `slack.user.get` | `/updated` | `time` | whole seconds |
| `telegram.update` | event | `telegram.update.received`, `telegram.update.membership_changed` | `/update_id` | `fixed` | the update id, the item id itself; an edited message is another update |

For an event the field is the one in the service's page, for a result the one in the op's output. The manifests are the
source of truth (`api/manifests` tests that the table matches them).

### Subject arguments and who made a change

An app that reacts to an event needs to act on its item and to tell its own changes from other people's; both are
metadata, never content.

- **Subject.** A watch kind's manifest entry declares `subject: {id, args, ops}`. `id` describes the grammar of
  `subject.id`. `args` maps op input field names to where each value comes from: `{args.<name>}` (the watch's
  canonical arguments) or a JSON pointer into the read op's item. `ops` lists the ops that take every one of those
  fields as input: an op id (every version) or `<id>@<version>` (that version only, for an op whose versions name a
  field differently). An op may also take a field under a second name (kit's `alias_of`, as `slack.reaction.add`
  takes `ts` for `timestamp`); the gateway folds it into the first name before policy, approvals, idempotency and
  audit see the call, and sending both is `invalid_input`. Manifest lint checks the shape (`watch_subject_*`);
  connector conformance checks that each argument exists in the kind's args schema, each pointer resolves in the
  read op's item schema and each op takes each field with the same scalar type.
  `GET /v1/connections/{c}/watch-kinds` shows it.
- **`subject.args`** on an event carries those values, e.g. `{"project": 42, "iid": 118}`, so an app can call
  `gitlab.issue.note.create` with them as they are. Only scalars (string, integer, boolean). It's all or nothing:
  when one value is missing, none is given. A value taken from the item is given only if the subscriber's
  screened item still has the same value at its pointer, so a masked or withheld id isn't repeated outside the
  item. Thin events carry no args.
- **`actor.self`**: the service names the connection's own account (the account the broker pinned, from the
  manifest's account probe) as the change's actor. A connector whose actor and account ids differ in form
  implements `kit.SelfActor` (Jira compares the account URL's `accountId`, else `username`). For a manifest whose
  account id joins several pointers (Slack `team:user`, Linear `org:viewer`), an actor id without `:` is compared
  with the last part, which must be an id unique across the service (Slack and Linear user ids are). `self` is
  derived from the actor's id, so it follows the id's screening: when the subscriber's screening masked or
  withheld `actor.id` (an email a data rule masks), `self` is false and `via` is absent, so a masked actor isn't
  disclosed as the connection's own account.
- **`source.as`**: who the watch's connection acts as, `person` or `bot`, from its identity probe (a connector whose
  manifest declares `account.kind`; a kind not reported yet counts as a person). Absent for other connectors, in
  full and thin events alike. An app watching mentions on a person's and a bot's connection tells them apart by it.
- **`actor.via`**: kelso executed a write on this item within two minutes of the change (service time; seen time
  when the service gives none), for a chain of the subscriber's own user other than the subscriber's chain.
  Its `kind` is `app`, `agent` (with the `app` that minted it, if any), `device` or `pat`. It's only given with
  `self`.

  What `via` means, plainly: *kelso wrote this item near the time of this change, on behalf of another of your
  chains*. It doesn't say that this change is that write. If you edit an item by hand within two minutes of one of
  your agents writing to it, your edit is reported with `via: agent` too. And its absence means kelso knows of no
  such write, not that the change was made by hand.

  Which writes are recorded: the pipeline records a write mark for each executed write (approved ones included)
  whose op is listed in a subject's `ops`, in the call's audit transaction. The key is SHA-256 over the
  connection, item type and the canonical values of the subject's fields; the mark keeps the chain's root and
  client. Only chains that act as something other than the user record one: an app, an agent, a device or a
  personal access token. A user's own web session records none, and neither does a user chain of a first-party
  OAuth client that is neither an app nor a PAT (today the CLI's sign-in): those writes are the user's own, so
  they show `self` without `via`. A write that names the item by another form than the canonical one (an issue key
  instead of its id) isn't matched.

  Who sees it: marks are read only for the subscriber's own root (another user never sees a mark of yours, even on
  a shared connection where you both write as one service account), and the subscriber's own chain never sees
  its own (an app knows what it did). Marks are kept 24 hours and swept with batch records; the intake reads every
  mark of a batch's items within the batch's time range ± two minutes, page by page.

| Kind | `subject.id` | `subject.args` |
|------|--------------|----------------|
| `github.issue.changed` | GitHub's global numeric issue id, not the number | `owner`, `name` (watch), `number` |
| `github.pull.changed` | GitHub's global numeric pull request id | `owner`, `name` (watch), `number` |
| `github.notification.received` | the notification thread id | none |
| `gitlab.issue.changed`, `gitlab.mr.changed` | GitLab's global numeric id, not the iid | `project`, `iid` |
| `gitlab.note.created` | the note id | none |
| `google.mail.message.received` | the Gmail message id | `id` |
| `google.calendar.event.changed` | the event id within the watched calendar | `calendar` (watch), `event` |
| `atlassian.jira.issue.changed` | Jira's numeric issue id, not the key | `project`, `issue` |
| `linear.issue.changed` | Linear's issue UUID, not the identifier | `issue` (the identifier) |
| `linear.comment.created` | the comment UUID | `issue`, `comment` |
| `slack.message.created`, `slack.message.changed`, `slack.message.reacted` | channel id and ts joined with `:`, `%` and `:` percent-encoded | `channel` (watch), `ts` |
| `slack.message.account_changed`, `slack.message.account_reacted` | the same | `channel`, `ts` |
| `mattermost.post.created`, `mattermost.post.changed` | the post id | `channel_id` (watch), `post_id` |
| `mattermost.post.account_changed` | the post id | `channel_id`, `post_id` |

The manifests (`api/manifests/<connector>/v1.yaml`, `watches.<kind>.subject`) are the source of truth, including
the `ops` lists and the kinds not named here.

### The content pipeline

Each event's `item` goes through **the same pipeline as a read op result** ([10](10-content-pipeline.md#stages)),
run for the **subscriber's** principal and session, because what an item may show depends on who receives it:

1. field maps of the kind's read op; data rules and locks for the connection (`FilterConfig`); OTP, auth-link and
   secret detectors; auth-mail items withheld as for `google.message.get`;
2. markers and the `screening` block in the event, never silent;
3. injection screening (the rule layer in R2; the classifier later through the same hook) and **taint by
   provenance**: the event carries the field levels and the resulting taint;
4. withheld values are sealed in the withheld store, releasable by approval, exactly as for calls.

Events for several subscribers of one source are screened once per distinct (subscriber policy hash, masking
profile) and cached for that batch only.

### Taint: who read what

Taint protects writes made by something that **read** untrusted text ([07](07-policy-model.md#taint-gate)). What
an app ingests is not what each of its agents read, so the unit of taint is the reader, not the subscription. One
session tainted by every event, inherited by every agent, would make a board app ask on nearly every write after its
first untrusted comment, and push users to turn the protection off. So ([ADR-0030](../adr/0030-event-ingestion.md) §3):

- **Intake records, delivery taints.** Intake computes each event's taint for its subscriber and stores it with the
  event. Nothing is tainted at intake; a session is raised only when an event is **delivered** to it (returned by a
  pull, a long-poll or the stream), because only then has anything read it. The final hand-out selects the page or
  individual stream event and uses the principal from its last live check to choose the session. Events left in a
  stream buffer, refused at that check or taken by another reader raise no session and create no read reference.
  The selected references are recorded with their delivery count; the session mark must succeed before the events go
  out. A failed mark returns nothing and takes its count back. Repeated delivery never lowers a session's mark.
- **Reader session.** Each subscription has a reader session: a work session of its owning chain that its
  deliveries raise. Whether anything writes under it depends on the subscriber:
  - an **agent**, a **PAT** or an app registered as `automation: automated` (a model reads events under the app's own
    token) reads events under its own family's session, so that session is the reader session and its writes meet
    the taint gate as after a read;
  - an app registered as `automation: interactive` (no model reads content under the app's own token; people click,
    and agents get their own tokens) gets one reader session per app family, shared by its subscriptions, that no
    token writes under. **Everything the app's own token reads raises that reader session**: event deliveries and
    the results of its own read ops alike, because under the attestation a person reads both. The app's own family
    session is the **user-action session**: neither events nor the app's op reads raise it, so a write a user starts
    in the app doesn't ask because of what the app showed. Agents, PATs and `automated` apps keep R1's rule:
    their reads taint the session they write under.
  - the user's own CLI, a **device** login (chain user → device, no app), normally has no work session
    ([05](05-identity-and-tokens.md#work-sessions)): its op reads raise none, and neither do the deliveries of its own
    subscriptions, as for a user at the web console. Any other principal without a work session (an agent, a PAT, an
    app) can't read events (`insufficient_scope`, detail `session`).
- **Agents get child sessions tainted by what they were handed.** An app with `agents:mint` mints an agent with
  `kelso_session=child` and `kelso_taint_from=…` (at most 100 references) in the token exchange
  ([05](05-identity-and-tokens.md#work-sessions)). A reference is an event id (`evt_…`) or an **item reference**
  (`itm_…`) that every op result carries per item in its `screening` block: `itm_` + base32(SHA-256("kelso-item-v1"
  ‖ lp(connection) ‖ lp(item type) ‖ lp(item id))[:16]). An item whose id screening changed has none,
  so it can't be named; what it holds then counts for every other item of the same result, whose references carry its
  taint. That only ever raises.
  Each read op declares its item identity in the manifest
  (the item type, fully qualified as `<connector>.<noun>`, a pointer to the items and one to the id, and for a read of
  items of several types `type_at`, a pointer to an item's own; one whose type isn't one of the connector's has no
  reference); a watch kind
  that reuses the op locates its items with the same id pointer and carries the same type in `subject.type`, so an
  item read through an op and the same item in an event have one reference. For a downloaded file the reference is its
  **handle** (`fh_…`, [25](25-files.md#taint)). The gateway creates a child of the app's
  family session and sets its taint to the highest of the parent's taint, the app's floor and the named references'
  taints. A reference counts only if it was delivered to (events, files) or read by (items) the same owner (the chain root
  and the app or client, as for subscriptions) within the last 7 days; an unknown, foreign or expired reference
  refuses the exchange (`taint_source_unknown`), never silently starts clean. These taints are kept in `read_taints`
  for 7 days, for this lookup only. From then on the agent is tainted by its own reads, as in R1; its own children
  inherit its session as before.
- **Managing apps.** Operations and event delivery use the live managing-app automation setting, including for a
  token issued before it changed. Agents use their writing session in both interactive and automated apps; only an
  interactive app's own token uses its separate reader session. What agents have read is kept for the piece of work that
  the product names with `kelso_work`, and not for the person
  ([37](37-managed-workspaces.md#which-work-session-a-token-has)).
- **Downloads.** What an `interactive` app downloads through a handle, or reads by MCP `resources/read`, raises its
  reader session, as its op results do. A file's text that comes inline has no handle: it is an op result and is treated
  as one. Some download ops declare no item identity, so their inline text has no reference that an app could name. An
  app that hands such a text to an agent downloads it through a handle, or relies on its floor.
- **An agent without `taint_from`** starts at the higher of its parent's taint and the app's `mint_taint_floor`.
- **The attestation is the admin's, and visible.** `automation` has no default: registering an app without it is
  refused, and an app registered before the field existed counts as `automated`, which fails closed. The admin
  sets it; the app never asserts it. `app.registered` and `app.changed` record `automation` and `mint_taint_floor`
  with who set them, and changing `automated` to `interactive`, or lowering the floor, is a widening that needs
  step-up. Granting `agents:mint` shows the floor and what it does, and asks the admin to confirm or set it, so it
  isn't left at `none` without a decision.
- **What remains, and what the admin accepts.** For an `interactive` app, **writes under the app's own token never
  meet the taint of anything that token read**, events or op results: the gate protects only its agents. If a model
  does read content under that token, the attestation is wrong and that model's writes are not gated by taint. The
  admin accepts that with the registration. Separately, the app is trusted to name what it hands an agent; an app
  that hands an agent content without naming it under-taints that agent, and the floor narrows it. A compromised
  app gains nothing from either: it can already write as the user within policy.

#### An app that keeps its taint

An app's work session goes on when it ends by time, with its taint
([05](05-identity-and-tokens.md#an-apps-session-goes-on)). For an `interactive` app that changes little: its own reads
raise its reader session, which nothing writes under. An **`automated`** app reads and writes in one session. Once it has
read untrusted text it stays tainted for as long as it is connected, and so do the agents it starts, whose sessions begin
at its taint. With the protection against steering off (the default) nothing follows from that. With it on, the app's
outward writes always ask, after a detector hit all its writes ask, and opaque writes are refused.

This is on purpose: a model that read such text may act on it a week later, and no waiting changes that. What an automated
app can do:

- **Read with agents, not with its own token.** One agent per task, in a child session, takes the taint of what that task
  reads. The app's own session stays clean as long as the app's own token reads no untrusted content, events included. The
  next task's agent starts at the app's floor again.
- **Let the person decide.** A tainted write waits for an approval, which the app can show.
- **Be registered as what it is.** If no model reads under the app's own token, only its code and people, then it is
  `interactive`, and the admin can say so. That is a widening and needs a step-up.
- **Be connected again.** That is a person's act and starts a clean session. Nothing else does: the app starts no session
  for itself, and its token stays in its own ([05](05-identity-and-tokens.md#work-sessions)). An app must not ask for it
  routinely.

### Audit

- `watch.created` (with the `use`), `watch.paused`, `watch.resumed`, `watch.deleted` with the owner chain and the policy decision (a
  watch deleted with its subscription: cause `subscription_deleted`); `watch.updated` with the reason `access_ended` or
  `use_changed`;
- `watch.batch` per accepted batch: source, epoch, `batch_seq`, item count, the count of events refused, the broker
  receipt's hash, the gap flag; no content; `watch.polls` per `PollSummary` (receipt range, poll count, stream messages
  dropped by the target filter);
  so 50 quiet sources polled every 30 s give about 5 000 summary entries a day instead of 144 000;
- `subscription.acked` coalesced per minute, and `subscription.gap` when events expire unacked;
- `watch.limit_near`, `watch.limit_reached`, `subscription.limit_near` and `subscription.limit_reached` at a limit
  setting ([Limit settings](#limit-settings)).

Reconcile ([12](12-audit-log.md#reconciliation)) matches `watch.batch` entries and the receipt ranges of
`watch.polls` entries with the broker's receipts, so a gateway can't hide that it had a service polled, and an
empty poll is not reported as `poll_unlogged`.

## Subscriptions and delivery

### The queue

- A **subscription** belongs to the chain that created it ([below](#who-owns-a-subscription)) and holds one ordered
  queue for one consumer. Watches feed one subscription each; a subscription may take several watches. Several
  consumers use several subscriptions.
- **System events** of [13](13-public-api-and-integrations.md#events) (`approval.requested`, `connection.state.changed`,
  …) can be added to a subscription by type, filtered by what its principal may see, so an app gets board changes
  and approvals in one stream. An `approval.*` event reaches the user's own subscriptions, the requesting app's
  and those of agents in the requester's chain (`core.RequestAudience`), and, as the person's approval inbox, the
  subscriptions of an app with `approvals:read_all` and client approvals on for each person who may decide it,
  checked again per event at delivery ([35](35-client-approvals.md#protocol)).
- Events are stored **encrypted under a per-subscription data key** wrapped by the workspace key (purpose
  `event-queue`; `event_queue.body_enc`, with AAD that binds workspace, subscription and event id), and are deleted at
  ack or at expiry (default 3 days, at most 7). Deleting a subscription destroys its key, so its queued content is
  gone at once, and deletes the watches feeding it, paused ones too: a watch never outlives its subscription. This is the one place where the gateway keeps service content beyond a call, and it is bounded the
  same way as withheld items ([11](11-data-model-and-keys.md#tables)).
- **Revoking an app** (the user's consent, or an admin disabling it) deletes the subscriptions of its chains with
  their watches and destroys their keys; queued content doesn't wait for the TTL.
- **`subscription.gap` comes unasked.** A gap of a source (a reconnect, an overflow at the broker, an event the gateway
  refused) reaches every subscription the source feeds, whether or not `system_types` names the type, and the other
  subscriptions of the same owner that do name it. A subscription's own losses (below) always reach it. So every client
  must expect this type, and must ignore a system type it doesn't know.
- **Events for somebody who withdrew from the connection's credential**
  ([40](40-oauth-app-use.md#where-it-is-decided)) are dropped when they are read, those held back before included. The
  reader gets a `subscription.gap` with the reason `use_not_permitted`, whose sources each have `withheld`: the `reason`,
  and in `detail` who can change it.
- **Limits per subscription:** 10 000 unacked events or 50 MB; beyond that the oldest events are dropped and one
  `subscription.gap` event says which sources lost what time range. The app then reads the current state through
  ordinary read ops. An overflow that lasts over many batches is one gap: until a reader is given it, later drops
  merge into it (its `dropped` count and the sources' ranges grow) and it moves to the newest position, so the
  oldest-first drops don't take it. The cap counts the gap: a drop that makes a new gap leaves room for it, and one
  that merges keeps the cap's full count of events, the gap among them. A drop or an expiry that takes a gap no
  reader was given carries its `dropped` count and source ranges into the gap it makes, so what a gap reported is
  never lost unread. Such a gap doesn't expire on its own: past its TTL it stays as it is until a reader takes it or
  other events expire with it (it is then carried into their gap), so an unread subscription's gap isn't renewed,
  with an audit entry, every TTL.
- **Limits across subscriptions**, all checked, each answered with `limit_exceeded` naming the limit: subscriptions
  per principal (default 20) and per workspace (500), including those with system types only, both workspace
  settings ([Limit settings](#limit-settings)); queue storage per workspace (default 2 GB: past it, the
  subscriptions with the largest backlog drop their oldest events with a gap event first. A backlog that can't drop its events
  is left out, and the workspace stays over the limit by as much until it can); concurrent long-polls per
  principal (20) and per workspace (1 000); SSE streams per principal (10), one per subscription; watches per source
  (32), which bounds the distinct (policy hash, masking profile) pairs screened per batch.
- **Order** is per source (the order of batches and, within a batch, of the service's change times). There is no
  global order across sources.

### Who owns a subscription

- A subscription belongs to its **creating chain**: the root (a person or an [agent of the
  workspace](05-identity-and-tokens.md#agents-of-the-workspace)) and the client at the top of the chain (the app,
  the PAT, or the agent). Only that chain may read, ack, stream, change or delete it, or attach watches to it. App X's
  queue for user Y is invisible to app Z, to any PAT of Y, and to agents, including those X minted (they create
  their own subscriptions if they need one). A PAT sees only the subscriptions it created.
- An admin can list subscriptions' metadata and delete one; an admin can't read another chain's events.
- Anything else gets `not_found`, so subscription ids can't be probed.

### Pull and long-poll

```http
GET /v1/subscriptions/sub_board/events?after=cur_…&limit=100&wait=30
→ 200 { "events": [ … ], "cursor": "cur_…", "more": false }
POST /v1/subscriptions/sub_board/ack  { "cursor": "cur_…" }      → 204
```

- `after` is the subscription cursor of the last processed batch; without it, the oldest unacked event comes first.
- **Cursors are opaque and bound**: `cur_` + base64(subscription id ‖ position ‖ MAC), the MAC under a per-workspace
  cursor key over both. A cursor of another subscription, a forged one, or an ack beyond the last position
  delivered on this subscription is `cursor_invalid`.
- `wait` (≤ 60 s) holds the request until an event arrives. While it waits, the reader is checked as a stream's is
  (below): a request whose access ends gets the problem a new one would, and no event.
- Acks are cumulative up to a cursor. Unacked events are delivered again on the next request without `after`, so a
  crashed consumer loses nothing. An event is redelivered at most 50 times, then moved to the subscription's
  dead-letter list with `subscription.dead_lettered`.
- **Reading counts, acking or not.** Every read that returns an event counts as a delivery, also a peek that never
  acks (`kelso events list`, `kelso events tail` without `--ack`), so peeking often enough at an event its consumer
  doesn't ack moves it to the dead letters sooner. It counts at the moment the event goes out: for a request after the
  last check of its access, for a stream one event at a time. What was only read from the queue uses up none, however the
  request or stream ends, and an event whose delivery can't be counted doesn't go out. For a stream and a request with
  `wait` that holds for a token that expires before the count is done, too; a request without `wait` is checked when it comes.
  A count that is committed only after that time is taken back where possible: another reader that comes in between still
  counts it, and at the very last delivery may end the event.
  A delivery is an attempt that was committed: what went out to a client that is gone by then has used up one, and so can a
  gateway that dies between counting and sending, or a database that doesn't answer in between. An event never goes out more often than the limit, also with several
  readers. A peek reads by long-poll, never by stream (below), and stops after a few events (`--count`).

### Server-sent events

`GET /v1/subscriptions/sub_board/stream` sends the same events as SSE, with the subscription cursor as the SSE `id`.

- **Resuming is not acking.** A browser's `EventSource` sends the last event it *received* as `Last-Event-ID`, not
  the last one the consumer *processed*. So by default a reconnect only resumes reading after that id; events stay
  unacked until `POST …/ack`, and a consumer that crashed after receiving them gets them again on the next request
  without `after` (or a stream opened without `Last-Event-ID`). That keeps at-least-once.
- `?ack=on_resume` opts in to acking everything up to `Last-Event-ID` on reconnect, for consumers that process each
  event before reading the next and accept losing what was in flight.
- **One stream per subscription.** A second stream replaces the first, which ends with an `event: replaced`, so two
  readers can't ack each other's events. So a peek must not open the stream: `kelso events tail` long-polls unless
  given `--ack` (it is then the consumer) or `--stream`, whose help says it replaces the consumer's stream.
- A heartbeat comment every 15 s keeps proxies open.
- **A stream ends with the access it was opened with.** The gateway checks the reader again with each read of the
  queue, at least every 15 s, and at once when the token is revoked, the person signs out or the user is disabled. It then
  ends the stream with `event: error` and the problem a request would get. An open stream counts as use of a work session,
  as polling does, but not as activity of a web session.
  - **It ends when its access token expires**, also while the sign-in behind the token is good. The client opens it
    again with its current token and `Last-Event-ID`, and misses nothing. The SDKs do that by themselves; a refusal of
    that request is final. A stream of a web session follows the session.
  - **What was read from the queue but not sent follows the reader too.** After a check it is read again from the last
    event sent, so a lost scope, grant or source policy narrows it. That acks nothing and counts no delivery. The
    policy is read from the database for it, with the owners' entries and the way of confirming. The 15 s count from
    before the read of the queue, including the delivery count and session mark: neither extends the preparation.
    The session mark has only the time left, bounded by the access token too, and time is checked again before hand-out.
    Events that took longer to prepare are prepared again, for one source at a time. So a
    source whose lookup always takes too long holds up its own events and those queued after them, for an ack is cumulative,
    but none queued before. A long poll does the same; if its wait is over by then, it answers no events and `more: true`. The next event is taken from the queue only when the
    connection has taken the one before.
  - The 15 s are the interval with a healthy database. A check of the access without an answer after 5 s ends the stream
    with `transient`, and the client opens it again. While the queue or the policy can't be read, it hands out nothing. Bytes already written can't be called back.
  - The wait for an approval ([08](08-approvals.md)) and the MCP `subscriptions/listen` stream
    ([24](24-agent-interface.md#mcp)) follow the same check, narrower access included. Every answer of a wait is checked,
    also one that needed no waiting, and a read of the approval without an answer after 5 s ends the wait with `transient`.
    An answer is prepared first and goes out after one more look, only if the caller would still be shown the very same
    approval with the same access. If anything differs (a data rule that was tightened, a grant, a decision) it is prepared
    again, a few times at most and within the caller's timeout; then the answer is `transient`. What is handed
    out once is used up only by the answer that has it.

### Outbound webhooks to apps (R2b)

Delivery to an app's HTTPS endpoint, as designed in [13](13-public-api-and-integrations.md#events) (Standard
Webhooks, transactional outbox, backoff for 3 days), will read from the same queue: a successful `2xx` is the ack.
It is not built yet: apps pull, which also works on a private network.

### Who sees what

- A subscriber receives an event only if its principal may run the source's read op on that connection with that
  target, at delivery time (policy decision cached per policy version). An event for a target its policy denies
  now is held back, not delivered: it stays queued until its normal end of life, for when the policy allows it or another
  access of the same owner reads. So is one from a service whose [provider's rule](09-connectors.md#a-providers-rule) keeps the
  reader off what the API gave; then the page that reaches the end of the queue names the source and the rule in `held_back`, as long as such events
  wait; `kelso events list` and `tail` print it. A page before the end may not name it. An event stream doesn't say it: there the watch does (`source_reason`), if it is for an agent too. One whose watch is deleted, or that the consent no longer covers, is dropped and counted in
  the audit.
- Thin events are a special case: an admin can create a subscription with `content: none`, which
  delivers ids, types and subjects only, and lets the receiver fetch details with its own token. In a thin event
  `subject` holds the type, the service's id and the item's version only, without a URL or title, since those can
  carry titles. `changes` is left out, but for Jira's `left_involvement`: a word of kelso's own that is part of the event's
  [id](#item-versions).

## Webhook ingress (later)

Not built: it needs a gateway the services can reach. The design keeps it small and safe:

- `POST /hooks/{connection}/{hook}` on the gateway, verified with the scheme the manifest declares (HMAC
  signatures, verification tokens, timestamps within ±5 min), deduplicated by the provider's delivery id.
- **A webhook is a poke, not content.** It names what changed; the gateway maps it to the matching sources and asks
  the broker to poll them now (`PollNow` frame). The content comes from the broker's poll, through the pipeline, so
  a forged or replayed webhook can at most cause a poll.
- The verification secret is a credential slot at the broker (`slot: webhook`); the gateway gets a verification
  service from the broker (`WebhookVerify` frame: the **raw request body**, capped at 1 MiB, and the headers the
  scheme names in; valid or not out), so the secret still never reaches the gateway. The raw body is needed because
  the common schemes are HMAC(secret, body) or HMAC(secret, timestamp ‖ body), which a hash of the body can't check;
  a larger body is refused before verification. The gateway verifies nothing itself, and a poke carries no trusted
  content either way.
- **One exception,** proposed in [40](40-oauth-app-use.md#events-over-http): a service's signed notice that an app was
  removed or a token revoked. It can only end an authorization.
- A tailnet-only gateway can later get webhooks through a small relay that forwards pokes inbound; because pokes
  carry no trusted content, the relay needs no trust beyond availability.

## Per connector

What the connectors use ([09](09-connectors.md#initial-connectors)):

| Connector | Watch kinds | Mechanism | Latency | Notes |
|---|---|---|---|---|
| github | `github.issue.changed`, `github.pull.changed`, `github.notification.received` | conditional poll (`If-None-Match`, `X-Poll-Interval`), `since` | comments and mentions 60 s, other changes 300 s | notifications cover mentions and reviews across repos; the source follows `X-Poll-Interval` and stays `ok` when it is longer than the cap; a new pull or notification watch primes (no history) |
| gitlab | `gitlab.issue.changed`, `gitlab.mr.changed`, `gitlab.note.created`, `gitlab.todo.changed` | `since` (`updated_after`); notes from the project's event list as a descending since listing (its only time filter has day precision): newest pages, cursor at the newest note, a gap at `pages.max` or when the oldest note read is still newer than the cursor; the account's pending to-dos the same way (the to-do list has no time filter) | notes and to-do mentions or review requests 60 s, other changes 300 s | numeric project ids as targets; the issue and merge request kinds take a project, the account's involvement (assignee, author; reviewer, by the pinned account, for merge requests) across its projects, or both, each shape its own request (`variants`); a watch without a project has no project target; a to-do is reported when raised, not when done; a reopen can't be told from an update (GitLab clears `closed_at`), so it arrives as `*.updated` with `state` in changes and the board shows no `*.reopened` |
| jira | `atlassian.jira.issue.changed` | `since` via JQL `updated >=` with a minute overlap (JQL has minute precision) | comments 60 s, other changes 300 s | comments via the issue's changelog and comment list; the overlap re-reads, it doesn't delay; takes a numeric project id (never a key: canonicalised without a call), the account's involvement (assignee, reporter, watcher, mentioned) across the site, or both, each shape its own fixed JQL (`variants`); mentioned has no JQL clause (Cloud's `comment ~ currentUser()` misses mentions written in the new issue view, JRACLOUD-72207): its poll reads every updated issue and the normaliser keeps those whose comments mention the pinned account, none while it is unknown; issues of another project (JQL's fallback to a project named like the id) are dropped; Jira Cloud only |
| linear | `linear.issue.changed`, `linear.comment.created`, `linear.notification.received` | `since` (GraphQL `updatedAt` or `createdAt` filter, fixed query in the manifest) | comments and mentions 60 s, other changes 300 s | GraphQL complexity budget as a rate group; notifications are the account's issue inbox across teams (no arguments) |
| notion | `notion.page.changed` | `since` (search sorted by last edit time) | 900 s (comments 60 s when watched) | coarse: page-level changes |
| slack | `slack.message.created` | socket mode stream with the `stream` slot (an app-level token), plus `since` polls of `conversations.history` | about 1 s with the stream; 30 s without it or while it is down | channels as targets; the rate group records the assumed limits for the app type self-hosters register (an internal app), and setup repeats it |
| slack (user) | `slack.dm.message.created` | socket mode stream (the app's shared socket, matched by the authorization's account; 1.10.0), plus the fan-out poll at its cadence: `conversations.list` of the account's IMs and group DMs, a recency search (`to:me`, `each.first`), then `conversations.history` of at most 4 a poll: the recent ones first (up to 3), the rest in turns | about 1 s with the stream and the app's user event subscription; else 30–60 s for a DM others send, once Slack's search index has it; otherwise in its turn, ceil(n / 4) polls of 30 s | without the stream, **misses the chat cap** past a few direct conversations when search can't help (the owner's own messages, a lagging index, search refused): a recorded trade-off that keeps room in the history rate group for 4 channel watches beside a DM watch (its recency search draws on the search group, 1.15.0) |
| slack (user) | `slack.message.mention_created` | socket mode stream (matched by the authorization's account and user), plus a descending since poll of the account's search for its mentions (`<@U…>`, newest first, keyed by channel: `item.scope`) at its cadence, from the search rate group | about 1 s with the stream and the app's user event subscriptions; else 30–60 s once Slack's search index has the message | a person's token only (search:read): a bot's connection is refused (`actor_mismatch`) and watches its channels' mentions with `slack.message.mentioned`; the overlap is 300 s, more than the index usually lags; more than 100 mentions between two polls is a gap |
| slack | `slack.message.changed` (`message.edited`, `message.deleted`), `slack.message.reacted` | the socket mode stream alone (cursor `stream`; 1.26.0) | about 1 s; nothing without the stream | the conversation as target, a direct one too; what is lost and how it shows: [Kinds only a stream carries](#near-real-time) and [the setup guide](../setup/slack.md#edits-deletions-and-reactions) |
| slack (user) | `slack.message.account_changed`, `slack.message.account_reacted` | the same, in every conversation Slack names the person for | about 1 s; nothing without the stream | no arguments; a person's token only: they stand on `slack.search.messages`, so a bot's connection is refused (`actor_mismatch`) and watches its conversations one by one |
| mattermost | `mattermost.post.created` | WebSocket stream, plus `since` polls | about 1 s; 30 s while the stream is down | |
| mattermost (account) | `mattermost.post.dm_created`, `mattermost.post.mention_created` | the connection's WebSocket (a stream match without targets; the DM kind by `channel_type`), plus a fan-out poll at reconcile: `GET /users/me/channels` (`each.where` D and G for DMs), then the since listing of at most 4 channels a poll, those with a newer `last_post_at` first (`each.at`) | about 1 s; a poll or two (20–45 s) while the stream is down, however many channels | no arguments; mentions are `@username` (the probe's label), filtered by the connector; a fan-out source takes 5 requests a poll of the rest group |
| mattermost | `mattermost.post.changed` (`message.edited`, `message.deleted`, `message.reacted`) | WebSocket stream (`post_edited`, `post_deleted`, `reaction_added`, `reaction_removed`), plus `since` polls: each of these moves a post's `update_at`, by which the listing filters | about 1 s; 30 s while the stream is down | a poll can't list a reaction taken back, so one removed while the stream is down is lost (its reconnect is a gap); an edit or a reaction is found by a poll only while the post's last change is within 5 minutes of it: [the setup guide](../setup/mattermost.md#edits-deletions-and-reactions) |
| mattermost (account) | `mattermost.post.account_changed` | the same with the fan-out poll of `mattermost.post.mention_created` | about 1 s; while the stream is down a poll or two (20–45 s) for an edit; a deletion or a reaction doesn't move `last_post_at`, so it waits for its channel's turn, ceil(n / 4) polls | no arguments |
| telegram | `telegram.update.received` | long-poll `getUpdates` (`offset`) | about 1 s | a bot sees only chats with the bot and, in groups, what its privacy mode lets through, never the user's own conversations, and the board says so; a bot uses either long-poll or webhooks, not both, and a `409` conflict (another program consumes the same bot token) is `source.failing` with that reason; an album (media group) arrives as one event per item, each with the album's `message.media_group_id` and its own `message.file`, the caption as the `text` of the one item that carries it (the first): a consumer groups the items by chat and `media_group_id`, and, since Telegram doesn't say how many items an album has, closes a group a moment (a few seconds) after its last item |
| telegram | `telegram.update.membership_changed` | the same long poll, account-wide (no arguments; its stream match takes only `my_chat_member`) | about 1 s | the chats a bot is in: the Bot API lists none, and kelso keeps no list; every change of the bot's own membership (added, promoted, restricted, removed, a private chat started or blocked) is a `membership.changed` event naming the chat, old and new status and `in`. A consumer keeps its own list of chats from the events, and it holds only the changes seen since its watch exists: a chat the bot was already in has no event until its membership changes again. Any Telegram user can make one: whoever adds the bot to a group (unless the bot's group joins are turned off with BotFather's `/setjoingroups`) or starts or blocks a private chat with it, so a chat in that list is not one the owner chose, and its title and the names are untrusted text, screened as the per-chat kind's. `telegram.bot.membership.list` peeks at the pending changes while no stream reads the bot |
| google mail | `google.mail.message.received` | `token` (history id) | 60 s (polled every 30–60 s) | takes a label (INBOX by default): a SENT watch reports the owner's sent mail as `mail.sent`, any other label received mail as `mail.received`, with the same data rules; event ids don't include the type, so a message the owner sent to themselves, seen by an INBOX and a SENT watch of one subscription, is delivered once, as the type the first poll reported (an app that learns from `mail.sent` which threads the owner answered misses self-addressed mail when its INBOX watch polls first); DRAFT is refused; push needs a cloud topic; later, through webhook ingress |
| google calendar | `google.calendar.event.changed` | `token` (sync token) | 300 s | a new watch primes on the full listing (no history); a `410` restarts with a full listing and a gap event |

Services that offer no stream to a self-hosted client (code hosts, issue trackers, the page tool, mail and calendar
without push) are polled within their caps; their webhooks, as pokes, can shorten that once ingress exists.

## Threats

| Threat | Control | What remains |
|---|---|---|
| injected text in an event steers the app's agents | the same pipeline as calls: rule-based screening and taint by provenance; delivery taints the reader session, and an agent's child session takes the taint of the events it was handed; the taint gate on later writes | an app that hands an agent content without naming it under-taints that agent; the per-app floor narrows it; an app wrongly registered as `interactive` writes ungated by taint under its own token ([Taint](#taint-who-read-what)) |
| a compromised gateway makes the broker poll more, or other data | sources are bounded by the ceiling, the manifest's poll specs and `exp`, one root each; every poll has a receipt that reconcile matches with a batch or a poll summary | the gateway sees what the broker returns, as for calls |
| a stream delivers content nobody watched | the broker filters stream messages by the sources' targets and the ceiling's target rules before batching | — |
| an app floods the service or exhausts its quota | per-principal watch and subscription limits, cadence floors per kind, admission against the poll share of each rate group, calls first | quota spent within those caps |
| queues as a store of service content | per-subscription keys under the workspace key, deleted at ack, at revocation or after 3–7 days, size caps per subscription and workspace | content exists in the gateway for up to the TTL |
| another app, a PAT or an agent reads a chain's queue | subscriptions belong to their creating chain; cursors are MAC-bound to their subscription | — |
| a forged webhook (later) | webhooks only poke; the broker verifies the raw body; content comes from the broker's poll | a poke flood costs polls, within the same budgets |
| a subscriber sees an item its policy denies | delivery-time policy check per event | — |

## Testing

- broker: property tests that a source never polls outside its ceiling, fence or manifest route, that no stream
  message for an unwatched or out-of-ceiling target leaves the broker, that cursors commit only after `WatchAck`,
  and that budgets keep a share for calls under load;
- end to end against each connector's fake with scripted changes, injected `429`s with `Retry-After`, expired sync
  tokens, dropped WebSockets, a crash between batch and ack, and a broker restart while an ack is lost and new items
  arrive: every change arrives at least once, in order per source, and gaps are reported;
- latency, measured on the fake clock from the scripted change time to the event's commit in the queue, against the
  fixed caps above (not against the source's own cadence): a chat message after an idle hour with the stream slot
  empty, a comment after an idle hour, a message while the stream is down, all within their caps; with a working
  stream, under one second of wall time;
- taint: an agent's child session takes exactly the taint of the events and items named in `taint_from`; an
  interactive app's user-action session stays clean after any number of untrusted events and op reads, which raise
  its reader session instead; an automated app's own reads and deliveries taint the session it writes under;
- canary: no credential or canary secret in any batch, event, queue row or log.
