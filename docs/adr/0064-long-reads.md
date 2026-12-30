# ADR-0064: Read everything written in a place since a time with one operation per service

- Status: proposed; not built
- Date: 2026-12-30
- Deciders: owner, maintainers
- Related: [39 Long reads](../design/39-long-reads.md) (the design), [09 Connectors](../design/09-connectors.md),
  [23 Events and watches](../design/23-events-and-watches.md), [ADR-0030](0030-event-ingestion.md)

## Context

Agents, people and apps want what was written in a channel or a repository since a time. The operations there are list
in different orders and leave out replies, comments or reviews. Their pages move while people write, so a caller can
miss items without noticing. A watch only begins when it is made, and after a gap a client has no simple way to find
what it missed.

Neither service has one list of everything. Slack doesn't say which old threads have new replies, and GitHub doesn't
list reviews for a repository.

## Decision

1. **One new read operation per service,** with the same input and output for all. Existing operations and watches don't
   change.
2. **The position is made of times and ids.** `next` goes on within a read. `resume`, on the last page, starts the next
   one.
3. **Nothing is lost silently, and a repeat is recognisable.** We don't promise that nothing comes twice. The answer
   names what it can't cover.
4. **A page is bounded** by items, requests and time, and may stop in the middle of a thread or a pull request. It says
   so, and the next page goes on there.
5. **Old Slack threads are searched 90 days back** by default. The caller can change it, and the answer states it.
6. **At most half of a connection's budget,** enforced by the broker, and built before anything follows pages by itself.
7. **A long read covers the reads it contains,** so a rule against one of them holds for it.
8. **One approval for a whole read,** at the end of the work. Until then a long read is refused where reading asks.
9. **Slack for internal apps only,** because of Slack's limits and terms for distributed ones.

## Consequences

- After a gap, a client reads from `resume`. That is the same step as catching up after a week.
- Threads and reviews take a request each, so a year of a busy channel takes hours.
- Pages may be short or empty. Clients follow `next` and don't count items.
- Clients keep the newest version of each item by `id`.
- Where reading asks, there is no long read for some time.
- Deletions, and edits where the service doesn't list them, stay invisible to a read. Only a live stream shows them.
- The promises depend on how the services behave, partly undocumented. The conformance test runs against fakes, so a
  change at a service can break them unnoticed.

## Alternatives considered

- **A mode of the existing lists.** Fewer operations, but the order and contents that callers rely on would depend on an
  argument. Rejected.
- **History as part of a watch.** One stream for everything, but a queue that expires and is capped would have to hold
  years, and every reader would pay for it. Rejected.
- **Leave it to the client.** No work here, but every client would solve moving pages and old threads again, mostly
  wrong. Rejected.
- **A copy of the place in kelso.** Fast to read, but kelso would keep people's messages, with deletion and retention to
  follow. kelso is [not a sync engine](../design/23-events-and-watches.md#goals-and-limits). Rejected.
- **The service's own page cursors.** Simple, but GitHub's pages move when items change. Rejected.
- **A fixed end for GitHub.** It would make a read end surely, but lose reviews of pull requests that change meanwhile.
  Rejected.
- **Slack's search for replies to old threads.** Fewer requests, but only with a person's token, with an index that
  lags, and at most 10 000 results. Could be added later as a help, not as the promise.
- **GitHub's GraphQL for reviews.** Could cut most requests, by reading many pull requests with their reviews in one.
  Not in the first version; the output wouldn't change.
