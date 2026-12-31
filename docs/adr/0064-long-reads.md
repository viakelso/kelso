# ADR-0064: Read everything written in a place since a time with one operation per service

- Status: proposed; the shared shape, the budget share and the approval for a whole read are built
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
   change, except that ordinary reads through a shared app without the permission reach back a limited time (item 11).
   The ability belongs to the core and is open to every service with a history. kelso keeps nothing it reads beyond the
   call.
2. **The position is made of times and ids.** `next` goes on within a read. `resume`, on the last page, starts the next
   one. Where GitHub takes neither (reviews), it is the number of reviews looked at, with the id of the last one as a
   condition to check, and a sign when that fails.
3. **Nothing is lost silently, and a repeat is recognisable.** We don't promise that nothing comes twice. The answer
   names what it can't cover.
4. **A page is bounded** by items, requests and time, and may stop in the middle of a thread or a pull request. It says
   so, and the next page goes on there.
5. **Old Slack threads are searched 90 days back** by default. The caller can change it, and the answer states it.
6. **At most half of what the service allows,** shared by everything that shares that limit, enforced by the broker, and
   built before the first operation.
7. **A long read covers the reads it contains,** so a rule against one of them holds for it. That this holds, with
   tests, is a condition of the first operation.
8. **One approval for a whole read** where reading asks, built before the first operation.
9. **Possible and permitted are two answers, for each connection.** The first comes from the service and the credential,
   the second from whoever answers for the app. A client sees both before it starts, and a refusal says why.
10. **Slack through an organisation's own internal app,** after an owner of the workspace has stated that it is one.
    The statement holds for that verified app only and ends with it; where the app of a credential can't be determined,
    it holds for that credential alone. **Through a shared app it is off** until the service has authorized this use.
    Only the app's operator turns it on, for one app.
11. **Without the permission of a shared app, ordinary reads go back a limited time** and raw requests for messages are
    refused. The broker holds this on every way to the messages. The first value is 30 days. It is kelso's, not the
    service's, and whoever runs kelso can make it shorter or longer. The service's own limits hold apart from it.

## Consequences

- After a gap, and at intervals without one, a client reads from `resume`. That is the same step as catching up after a
  week. Events alone aren't enough for either service.
- Threads and reviews take a request each, so a year of a busy channel takes hours.
- Pages may be short or empty. Clients follow `next` and don't count items.
- Clients keep what they read last for each item by `id`. An equal version doesn't prove equal content.
- Connections need a budget key that is known without a live stream, and one that isn't the connection for more services
  than Slack.
- Deletions, and edits where the service doesn't list them, stay invisible to a read. Only a live stream shows them.
- The promises depend on how the services behave, partly undocumented. The conformance test runs against fakes, so a
  change at a service can break them unnoticed.

## Alternatives considered

- **One switch for a connector.** Simple, but whether a history may be read depends on the app and the account behind a
  connection. Rejected.
- **A rule in the workspace's policy for the shared app.** It would let a workspace permit what only the app's operator
  can answer for. Rejected.
- **GitHub's reviews from the newest back.** Old reviews would cost nothing, but one that was begun early and sent late
  may stand among the old ones. Could be added if the order proves to be by the time of sending.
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
