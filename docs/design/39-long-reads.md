# 39. Long reads: everything written in a place since a time

> **State:** proposed ([ADR-0064](../adr/0064-long-reads.md)). Nothing here is built.

An agent, a person at the command line or an app often needs what was written in a channel or a repository since a
time: to catch up, to write a summary, or to begin with some history before it watches. Today that takes many
operations in different orders, and each caller has to find out alone what it missed. A **long read** is one read
operation per service that gives it in one order, page by page, and says what it can't give.

## Words

| Word | Meaning |
|---|---|
| **Place** | what is read: one Slack channel, one GitHub repository |
| **Item** | one thing somebody wrote there: a message, a reply, an issue, a pull request, a comment, a review |
| **Read** | all pages from the first call to the page without `next` |
| **Position** | where a read stands. It travels inside `next` and `resume`, sealed as every [cursor](09-connectors.md#catalog-conventions) is |

## What a long read promises, and what it doesn't

| It promises | It doesn't promise |
|---|---|
| Every item the service lists as written (GitHub: written or changed) from `since` to `covered_until` is in some page, or a sign in the answer says what may be missing | that nothing exists beyond what the service lists. An expired or deleted item is gone without a trace |
| An item that comes twice is recognisable: the same `type` and `id`, and the same `version` if it is unchanged | that no item comes twice. One that changes during the read may |
| Things written, changed or deleted during the read don't make it skip another item | a picture of one moment. Each item is as it was when its page was read |
| One [order](#order) per service, oldest first | the order of the service's own page |
| A page is [bounded](#one-page) in time and requests, and `next` always leads on | that a page is full, or holds anything at all |
| The next read can start from `resume` without a hole | that `resume` finds edits and deletions of what was read before, where the service has no list of them |
| A place that can't be seen is an error | which of "deleted", "never existed" and "not allowed" it is, where the service doesn't say |

The promises rest on what the services document. [To check first](#to-check-first) lists the points that they don't.

## The operations

| Operation | Place | Contains |
|---|---|---|
| `slack.channel.activity.list` | `channel` | messages and thread replies |
| `github.repo.activity.list` | `owner`, `name` | issues, pull requests, their comments, review comments on code, reviews |

They are new operations. `slack.message.list`, `github.issue.list` and the others keep their order and contents.
[Watches](23-events-and-watches.md) stay as they are too: a subscription's queue expires and holds at most 10 000
events, so it is no place for history.

**Input:** the place, and one of `since` (a time) and `resume` (from an earlier read). `limit` is the most items a page
may hold (default 50, at most 200), `cursor` the `next` of the page before. Slack also takes
[`threads_from`](#replies-to-older-threads). There is no `until`: a read goes to its end, and `covered_until` says where
that was.

**Output:**

```json
{
  "place": { "type": "slack.channel", "id": "C0123456789" },
  "since": "2026-12-01T00:00:00Z",
  "items": [
    { "type": "slack.message", "id": "C0123456789:1764547200.000100", "version": "1764547200.000100",
      "kind": "message", "at": "2026-12-01T00:00:00Z", "author": "U0123456789", "text": "…" },
    { "type": "slack.message", "id": "C0123456789:1764547260.000200", "version": "1764547260.000200",
      "kind": "reply", "parent": "C0123456789:1764547200.000100", "at": "2026-12-01T00:01:00Z",
      "author": "U0123456780", "text": "…" }
  ],
  "continues": "C0123456789:1764547200.000100",
  "next": "kc1.…",
  "complete": false,
  "not_covered": [ { "what": "threads_before", "time": "2026-09-02T00:00:00Z" }, { "what": "deletions" } ]
}
```

| Field | Meaning |
|---|---|
| `type`, `id`, `version` | the item's identity and state, the same as in a [watch event](23-events-and-watches.md#item-versions) for it, where there is one |
| `kind` | `message`, `reply`, `issue`, `pull`, `comment`, `review_comment` or `review` |
| `parent` | the message, issue or pull request it belongs to |
| `at`, `changed_at` | when it was written; when it last changed, if the service says |
| `author`, `title`, `text`, `state`, `url` | as in the service's other operations |
| `continues` | the item whose replies or reviews go on in the next page |
| `next` | there is more of this read |
| `resume`, `covered_until` | only on the last page: where the next read starts, and the time up to which this one is whole |
| `complete`, `omitted`, `incomplete` | as on [every page](09-connectors.md#cut-lists) |
| `not_covered` | what this read can't show ([When something may be missing](#when-something-may-be-missing)) |

`resume` is sealed and bound to the operation, the connection and the place. If it is lost, or its key has been retired,
a new read with `since` set to the last `covered_until` gives the same with a few repeats.

## Order

- **Slack:** first the new replies to [older threads](#replies-to-older-threads), by the time of the thread. Then every
  message since `since` by time, each followed by its replies by time.
- **GitHub:** by the time of the last change, then by kind and id. A pull request is followed by its reviews.

A reader that wants one stream by time sorts by `at`. The operation doesn't, because a thread's last reply can be
written a year after its first message.

## Position

A position holds times and ids, never a page number that counts from a moving start, and never a service's own cursor.
So a deletion can't shift the rest, and a read can go on after a week.

- **Slack** reads fixed stretches of time from old to new. Slack answers a stretch newest first, so a stretch that
  doesn't fit in one answer is made smaller and asked for again. New messages always land after the stretches already
  read. `covered_until` is fixed when the read starts, two minutes before the gateway's clock, so that neither a slow
  message nor a clock that is a little off falls out. What is newer comes with the next read.
- **GitHub** has three lists for a whole repository that can be sorted by last change: issues with pull requests,
  comments, and review comments. The operation reads them side by side and gives out items up to the time that all three
  have reached. For more it asks again **from the last time read**, not for the second page: an item changed meanwhile
  moves to the end, and with page numbers another would slip past unseen. Only when one second holds more items than one
  answer does it need page numbers, and then it says `same_second`.
- **GitHub reads to the end,** also what changes meanwhile. A fixed end would lose something: a pull request changed
  after that end leaves the stretch, and its earlier reviews with it. `covered_until` is two minutes before the last
  look at the list that was finished first.

## Replies and reviews

Neither service lists these for a whole place, so each thread and each pull request takes a request of its own. They are
most of a long read's cost.

- **Slack:** each message with replies takes at least one request. Replies newer than `covered_until` are left for the
  next read.
- **GitHub:** each changed pull request takes at least one. The answer holds its reviews submitted since the read's
  `since`. An old review that was edited or dismissed later isn't found, and the answer says `review_changes`.

### Replies to older threads

Slack doesn't say which old threads have new replies. The operation looks through the messages before `since` for ones
whose last reply is newer, back to **`threads_from`: 90 days before `since` by default,** and any earlier time on
request. The answer always states it as `threads_before`. Replies in threads that began before that aren't found.

A reply sent to the channel as well is a message of the channel and a reply of its thread. It may come in both places,
with one `id`.

## One page

Many small threads would make a page slow and expensive if it had to be full. A page therefore ends at the **first** of:

| Limit | Value |
|---|---|
| items | `limit` |
| requests to the service | 20 |
| time | no request is started later than 10 s after the page began |

A request under way at that moment still has its normal time limit. The request bound includes asking for a smaller
stretch, and answers too large for the connection's response limit, which are asked for again with fewer items.

**When a limit is reached in the middle of a thread or a pull request,** the page ends there:

1. It gives out what it has: the parent, and the replies or reviews read so far, in order.
2. `continues` names the parent, and `next` holds its id and the last reply or review given out.
3. The next page starts with the rest, each with its `parent`, and doesn't repeat the parent. Then it goes on with the
   next item.

What it had read ahead but not given out is dropped and read again, at most one stretch or one answer of each list.

- **If the parent has gone meanwhile,** the next page goes on after it. If a pull request has changed meanwhile, it
  comes again at its new place, with all its reviews since `since`.
- **An empty page is allowed.** Looking through old threads may find nothing in 20 requests. The page then has `next`
  and no items. Every page moves the position on, so a read always ends, unless a repository is changed faster than it
  can be read.
- **When the budget is empty** after at least one request, the page ends with what it has. If not even the first request
  can be sent, the call is refused with `rate_limited` and `retry_after`, and the same `cursor` stays good. The same
  holds for every error: a failed page changes nothing, and can be asked for again.

## When something may be missing

`incomplete` says that something was left out of what the service gave. `not_covered` says what this kind of read can't
see at all. It is on every page and doesn't make a read incomplete.

| Case | Sign |
|---|---|
| An item without a usable id or time, or withheld by a rule | `incomplete: withheld`, with the count in `omitted` where a count may be shown |
| Slack hides older messages of a free workspace | `incomplete: service_cap` |
| The service answered only in part | `incomplete: service_timeout` |
| Threads older than `threads_from` | `not_covered: threads_before`, with the time |
| Deleted items | `not_covered: deletions` |
| Slack: edits of messages written before `since`, or made after their page was read | `not_covered: edits` |
| GitHub: changes to earlier reviews | `not_covered: review_changes` |
| GitHub: more changes in one second than one answer holds | `not_covered: same_second`, with the time |
| Slack: a retention rule | `not_covered: retention`, with the days where Slack names the channel's own rule. Slack doesn't say that messages have expired |

A new word in `not_covered` is an addition, so readers must accept words they don't know, and treat them as "something
may be missing".

**The place is gone or hidden:** the call fails with `not_found` or `source_forbidden`, also in the middle of a read. It
is never an empty page. GitHub answers the same for a repository that is gone and one the account may not see.

## Rules, filters, taint and approvals

- **A long read covers the reads whose content it returns.** For Slack these are `slack.message.list` and
  `slack.thread.get`; for GitHub the lists of issues, pull requests, comments and reviews. A rule that forbids one of
  them forbids the long read, and a long read can be forbidden alone.
- **Every page is a call** with its own decision, grant, receipt and audit entry. A rule changed during a read holds
  from the next page on.
- **Filters** run for each item, as for any read. An item looks the same here and in an event for the same reader.
- **Taint** follows [10](10-content-pipeline.md#taint): a page with other people's text taints as any read does. An app
  that hands items to an agent names [at most 100](23-events-and-watches.md#taint-who-read-what). For more, each page
  gets one reference that stands for all its items and carries the highest of their taints.
- **When reading asks,** a year of a channel would ask for each of its many pages. So under `ask` a long read is
  **refused** (`policy_denied`, with this reason) until one approval can hold for a whole read. That approval names the
  connection, the place, `since`, `threads_from` and the requester, and ends with the read or after 24 hours. It covers
  only pages that follow from its first one. The person sees how far back the read goes, and that its size isn't known.

## Budget

A long read takes **at most half** of what a connection may send in each
[rate group](16-operations.md#rate-limits-and-budgets), and only what other calls and due polls don't need. The broker
enforces it, because it sees every request: the manifest marks the operation as background work, and the mark is part of
what the broker checks. Several long reads of a connection share the half. The broker keeps polls safe from calls
already; this does the same for calls.

This is built **before** anything that follows pages by itself.

What a year may cost, calculated from documented limits, not measured:

| Place | Requests | At the full rate | At half |
|---|---|---|---|
| Slack, internal app: 20 000 messages, 3 000 threads | about 3 200, of them 3 000 for threads | 1 hour | 2 hours |
| GitHub: 1 500 issues, 1 000 pull requests, 14 000 comments | about 1 500, of them 1 000 for reviews | 20 minutes | 40 minutes |

### Slack: internal apps only

The Slack read is supported for **an app that is internal to the workspace**, the kind the [setup
guide](../setup/slack.md) describes. Slack gives apps distributed outside its Marketplace one request a minute and 15
messages an answer for these methods, so the example above would take about 50 hours. Its [API
terms](https://slack.com/terms-of-service/api) also forbid whoever offers an app to other organisations to bulk export
messages without a further agreement. kelso can't tell the kinds of app apart. The guide and the operation's description
say it.

## From reading to watching

A watch says that something happened, a long read says what was written. Together they leave no hole:

1. Create the watch.
2. Wait until it shows `covering_since`: its source has polled once and, for a kind with a stream, the stream is up.
3. Read from the wanted time to the end. The hand-over is done when `covered_until` is later than `covering_since`. If
   it isn't, read once more from `resume`.
4. Handle the events. One with an `id` and `version` already read is a repeat.
5. After every `subscription.gap`, read again from `resume`.

What an event is good for differs:

- **GitHub:** it says that an issue or a pull request changed, not which comment was written. Take it as the signal to
  read from `resume`.
- **Slack:** it holds the message. But without the live stream, watches don't bring replies in threads. Then read again
  from `resume` at intervals. Edits and deletions come only through the stream.

## Finding a place, and the command line

- **By list:** `slack.channel.list` and `github.repo.list` stay as they are. The second lists what the account owns or
  shares. Other public repositories can be read, but aren't listed.
- **By link:** `slack.link.resolve` and `github.link.resolve` take the link somebody pasted and give the place, and the
  item it points to. The address itself is never opened. The operation takes the ids from it, refuses one of another
  workspace or host before anything is sent, and reads the place with the ordinary operation.
- **`--all`** on the command line follows `next`, waits when it is told to, and prints one item a line. When it ends or
  is interrupted, it prints the `resume` or `cursor` to go on with to the error output.

## Another connector

A connector brings its lists, how its items map to the shape, its order, and its words for `not_covered`. The rest is
shared: the position, the bounds of a page and the budget.

One **conformance test** holds for all. A fake service adds, changes and deletes items between any two requests, and
the test checks that:

- every item that existed throughout the read is in it, and a repeat is recognisable;
- a page keeps its bounds with thousands of small threads or reviews, and a cut thread goes on without a hole;
- every page moves on, and the same `cursor` can be used again after an error;
- each case under [When something may be missing](#when-something-may-be-missing) shows its sign, and a hidden place is
  an error.

## Threats

| Threat | What limits it |
|---|---|
| An agent takes a whole channel or repository in one go | it could with today's reads, only slower. The operation has a rule of its own, half the budget, and an audit entry a page |
| Text written to steer agents, in years of messages | screened and tainted as in every read |
| `next` or `resume` from somebody else | sealed and bound; the rules are checked for whoever calls, as for every cursor |
| A pasted link leads elsewhere | never opened; its host is compared with the connection's |

## To check first

The documentation doesn't settle these. Each is checked against the real service, with test accounts, before the
connector is written:

| Question | If the answer is no |
|---|---|
| Slack: do messages in a channel's history carry the time of their last reply? | every older message with replies takes a request; the default of 90 days may then be too much |
| GitHub: does `since` include its own second? | ask from a second earlier; more repeats |
| GitHub: does every review move its pull request's time of change? | reviews can be missed, and `not_covered` has to say so |

## Order of work

1. The shape, the position, the bounds of a page and the conformance test. 2. GitHub. 3. The budget. 4. Links, `--all`
   and `covering_since`. 5. Slack. 6. One approval for a whole read.

`github.repo.activity.list` can ship before the budget, because a caller has to ask for each page itself.
