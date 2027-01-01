# 39. Long reads: everything written in a place since a time

> **State:** proposed ([ADR-0064](../adr/0064-long-reads.md)). The [shared shape](#another-connector) is built, with its
> conformance test, and so are the [half of a rate group](#budget) for background work, also shared by the connections
> that share a limit, and [one approval for a whole read](#one-approval-for-a-whole-read). The first operation that uses
> them are `github.repo.activity.list` and `slack.channel.activity.list`. Slack passed a real-service trial of paged reads,
> interruption and changing content; rate refusals, short or stale pages, retention and oversized responses remain
> tested against the fake only. [Links](#finding-a-place-and-the-command-line) are
> built for both services. The rest isn't built.

An agent, a person at the command line or an app often needs what was written in a channel or a repository since a
time: to catch up, to write a summary, or to begin with some history before it watches. Today that takes many
operations in different orders, and each caller has to find out alone what it missed. A **long read** is one read
operation per service that gives it in one order, page by page, and says what it can't give.

It is a general ability of kelso's core, for any service with a history: pages, a place to go on from, the service's
limits, new replies in older threads, and a plain statement of what is whole. **kelso is no store of what it reads.** A
long read keeps no items, no index and no position: the position travels with the caller, and what was read ahead is
dropped with the call. What every call leaves behind, such as its audit entry, stays as it is.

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
| An item that comes twice is recognisable by its `type` and `id` | that no item comes twice, or that an equal `version` means equal content: two changes within one step of the service's clock share one ([23](23-events-and-watches.md#item-versions)) |
| Things written, changed or deleted during the read don't make it skip another item, or a sign says where it may have | a picture of one moment. Each item is as it was when its page was read |
| One [order](#order) per service, oldest first | the order of the service's own page |
| A page is [bounded](#one-page) in time and requests, and `next` always leads on | that a page is full, or holds anything at all |
| The next read starts from `resume`, where this one ended | that `resume` finds edits and deletions of what was read before, where the service has no list of them; or an item that the service shows more than [two minutes](#position) late |
| A place that can't be seen is an error | which of "deleted", "never existed" and "not allowed" it is, where the service doesn't say |

The promises rest on what the services document. [To check first](#to-check-first) lists the points that they don't.

## The operations

| Operation | Place | Contains |
|---|---|---|
| `slack.channel.activity.list` | `channel` | messages and thread replies |
| `github.repo.activity.list` | `owner`, `name` | issues, pull requests, their comments, review comments on code, reviews |

They are new operations. `slack.message.list`, `github.issue.list` and the others keep their order and contents, with
one exception: through a shared app without the permission they [go back a limited
time](#without-the-permission-of-a-shared-app). [Watches](23-events-and-watches.md) stay as they are too: a
subscription's queue expires and holds at most 10 000 events, so it is no place for history.

**Input:** the place, and one of `since` (a time) and `resume` (from an earlier read). `limit` is the most items a page
may hold (default 50, at most 100; [200 later](#rules-filters-taint-and-approvals)), `cursor` the `next` of the page
before. Slack also takes [`threads_from`](#replies-to-older-threads) and an optional `until` (exclusive). Its end is
fixed at the start, at the earlier of `until` and two minutes before the clock, never before `since`. The approval
names that end. The shared reader supports this fixed end; GitHub does not take `until` and keeps reading to its end.

**Output:**

```json
{
  "place": { "type": "slack.channel", "id": "C0123456789" },
  "since": "2026-12-01T00:00:00Z",
  "until": "2026-12-02T00:00:00Z",
  "threads_from": "2026-09-02T00:00:00Z",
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
  "not_covered": [ { "what": "threads_before", "time": "2026-09-02T00:00:00Z" }, { "what": "deletions" },
                   { "what": "edits" }, { "what": "retention" }, { "what": "other_content", "kinds": ["files", "canvases", "reactions", "attachments", "blocks"] } ]
}
```

| Field | Meaning |
|---|---|
| `type`, `id`, `version` | the item's identity and state, the same as in a [watch event](23-events-and-watches.md#item-versions) for it, where there is one |
| `kind` | `message`, `reply`, `issue`, `pull`, `comment`, `review_comment` or `review` |
| `parent` | the message or pull request it belongs to: of a reply and a review |
| `number` | GitHub: the number of the issue or pull request itself, or of the one that a comment or a review belongs to. GitHub's lists of comments name only that number, no id, so a comment has no `parent` |
| `at`, `changed_at` | when it was written; when it last changed, if the service says |
| `author`, `author_association`, `title`, `text`, `state`, `url` | as in the service's other operations |
| `until`, `threads_from` | Slack: the fixed end and effective thread lookback, on every page, also beside `complete` and `not_covered` on the last one |
| `continues` | the item whose replies or reviews go on in the next page |
| `next` | there is more of this read |
| `resume`, `covered_until` | only on the last page: where the next read starts, and the time up to which this one gives what the service showed |
| `complete`, `omitted`, `incomplete` | as on [every page](09-connectors.md#cut-lists) |
| `not_covered` | what this read can't show ([When something may be missing](#when-something-may-be-missing)) |

`resume` is sealed and bound to the operation, the connection and the place, and keeps the caller's `threads_from`. If
it is lost, or its key has been retired, a new read with `since` set to the last `covered_until` and the same
`threads_from` gives the same with a few repeats. The last answer names both, so a client keeps them beside `resume`.
The CLI keeps the original inputs while following `next`; once a read ends, `continue` lets `resume` supply the start
and retained thread option, with a new end.

## Order

- **Slack:** first the new replies to [older threads](#replies-to-older-threads), by the time of the thread. Then every
  message since `since` by time, each followed by its replies by time.
- **GitHub:** by the time of the last change, then by list (issues with pull requests, comments, review comments) and
  id. A pull request is followed by its reviews. Where one second holds more than one answer, its items come in GitHub's
  order.

A pull request is an item of the type `github.issue` here, with the kind `pull`: GitHub's list has only its id as an
issue. An event of `github.pull.changed` names the same one by its `number`.

A reader that wants one stream by time sorts by `at`. The operation doesn't, because a thread's last reply can be
written a year after its first message.

## Position

A position holds times and ids, never a service's own cursor, and never a number that counts from a moving start without
an id to check it by ([reviews](#going-through-a-pull-requests-reviews) need one).
So a deletion can't shift the rest, and a read can go on after a week.

- **Slack** reads fixed stretches of time from old to new. Slack answers a stretch newest first, so a stretch that
  doesn't fit in one answer is made smaller and asked for again. New messages always land after the stretches already
  read. The end is fixed when the read starts, at the earlier of `until` and two minutes before the gateway's clock.
  `covered_until` names that end on the last page. What is newer comes with the next read.
- **GitHub** has three lists for a whole repository that can be sorted by last change: issues with pull requests,
  comments, and review comments. The operation reads them side by side, each with a position of its own, and gives out
  items up to the time that all three have reached. For more it asks again **from one second before the last time
  read**, not for the second page: an item changed meanwhile moves to the end, and with page numbers another would slip
  past unseen. Only when these two seconds hold more items than one answer, or one too large
  to read, does it need page numbers. An item before the position that changes then moves the others up, so the read
  says `same_second`, with the last time before that. Where GitHub gives fewer items than asked for, page numbers go by
  the number that came.
- **GitHub reads to the end,** also what changes meanwhile. A fixed end would lose something: a pull request changed
  after that end leaves the stretch, and its earlier reviews with it. `covered_until` is two minutes before the last
  look at the list that was finished first. If the read gives an item newer than that, it covers no more than it did
  when it saw the item: others of the same time may still have been missing in the list.

**The two minutes are a tolerance, not a proof.** They allow for a slow message and for clocks that differ a little. No
service says how late it may show an item. A client that needs more certainty reads again with an earlier `since`.

A sign found early in a read is carried in the position and repeated on every later page, so that the last page, with
`covered_until`, has them all. Each word comes once: `same_second` with the earliest time, `reviews` with at most 20
pull requests (`ids`), and without the list when there are more.

## Replies and reviews

Neither service lists these for a whole place, so each thread and each pull request takes a request of its own. They are
most of a long read's cost.

- **Slack:** each message with replies takes at least one request. Replies newer than `covered_until` are left for the
  next read.
- **GitHub:** each changed pull request takes at least one. The answer holds its reviews submitted since the read's
  `since`. An old review that was edited or dismissed later isn't found, and the answer says `review_changes`.

### Going through a pull request's reviews

GitHub lists a pull request's reviews by page number only, oldest first. It takes no time to start from. So the old ones
have to be looked through too, and a review that disappears would shift the rest.

- **The position holds how far the reviews were looked through:** the pull request, the number of reviews looked at, and
  the id and time of the last one, whether it was given out or not. So a page moves on even if it only met old reviews.
- **Every request has that last review in its answer.** Page number and page size (at most 100) are chosen so that the
  answer begins at it or a little before it. At least 49 reviews of a full answer are then new, usually about 88; 2 000
  old reviews take 23 requests, so two pages.
- **The condition checked is that it stands at its number.** If it does, the read goes on behind it. This is no proof
  that nothing before it changed: a review that disappears while another appears keeps the numbers.
- **If it doesn't,** a review before it has appeared or disappeared. The read looks through this pull request once more
  from the start, which gives repeats.
- **If that happens a second time,** the read doesn't start over again. It goes on behind the last review if the answer
  has it, otherwise from the same number, and the answer says `not_covered: reviews` with the pull request.

So every answer moves the position on, except the one that sends it back, once for each time the pull request is read.
What the condition can't show, the pull request's time of change should: a review that appears changes it, and the pull
request comes again. That and a lasting order of the list are [to be checked](#to-check-first), not documented. **Until
they are, both count as not so,** and `not_covered: reviews` is on every answer, without a pull request. It is there
also without a review in sight: a review that doesn't move its pull request's time leaves the pull request out of the
read.

### Replies to older threads

Slack doesn't say which old threads have new replies. The operation looks through the messages before `since` for ones
whose last reply is newer, back to **`threads_from`: 90 days before `since` by default,** and any earlier time on
request. A time the caller gave stays the same through `resume`; the default moves on with the read. The answer always
states the effective `threads_from`. If visible messages exist before that time, `not_covered: threads_before` says
that later replies to those older parents are outside this read. A read that starts at the beginning of the channel
has no such warning. A missing last-reply time, or one older than a reply already seen, makes the reader fetch the
thread. A hidden deleted parent can still carry these hints: inspect them and read its surviving replies, but do not
give out the tombstone as original content. It does not fetch a thread for every ordinary message.

A reply sent to the channel as well is a message of the channel and a reply of its thread. It may come in both places,
with one `id`. Seeing that broadcast does not reopen the thread: parents within the lookback were already scanned,
and older parents remain outside the stated coverage.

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
- **An item too large to read** doesn't stop the read. If the service's answer is over the connection's response limit
  with a single item too, that item is left out: the answer says `incomplete: withheld` and `not_covered: too_large`
  with the time of the item before it, and the position moves past it. A long text is cut and named in `truncated`, as
  in every read.
- **An empty page is allowed.** Looking through old threads or old reviews may find nothing in 20 requests. The page
  then has `next` and no items. Every page moves the position on, so a read always ends, unless a repository is changed
  faster than it can be read.
- **When the budget is empty** after at least one request, the page ends with what it has. If not even the first request
  can be sent, the call is refused with `rate_limited` and `retry_after`, and the same `cursor` stays good. A read that
  is kept out for long [is told so](#budget). The same holds for every error: a failed page changes nothing, and can be
  asked for again.

## When something may be missing

`incomplete` says that something was left out of what the service gave. `not_covered` says what this kind of read can't
see at all, or where it may have missed something. It is on **every** page, also an empty one and one from `resume`, and
doesn't make a read incomplete.

| Case | Sign |
|---|---|
| An item without a usable id or time, or withheld by a rule | `incomplete: withheld`, with the count in `omitted` where a count may be shown |
| Slack hides older messages of a free workspace | `incomplete: service_cap` |
| The service answered only in part | `incomplete: service_timeout` |
| Threads older than `threads_from` | `not_covered: threads_before`, with the time |
| Deleted items | `not_covered: deletions` |
| Slack: edits of messages written before `since`, or made after their page was read | `not_covered: edits` |
| What the operation doesn't read at all. Slack: files, canvases, reactions, attachments, blocks. GitHub: commits and their comments, discussions, releases, files, reactions, and changes of labels, assignees and state as events | `not_covered: other_content`, with the `kinds` |
| GitHub: changes to earlier reviews | `not_covered: review_changes` |
| GitHub: a pull request whose reviews [shifted twice](#going-through-a-pull-requests-reviews) while they were read | `not_covered: reviews`, with the pull request, unless the next row applies |
| GitHub: every answer, until it is [checked](#to-check-first) that the list of reviews has a lasting order and that a review changes its pull request's time | `not_covered: reviews`, without a pull request |
| GitHub: more changes around one second than one answer holds, or an item too large to read, so that the read goes on [by page number](#position) | `not_covered: same_second`, with the time from which something may be missing: a new read with `since` set to it finds that |
| An item too large to read | `incomplete: withheld` and `not_covered: too_large`, with the time of the item before it |
| Slack: messages that may already have expired | `not_covered: retention`. The history methods do not name a retention period, so `days` is absent. A free-workspace cap reported as `is_limited` also gives `incomplete: service_cap` |

A new word in `not_covered` is an addition, so readers must accept words they don't know, and treat them as "something
may be missing".

**The place is gone or hidden:** the call fails with `not_found` or `source_forbidden`, also in the middle of a read. It
is never an empty page. GitHub answers the same for a repository that is gone and one the account may not see.

## Rules, filters, taint and approvals

- **A long read covers the reads whose content it returns.** For Slack these are `slack.message.list` and
  `slack.thread.get`; for GitHub the lists of issues, pull requests, comments and reviews. A rule that forbids one of
  them forbids the long read, one that asks makes it ask, and a long read can be forbidden alone. It names the same
  targets as they do, so a rule for one channel or repository holds too. A raw request on one of its routes counts as
  the [reads that this route returns](07-policy-model.md#covered-ops), not as the long read. **So a rule that forbids only
  the long read doesn't forbid its content:** who may read the lists, or send raw requests for them, still can.
- **This is a condition of the first operation that can be called.** Its tests set each covered read to `deny` and to
  `ask` while the long read itself is allowed, over the API and MCP, and check that no request is sent and nothing of
  the content comes out, under `ask` until a person has approved.
- **Every page is a call** with its own decision, grant, receipt and audit entry. A rule changed during a read holds
  from the next page on.
- **Filters** run for each item, as for any read. An item looks the same here and in an event for the same reader.
- **Taint** follows [10](10-content-pipeline.md#taint): a page with other people's text taints as any read does. An app
  that hands items to an agent names [at most 100](23-events-and-watches.md#taint-who-read-what). So a page holds at
  most 100 items until each page has one reference that stands for all its items and carries the highest of their
  taints. With it, the limit becomes 200.
- **When reading asks, one approval holds for the whole read.** Otherwise a year of a channel would ask for each of its
  many pages. The approval names the connection, the place, `since`, `threads_from` and the requester, and ends with the
  read or after 24 hours. It covers only pages that follow from its first one. The person sees how far back the read
  goes, and that its size isn't known. It is built before the first operation, so no long read is refused for lack of
  it.

### One approval for a whole read

An operation marked `long_read` in the manifest is held like any call, with the place, `since` and its option in the
signed statement. `since` is a time there also when the read goes on from a `resume`. Once approved, the first page runs
as the approved call.

- **Its `next` names the approval,** and so does the `next` of every page after it. The seal covers the name, so it can't
  be moved to another cursor, and a cursor from a read that needed no approval names none.
- **A page that asks goes ahead without a person** if its cursor names an approval that holds for it: the first page was
  executed, the read hasn't given its last page, fewer than 24 hours have passed since the decision, and the page is
  asked for by the same chain, login and app, in the same session or one [it went on
  in](05-identity-and-tokens.md#going-on-with-a-session). A stop of the workspace or its app in between ends it.
- **It is for one account.** The connection must still be signed in to the account, and lead to the server, that it had when
  the person was asked. If not, the page asks again. A renewed token or a new sign-in of the same account changes nothing.
  When the broker replaces the pinned id by a [steady one](09-connectors.md#steady-account-ids), a running read asks once
  more. While kelso doesn't know the account, an approval covers its own page only. So lint takes `long_read` only in a
  connector that names the account of a connection.
- **The rules are those of now.** One that forbids the read refuses the page. One that names other approvers than those
  who decided makes it ask again. The rules and the account are checked again before each request, also of the
  first page.
- **Otherwise the page asks,** as a call of its own, and its approval then holds for the pages that follow it. So a read
  of more than 24 hours asks once a day, and goes on where it was.
- **The entry of a covered page** names the approval as `read_approval` ([12](12-audit-log.md#entry-shape)). `approval`
  stays for the call that the approval was given for.
- A first page that fails ends its approval, as for every call. A later page that fails changes nothing.

## Possible and permitted

What the service's API can do, and what an app may be used for, are two questions. kelso answers both, for each
**connection**, not for a connector as a whole. A connection can say: possible, but not permitted here.

| | Possible | Permitted |
|---|---|---|
| Question | can this connection read a history? | may its app be used for that? |
| Where it is declared | the connector's manifest says what a history needs (scopes, kind of account) and how the service limits it. The broker compares the connection's credential with it | the manifest says whether the service leaves this use to every app or ties it to the app. If it is tied, whoever answers for the app declares it |
| Who changes it | whoever may reconnect the connection, by signing in with other scopes | known own app: the operator on a hosted install. Shared app: only its operator |
| Slack | with the history scopes | tied to the app |
| GitHub | with read access to the repository | every app |

"Permitted" is a declaration by the one who answers for the app. kelso doesn't judge a service's terms.

There are three kinds of app. A **product app** belongs to an outside product and serves its customers; it is neither
of the two below. [40](40-oauth-app-use.md) has the rules for all three and for every other use, with the same check
as here. History through a product app is off until the host permits it for that app.

**Own app.** An app that an organisation made at the service for itself, and whose credentials are in this workspace
only. What a history needs there depends on the service, on who runs kelso and on who asks:

| Who asks, and where | A history through an own app |
|---|---|
| the organisation itself: its people, their agents, the workspace's agents, kelso. On an installation that somebody runs for themself | permitted; no owner's statement is implemented or needed for the current rule |
| the same, on a [hosted](40-oauth-app-use.md#standalone-or-hosted) install | off until whoever runs kelso [opens it for that service](40-oauth-app-use.md#the-hosts-list), naming what that rests on. Then as above |
| a connected app on an installation that somebody runs for themself | as the organisation itself: whoever runs kelso decides whom they connect |
| a product of somebody else on a hosted install, also one that manages the workspace | off. Nothing turns it on yet; the answer is a value of its own, so that it can be permitted later |

The manifest says which services tie a history to the app and consumer (`tied_uses`,
[40](40-oauth-app-use.md#permitted-use)). A service that isn't named there, as GitHub, leaves it to every app. A
pasted token counts as one of an own app on an installation that somebody runs for themself. On a hosted install its
app has to be [known or stated](40-oauth-app-use.md#an-app-that-isnt-known) as well.

*Built*, except for the statement, and for the permissions of shared and product apps: these stay off.

### The owner's statement

*Future work; no statement is implemented, and the current manifest has no statement variant.*

Where it is needed, an owner of the workspace states that the app is the organisation's own. It is **one short
question**, when the connection is made or at the first use, on the page and in the command line, and the answer is a
line in the audit log. The statement widens what the connection does, so it is
[confirmed by an owner](26-owner-confirmed-connections.md) and stands in the broker's record. It is no way to offer an
app to other organisations without the service's rules for that, and the setup guide and the statement say so.

**The statement holds for one app,** the one the broker verified: its id at the service, from the sign-in or the check
of the token, not from what somebody typed.

| What happens | The statement |
|---|---|
| a token of the same app is renewed, or the account signs in again with it | stays |
| the connection gets another app, by a new sign-in, a changed `app` slot or a pasted token | ends |
| the app now comes from another source: the host's instead of the workspace's, or the other way round | ends |
| the credential is replaced, and the app of the new one can't be determined | ends |

After it has ended, history is off until an owner states it again. For a credential whose app can't be determined, the
statement holds for that credential alone, and any replacement ends it. On a hosted install the same statement also
opens the [other bound uses](40-oauth-app-use.md#an-app-that-isnt-known) of such a credential.

**Shared app.** An app that whoever runs kelso set up on the host, and that connections of several workspaces use.

- **It is off by default.** It stays off until the service has authorized this use of this app. An approval for the
  service's marketplace alone doesn't count as that.
- **Only the operator turns it on,** on the host, for exactly one app and one ability, naming the authorization. There
  is no route in the API for it, and no owner, managing app or agent can do it. Turning it on and off is in the audit
  log.
- **The broker enforces it.** The switch stands beside the app's secret there. A gateway can't lift it.

**Nothing passes from one to the other.** An owner's statement never counts for a shared app, and an operator's
permission never for an own one. An app whose verified id is that of a shared app is a shared app, however its token
came in.

### Without the permission of a shared app

The long read is refused. The ordinary reads stay, for a look at what is recent, but **they reach back a limited time:
30 days, unless the operator has set another**:

| Way to the messages | What it gives |
|---|---|
| lists of messages and threads | nothing older than the limit. A thread that began before it gives its newer replies |
| search, and reading one message | the same: older messages aren't found or shown |
| raw requests to the service's routes for history and replies, and to any other that gives messages | refused |
| a `cursor` or `resume` from before, for example from when the permission was there | checked like a new request: nothing older comes out |

- **The 30 days are kelso's own first value,** not a rule of the service. They change if the service says something
  else. The operator can make them shorter for an app, or longer with a reason, which is logged. It is a setting on the
  broker host, like the switch.
- **What the service itself requires is held apart from this setting.** A limit of the service on how far back, how much
  or how often an app may read holds whatever the setting says; a longer time here never lifts it.
- **The broker enforces the limit on every request,** whatever operation it comes from. A request for messages must name
  a start that is within the limit, also when it carries a cursor of the service, and a message in the answer that is
  older is left out; the manifest says where both times stand. A request that can't be bounded like this is refused.
- **No rule, no approval and no level of a token lifts it.**
- **It says why.** A list that ends at the limit has `complete: false` and `incomplete: not_permitted`; a refusal is
  `use_not_permitted`, as below. Both name the limit.

A connection of an own app for which a history is off has no such limit on its ordinary reads; only the long read is
off.

This is part of the same step as the switch. Both come before Slack is offered through a shared app at all.

**A client asks before it starts.** Each connection in the API carries the answer, and so does the list of what a
[managing app](37-managed-workspaces.md#oauth-apps) can offer, before anybody connects:

```json
"abilities": {
  "history": { "possible": true, "permitted": false, "reason": "app_not_authorized", "app": "shared",
               "detail": "whole histories are not enabled for this app; this version has no setting to enable them",
               "recent_days": 30 }
}
```

| `reason` | Meaning | Who can change it |
|---|---|---|
| `not_supported` | the connector has no long read, or not for this kind of account | nobody |
| `missing_scope` | the credential lacks a scope; `needed` names it | whoever may reconnect |
| `broker_state_unknown` | kelso has no broker report yet, or couldn't read its app-use state | check whether the broker is connected and wait for its report; no permission setting to change |
| `app_not_verified` | the app behind this connection isn't known on a hosted installation | no ownership setting exists yet; the owner's statement is future work |
| `own_app_not_enabled` | on a hosted install, histories through the organisations' own apps aren't open at this service | whoever runs kelso. On an installation of one's own it works already |
| `own_app_outside_product` | on a hosted install, a product of somebody else asks through an app that isn't its own | nobody yet |
| `app_not_authorized` | the operator hasn't turned this use on, for a shared app or a product's | the operator |

The answer is for whoever asks: a product and the organisation's own people can get different ones for one connection.
Any other [reason of 40](40-oauth-app-use.md#where-it-is-decided) can stand there too, and `person_token_shared`.
`detail` says it as a sentence. `app` is `own`, `shared`, `product` (that of the product that manages the workspace) or
`other`, and absent when it isn't known.

*Built* for each active connection that the caller can use, on its page and in `kelso connections show`. Not built:
`recent_days`, `limits`, and the list of what a managing app can offer.

`recent_days` says how far the ordinary reads go back, where that is limited. Where the service limits this connection
more than usual, `limits` says how: requests a minute, items an answer. The operation isn't offered to agents on a
connection where it isn't possible and permitted.

**The refusal.** A call that comes anyway is refused before anything is sent and before anybody is asked to approve it.
If it isn't permitted, the new code is `use_not_permitted` (403), with the `reason` and a sentence on who can change it,
for example: "Reading history isn't enabled for this shared app. Its operator can enable it once the service has
authorized it." It isn't `policy_denied`, because no rule of the workspace can change it. The workspace's policy is
asked first, so that a caller without access learns nothing more. Every page is checked: after the switch is turned off,
the next page is refused, and its `cursor` stays good.

## Budget

A long read takes **at most half** of what the service allows in each
[rate group](16-operations.md#rate-limits-and-budgets), and never the part reserved for other calls. The broker
enforces it, because it sees every request: the manifest marks the operation as background work, and the mark is part of
what the broker checks. The broker keeps polls safe from calls already; this does the same for calls. **Beside long
reads, polls may run later, up to their cap:** only a poll that has already found no room is kept room for.

The mark is `background: true` in the [manifest](09-connectors.md#manifest). The broker looks it up itself, for the
operation whose route the request matches. It lets such a request through only while the group's bucket keeps half of
its burst, the part reserved for calls, and what a poll that found no room waits for. All of them together also have a
bucket of their own at half the rate. A request that finds no room is refused with the wait, also in an approved read:
it is never [held](06-broker-protocol-and-grants.md#held-requests), since that takes a token ahead of time. A
raw request on the same route is an ordinary call.

**The connection's own limit follows the same half.** A connection has a rate, a burst and a number of requests at once
from its [ceiling](06-broker-protocol-and-grants.md#verification-order-at-the-broker), whatever the service allows.
Background requests take at most half of that rate and burst, and always leave one of the slots free. A request that its
rate group refuses costs the connection nothing.

**A connection with one request at a time is the exception:** a background request takes the only slot when nothing runs
and nothing waits for it. A call or a poll that comes meanwhile waits until that one request has ended. No setting that
lets calls run keeps background requests out for good. A ceiling with a rate, a burst or a number of requests of 0 is
refused as `ceiling_denied`, and the answer names the setting instead of a wait that never helps.

**With a small burst they still get their turn.** What a background request has to leave is never more than the bucket
can hold beside it: of a burst of 2, one request, and of a burst of 1, nothing. With a burst of 1 it comes after the
calls and polls that were refused and wait for their turn. All background requests together still take at most half of
the rate. A call that comes just after one waits until the bucket has its next request.

**Who waits** is known for each call and each source. A refused call counts until it is served, or until 5 seconds after
the wait it was told. A call that joins others counts no longer than they do until it asks again, so calls that give up
one after another don't add up. A poll that the connection's limit refused counts from shortly before the scheduler
tries it again until it is served, or until 5 seconds after that time. Shortly before is as long as the
connection's longest background request of the last ten minutes took, at least 5 seconds, so such a request has usually
ended when the poll comes. A slow one that already runs when a poll first asks still makes that poll wait. Until then
background requests may run, so the waits of many watches don't add up either.

**A reader that is kept out for long learns it.** Other requests come first, so they can use up everything. The refusal
stays `rate_limited` with its wait. When no background request of the connection has got through for a minute beyond the
wait that the first refused one was told, `detail` also says so, with the number of minutes. The broker counts them in
memory, for each connection. One that gets through ends the count, and so does a pause of two hours in which nobody
asks. An ordinary call never gets the text, and neither does a page that could send at least one request.

**What isn't told:** why none got through. It is usually other requests, also those of other connections that share the
limit, but it can be the wait of a second limit behind the first. A read that never gets through isn't told either while
another one of its connection does, even if that one takes from another rate group. After a restart of the broker the
count begins anew.

**Mark new operations only.** A broker that doesn't know the mark treats the operation as an ordinary call.

**The half belongs to everything that shares the service's real limit,** not to one connection. All long reads there
share one half, however many connections and callers there are:

| Service | The limit is shared by |
|---|---|
| Slack | the connections of one app in one Slack workspace: a person's and the bot's too |
| GitHub | the connections of one user, whatever token they carry ([GitHub's page](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api#primary-rate-limit-for-authenticated-users)); an installation of a GitHub App has a limit of its own |

The manifest declares it (`rate_share`). Polls share by the same key
([23](23-events-and-watches.md#cadence-budgets-and-backoff)). **Ordinary calls don't:** they count, so that long reads and
polls give way to the calls of all these connections, but kelso refuses a call only by the budget of its own connection,
never because another one was busy. The broker knows the key without a live stream
from the sign-in or the check of the credential. **As long as it can't tell a connection's app** (a pasted token
without a stream), calls and polls of the connection keep a budget of their own, and only long reads share: those of
all such connections to one Slack workspace have one half together, and what the known apps' long reads take there counts
against it. So watches that work aren't slowed down on a guess. For a shared
app the budget is [kept across kelso's workspaces](37-managed-workspaces.md#oauth-apps).

**It comes before the first operation,** not after it: a caller can ask for pages in a loop, or for several at once.

What a year may cost, calculated from documented limits, not measured:

| Place | Requests | At the full rate | At half |
|---|---|---|---|
| Slack, internal app: 20 000 messages, 3 000 threads | about 3 200, of them 3 000 for threads | 1 hour | 2 hours |
| GitHub: 1 500 issues, 1 000 pull requests, 14 000 comments | about 1 500, of them 1 000 for reviews | 20 minutes | 40 minutes |

Slack gives apps that are distributed outside its Marketplace one request a minute and 15 messages an answer for these
methods. The example would take about 50 hours there.

## From reading to watching

A watch says soon that something happened, a long read says what was written. **Events alone aren't enough,** for either
service. A client also reads again from `resume` at intervals, for example every few minutes to every hour:

1. Create the watch.
2. Wait until it shows [`covering_since`](23-events-and-watches.md#covering), and note that time. A polled kind has it
   once its source has polled, whether or not its stream is up. A kind that only a stream brings has it once the stream
   is up.
3. Read from the wanted time to the end. The hand-over is done when `covered_until` is later than the noted time. If it
   isn't, read once more from `resume`. Don't compare with a newer `covering_since`: a gap moves it, and what the gap
   left out is step 5.
4. Handle the events. One with an `id` and `version` already read is probably a repeat. An equal version is no proof of
   equal content, so take what was read last for an item, and
   [compare versions](23-events-and-watches.md#item-versions) only where they can be ordered.
5. Read again from `resume` after every `subscription.gap`, **and at intervals without one.**

What an event is good for differs:

- **GitHub:** it says that an issue or a pull request changed, not which comment was written. Take it as the signal to
  read from `resume`. GitHub's times are in seconds. Of two comments in the same second, the second may come after the
  read that the first one set off, and give no event and no gap. The next read at an interval finds it, because it
  begins before that second.
- **Slack:** it holds the message. But without the live stream, watches don't bring replies in threads. Edits and
  deletions come only through the stream.

What the two together still can't show is what `not_covered` names: what was deleted, and Slack's edits, while no stream
was up. After a gap those can't be found again.

## Finding a place, and the command line

- **By list:** `slack.channel.list` and `github.repo.list` stay as they are. The second lists what the account owns or
  shares. Other public repositories can be read, but aren't listed.
- **By link:** `slack.link.resolve` and `github.link.resolve` take the link somebody pasted and give the place, and the
  item it points to (built). The address itself is never opened. The operation takes the ids from it and reads only the
  place, and the rules on the ordinary read of that place hold for it. A link of another host or workspace is refused
  before anything of it is sent. Slack's usual link names its workspace by address, which a connection doesn't know, so
  the operation asks Slack for its own first (`auth.test`).
- **[`--all`](24-agent-interface.md#all-pages)** on the command line (built) follows `next`, waits when it is told to, and
  prints one item a line. When it ends or is interrupted, it prints a short command that goes on, so nobody has to carry
  the `resume` or `cursor`.

## Another connector

A connector brings its lists, how its items map to the shape, its order, its words for `not_covered`, and in its
manifest what a history needs, whether its use is tied to the app, and what shares a limit. The rest is shared: the
position, the bounds of a page, the budget, and the check of [what is possible and permitted](#possible-and-permitted).

The package `connectors/kit/longread` holds the shared shape, the position and the bounds of a page. The connector gives
it one step at a time: a step sends its requests through the page, gives items out, and says with each of them where the
read goes on after it. A step that doesn't move the position is an error, so a `next` never leads to the same place.

One **conformance test** holds for all (`conformance.RunLongRead`). A fake service adds, changes and deletes items
between any two requests, and the test checks that:

- every item that existed throughout the read is in it, or the sign for that case is there; a repeat is recognisable;
- an item that changed within the read is in it as it was after its last change, or a sign for that case is there;
- items of the same time are all read, at the top and in a thread, also when a page ends between them;
- a page keeps its bounds with thousands of small threads or reviews, and a cut thread goes on without a hole;
- every page moves on, also through 2 000 reviews older than `since`, and through an item too large to read; the same
  `cursor` can be used again after an error;
- reviews that appear or disappear before and after the last one looked at, once and again and again, skip nothing
  without a sign;
- signs from an early page are on the last one, and `not_covered` is on an empty page and on one from `resume`;
- the rules hold for every kind of item: a covered read set to `deny` lets nothing out, and one set to `ask` nothing
  before a person has approved; then one approval holds for every page of that read, and for no other;
- long reads over two connections that share a limit stay within one half together, and other calls still get through;
- a connection where a history isn't possible or permitted says so, a call is refused with that reason, and nothing is
  sent, also when the switch is turned off between two pages;
- the statement for an own app ends when the connection signs in with another app, when its `app` slot changes, when a
  pasted token is replaced, and when the app moves between workspace and host; it stays when a token of the same app is
  renewed;
- without the permission of a shared app nothing older than the limit in force comes out: not by lists, threads,
  search or one message, not with an old `cursor` or `resume`, and a raw request is refused, also with a rule and an
  approval that allow it and a gateway that asks for more;
- each case under [When something may be missing](#when-something-may-be-missing) shows its sign, and a hidden place is
  an error.

## Threats

| Threat | What limits it |
|---|---|
| An agent takes a whole channel or repository in one go | it could with today's reads, only slower. The operation has a rule of its own, half the budget, and an audit entry a page |
| A shared app is used to collect many organisations' histories | off by default, turned on by the operator only, enforced by the broker |
| Ordinary reads or raw requests are used to collect a history through a shared app | at most 30 days back unless the operator sets another limit, held by the broker on every way to the messages |
| An app gets a permission given to another | the statement and the switch are each bound to one verified app |
| Somebody states an app to be internal that isn't | kelso can't see it. An owner makes the statement by name, and it is in the audit log |
| Text written to steer agents, in years of messages | screened and tainted as in every read |
| `next` or `resume` from somebody else | sealed and bound; the rules are checked for whoever calls, as for every cursor |
| A pasted link leads elsewhere | never opened; its host is compared with the connection's |

## To check first

The documentation doesn't settle these. Each is checked against the real service, with test accounts. Slack's first
trial measured history and replies responses and found differences that were corrected in the reader and fake.
The second trial passed 12 independent comparisons of every message id, at page sizes 1 and 100, with interruption,
continuation and messages added, edited and deleted between pages. No messages were lost; repeats occurred only for
replies also sent to the channel. Real rate refusals, short or stale pages and retention were not exercised and remain
covered by fake-backed tests. GitHub's operation takes the answer to be no until its check, and says so in every answer.

Slack sources read on 2027-01-01: [history](https://docs.slack.dev/reference/methods/conversations.history/),
[replies](https://docs.slack.dev/reference/methods/conversations.replies/), and
[retrieving messages](https://docs.slack.dev/messaging/retrieving-messages/). The 2027-01-01 service trial found:

- History rejects fractional zero as `oldest`; a read from the beginning omits that parameter. An empty access check
  uses equal, exclusive, positive bounds: literal `0` is treated as unset, not an empty window.
- History selects the newest messages. Replies with `latest` select the newest replies too, then sort that subset
  oldest first. With only `oldest`, replies selected the earliest subset; its full traversal was not measured.
- Replies repeat the parent on every page, outside the reply limit and the time bounds. Terminal pages can omit
  `response_metadata`; `has_more: false` still states that the answer is whole.

The operation keeps timestamps, not Slack's cursor. For both history and replies it narrows a bounded time slice
until the service says that the slice is whole, then gives it out oldest first. A partial newest subset never advances
`oldest`: doing so would lose earlier replies. After a whole slice, the next starts immediately after it. This keeps
one bounded slice and an active parent in the sealed position, without buffering a thread or adding a list of parents.
The second operation trial checked message identities across pages of 1 and 100 and interrupted continuation,
including changing content, without losing messages. Oversized
response handling remains tested against the fake only: Slack rejected all attempted oversized fixtures.
Both methods use their existing app-and-workspace rate groups, shared with polls and ordinary calls; no new budget
is introduced. Slack's organisation-only app limits apply, while other app classes can have tighter limits. The
[permission decision](#possible-and-permitted) still comes before a request.

| Question | If the answer is no |
|---|---|
| Slack: do messages in a channel's history carry the time of their last reply? | every older message with replies takes a request; the default of 90 days may then be too much |
| GitHub: does a comment or a review, new or edited, move the time of change of its issue or pull request? | reviews can be missed, and `not_covered` has to say so; for comments, events come less often, and reading at intervals matters more |
| GitHub: are reviews listed in one lasting order, a late sent one included? | the condition for going on is worth less: `not_covered: reviews` on every answer with reviews |
| Slack: does the sign-in or the check of a token name its app? | connections of one Slack workspace share one budget, and an owner's statement holds for one credential alone |

**What takes `reviews` off GitHub's answers:** the check shows both of these, for a review with a text and for one
without:

1. A review that is submitted, edited or dismissed moves `updated_at` of its pull request in the list of issues, to that
   time or a later one.
2. The list of a pull request's reviews keeps its order: a review submitted late, from a draft begun before others, stands
   behind all that were listed before it, and an edited or dismissed one stays in its place.

If only one holds, the sign stays. Without it, `reviews` is left for a pull request whose reviews shifted twice, and names
it.

## Order of work

1. The shared shape, the position, the bounds of a page and the conformance test.
2. The budget share, with the key that all users of a limit share.
3. One approval for a whole read.
4. GitHub (built). Conditions: 1 to 3, and [rules on the covered reads hold](#rules-filters-taint-and-approvals), with their
   tests.
5. Links, `--all` and `covering_since`.
6. [Possible and permitted](#possible-and-permitted), with the limit for ordinary reads and raw requests, and the
   operator's setting for it. Then Slack.

One reference for a whole page comes before pages of more than 100 items.
