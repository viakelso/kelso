# 40. Whose OAuth app, and for whom

> **State:** proposed ([ADR-0065](../adr/0065-oauth-app-and-consumer.md)). Nothing here is built.

A service gives access to an **app**, and some services tie what may be done with it to that app and to the product
that uses it. Today kelso knows which account a credential belongs to. It doesn't record which OAuth app made it, and the
broker can't see which program or product is calling. As long as every workspace brings its own app, that is enough. It
isn't when one app serves several workspaces, or when an outside product runs its own app through kelso.

This document says how kelso records both, where it decides whether a use is permitted, and what happens when an
authorization ends. It widens [Possible and permitted](39-long-reads.md#possible-and-permitted) from reading a history to
every use. **There is one check for both, not two.**

kelso doesn't judge a service's terms. Whoever answers for an app states what it may be used for, and kelso holds that
line. A verified app id isn't a service's approval of anything.

## Words

| Word | Meaning |
|---|---|
| **App** | an OAuth app at a service, known by the id the service gave it, not by what somebody typed |
| **Own app** | an app of the organisation behind a workspace, for its internal use. Its secret is in that workspace's connection |
| **Shared app** | an app that whoever runs kelso set up on the broker host, for several workspaces |
| **Product app** | an app that belongs to one outside product and serves that product's customers. kelso operates it for the product |
| **Consumer** | who uses the connection in this call: kelso itself, a person's programs, or a product |
| **Bound use** | a use that a service ties to the app, as the connector's manifest says |

These are five separate facts: the app, the connection made through it, the workspace and who manages it, the consumer,
and what the workspace delegated to the consumer. None follows from another. A person's consent at the service, the
workspace's policy and the host's permission are each needed.

## The app on a credential

Each credential records the app that made it, because one connection can hold several: a service's own MCP server and a
stream have sign-ins or tokens of their own.

| Service | What proves the app |
|---|---|
| Slack, by sign-in | `app_id` in [the answer](https://docs.slack.dev/reference/methods/oauth.v2.access) |
| Slack, a pasted bot token | `auth.test` with that token names its bot, and `bots.info` for exactly that bot names the app. Nobody can enter a bot id |
| Slack, a pasted user token | nothing: the app stays *unknown* |
| Google | Google accepted the code, or a renewal, with that client id and secret. A renewal records the client it really used |

- The app in a stream's greeting must be the app of the connection's credential.
- App, `authorized_for` and secret are **sealed together**, in one commit, with one version and generation. A pasted
  replacement, another `app` slot, a sign-in that ends late and an old backup inherit neither.
- *Unknown* is a value of its own. It never counts as own, shared or a product's.

## What the person agreed to

`authorized_for` says whom the person allowed to use this credential. It is a tagged value and never empty:

| Value | It allows |
|---|---|
| this **workspace** and its people | kelso itself and people's programs. With the workspace's own app also the apps the workspace has granted, because the workspace answers for its app |
| one named **product** | that product, and nobody else |

- **It comes from admitted state only:** in a managed workspace from the enrolment on the pool host, elsewhere from the
  consumer that began the sign-in. The pending sign-in keeps it. No parameter of a request, a callback or a completion
  can supply, change or widen it.
- **It changes only with a new sign-in.** So one connection serves the workspace's people or one product. Going from one
  to the other needs the person's consent again.
- A credential from before this field has none. That allows nothing for a bound use, and changes nothing elsewhere.

## The consumer

The gateway derives the consumer from its own records and signs it into every grant and source.

| Record | Consumer |
|---|---|
| a signed-in web session | **kelso itself** |
| a token of the CLI or `kelso mcp`, an access token, a token of a public or self-registered client, and every agent derived from one of them | **a person's programs**. Nobody can tell which program holds such a token |
| a token issued with a managing app's key, and what it derives | the **product** that the host's list names for this managing app |
| a token of an app registered in the workspace, and its agents | the product that the host's list ties to this app id; without an entry, **another product** |
| anything else | *unknown*: refused for a bound use |

- **The host ties registrations together.** A product may have a managing app and ordinary registrations. Only the host's
  list says that they belong to one product, never an equal name or client id.
- **No request can name a consumer.** Token exchange keeps the consumer of the token it starts from, however deep.
- **It is carried unchanged** through renewals, stored approvals, sources, subscriptions, queued events, kept items, file
  handles, call records and receipts. Today a source is shared by everybody with the same connection, kind, arguments
  and person. Consumer and generation join that key, so that one product's watch never feeds another's.

## The host's list

A small list on the broker host. No API route, owner, managing app or agent can change it.

| Entry | Holds |
|---|---|
| App | service, client id, expected app id, at Google the project; shared, or the product it belongs to |
| Product | its id, its managing app, its ordinary registrations |
| Permission | app, consumer, ability, and which authorization of the service it rests on |

A sign-in that comes back with another app than the expected one is refused. Changes to the list are in the broker's
change log. How products are taken on, how their secrets are entered and which callback address they use comes later and
doesn't change these entries.

## Standalone or hosted

An install that somebody runs for themself is **standalone**. A gateway and brokers that serve other people's workspaces
are **hosted**. The difference matters for a credential whose app is unknown.

- The host sets the mode **on the broker**, which stores it and tells the gateway in the authenticated handshake. The
  gateway has a setting of its own. **The stricter of the two wins,** on both sides.
- A broker of a hosted install is always set to hosted. So it refuses also when the gateway doesn't check.
- A missing field, for example from an older version, never loosens a credential that is already bound.
- The default is standalone. **There nothing changes:** no question, no refusal, no new sign-in, pasted tokens included.

## Permitted use

**First, for every app:** the credential's `authorized_for` allows the consumer. The host's permission comes on top and
never replaces it. If a credential was authorized for product A and the host allows products A and B, B is refused until
the person consents to B.

Then, for a bound use:

| App | Consumer | Operations, raw requests, MCP tools, events, files | History |
|---|---|---|---|
| Shared | kelso itself | yes | off; the host permits it per app |
| Shared | a person's programs | off; the host permits it per app ([open](#open)) | off; the host permits it per app |
| Shared | a product | not available; the host permits it per app and product | off; permitted separately |
| Product app | the same product | yes | off; the host permits it per app |
| Product app | anybody else, kelso itself included | not available | not available |
| Own, verified | whoever the workspace allows | as today | after the owner's statement ([39](39-long-reads.md#possible-and-permitted)) |
| Unknown | anybody | hosted: refused. Standalone: as today | hosted: refused. Standalone: as [39](39-long-reads.md#possible-and-permitted) says |

**Which uses are bound** stands in the manifest:

- **Slack:** every use.
- **Google:** every use of a credential that holds a scope Google restricts, Drive's included, or any Gmail scope, sending
  included. Calendar isn't bound. On a credential that holds both, a request is free only if its **route** proves that it
  is Calendar's. An operation's name isn't proof, and a raw or MCP request that can't be placed is refused.
- **Others:** none so far.

## Where it is decided

**One pure function** decides. It takes the credential's app and `authorized_for`, the consumer, the use, the host's
entries and the resolved mode, and answers *allowed* or a reason. It reads and stores nothing. Broker and gateway use the
same code, at two kinds of place:

| Before a request leaves | Before content is handed out |
|---|---|
| broker, a call: after the slot and the route are known, with that slot's credential; again after a renewal that changed it | answers of calls, also waited, repeated and recovered ones |
| broker, a watch: a new source, each poll and its extra requests, each streamed event | previews of approvals and releases, released values |
| broker: uploads, downloads, mail, listing MCP tools | images, file handles, staged files |
| broker, a sign-in: when it begins, so that nobody agrees to something that is refused afterwards | event queues: list, wait, stream, dead letters; MCP resources |
| gateway: before an approval is made, before signing, when a held call runs | withheld and kept items; views and exports of the log with content |

- **The places are a table in the code.** Every operation and every internal reader has a row, and a test fails for one
  without. So a new way out is thought about when it is made.
- **Exceptions with rows of their own:** renewing, revoking and destroying a credential, and ending
  [kept drafts](09-connectors.md). They give nothing to a caller.
- **Older versions.** The new fields come with a protocol number in both directions. A gateway sends no bound use to a
  broker that doesn't know it, and a broker refuses a bound use without the fields. It has no fallback.

`serve --raw-off` stays as a further switch of the operator. It works in the gateway only and leaves MCP tools open.

**The refusal** is `use_not_permitted` (403), as in [39](39-long-reads.md#possible-and-permitted), before anything is sent
and before anybody is asked. New reasons:

| `reason` | Meaning | Who can change it |
|---|---|---|
| `not_authorized_for_consumer` | the person didn't agree to this consumer | the person, by signing in again |
| `shared_app_outside_product` | the host hasn't permitted this use of the shared app | whoever runs kelso |
| `app_of_another_product` | the app belongs to another product | nobody; use another app |
| `app_not_verified` | the app that made the credential isn't known | whoever may reconnect, by signing in |

The answer never names another product. `abilities` on a connection, and in the list of what a managing app can offer,
say the same before anybody signs in.

## What the broker can't know

- **Managed workspace in a pool:** the enrolment on the host fixes the product. The broker refuses every other consumer,
  whatever the gateway signs.
- **Ordinary workspace on a hosted install:** the broker accepts only consumers that the host allows for this enrolment.
  Each workspace has a signing key of its own, so its key and these consumers belong together.
- **What remains:** a compromised gateway can name another consumer that is allowed there, for shared and for product
  apps. The receipt keeps what it claimed. A signing key per consumer wouldn't help, because the same gateway would hold
  them all. Only a separate signer would.

## When an authorization ends

| Signal | What ends |
|---|---|
| Slack [`app_uninstalled`](https://docs.slack.dev/reference/events/app_uninstalled/) | every credential of this app in this Slack workspace, in all workspaces here |
| Slack [`tokens_revoked`](https://docs.slack.dev/reference/events/tokens_revoked/) | those of the users and bots it names |
| a refused renewal (`invalid_grant`), or a refused credential that a check confirms | this credential. It doesn't prove that the app was removed |
| the connection is removed in kelso | this connection |

1. **Mark.** Written first, and once: app or project, installation or account, slot, generation, the event's id, and
   the end of the time for revoking. It survives a crash and is applied again after a restore. A signal about an older
   authorization never touches a newer one. Where the order can't be told, the credential is checked first.
2. **Fence.** This generation gets no new use, and nothing that comes late is written: no answer, event, approval or
   renewal.
3. **Settle and end drafts,** in the order that deleting a workspace has: first every call that can still make a draft,
   then the drafts. What can't be ended is named in the record.
4. **Revoke,** then **destroy** the credential.
5. **Erase** what kelso kept of it, then write the record.

If the credential is dead already, steps 3 and 4 record that.

### Revoking at the service

Google's [OAuth policies](https://developers.google.com/identity/protocols/oauth2/policies) ask apps to revoke tokens they
no longer need and then to delete them. So kelso gets a step for it, for each service that offers one.

- **One hour at most.** The end of the hour is stored with the mark and never starts anew: not with another try, a
  restart or a restore. Each try must fit into what is left. Meanwhile the credential can do nothing else.
- **Then it is destroyed in any case,** also after an answer that never came.
- **The record says what is known:** `revoked`, `refused` or `unknown`; `not_attempted` with the reason if kelso didn't try.
- **At Google a revocation ends the person's tokens for the whole project,** also those of
  [its other clients](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke). So kelso doesn't
  revoke while another live connection uses the same project and account. This is decided one at a time per project and
  account, together with new sign-ins, across all stores of a pool. kelso can't know of clients outside the host's list,
  and says so when an app is added.

### Erasing what kelso kept

**The list comes first.** Before anything is erased, the job stores which kept things belong to the connection and its
generation: queued events, withheld and kept items, approvals with their summaries, previews and evidence, files and
handles, call records, keys against repeats, entries of the log, and what the broker holds. Some of them don't name their
connection and are found only through others.

- **Entries of the log are erased whole,** protected ones of approvals included, each with a record of the erasure. An
  entry changed in part would no longer match its commitment. What kelso itself must keep goes into a new entry. The log
  still verifies. The erased approval can no longer be proven by itself.
- A write that is still open keeps its bare outcome until its time is over, so that a repeat can't send it twice.
- It ends before a workspace's log is sealed.
- **No promise about copies outside kelso:** exports, and what a caller stored. Backups run out by themselves; the operator
  states when. The record says both.

### Events over HTTP

The [webhook ingress](23-events-and-watches.md#webhook-ingress-later) takes a poke and nothing else. The two signals above
are an exception, because no poll can fetch them. The broker checks the signature with the app's signing secret, which it
holds, refuses what is [older than five minutes](https://docs.slack.dev/authentication/verifying-requests-from-slack) or
known already, and finds the credentials by app and installation. Such an event can only end something.

## Growing scopes

**At Google one connection starts narrow and grows.** A sign-in for calendar can later be followed by one for mail. The
second is explicit and asks for the whole set of scopes. The account must be the same. The old credential is replaced only
once the new one is stored, and isn't revoked, because that would end the new one too. There is no second connection to
the same account, and what makes an account the same doesn't change. kelso doesn't ask Google to
[include scopes granted before](https://developers.google.com/identity/protocols/oauth2/web-server#incrementalAuth),
because those can come from other clients of the project.

**Getting narrower** needs the person to remove the app's access at the service first. Slack, for example, gives every
new token all scopes the person ever granted the app, and kelso refuses a token that holds more than the sign-in asked
for.

## A later take-over

[A take-over](37-managed-workspaces.md#a-later-take-over) needs an ADR of its own. This design keeps the way open:

- Nothing carries over by itself. Every authorization from before ends, and `authorized_for` never changes without a new
  sign-in.
- Nothing is banned for good. The new owner may allow the same product again by a new sign-in, through its app or a shared
  one. It is then judged like any other consumer.
- An enrolment names its product for good, and a credential its app. So a take-over makes a new generation or a new store
  and doesn't edit the old one.
- Another app keeps the account only where the account's id doesn't depend on the app. A Slack bot belongs to its app, so
  it becomes a new connection.

## Turning a service on

On a hosted install a service with bound uses is off. Turning it on is a setting of the host. It **refuses and names what
is missing** while one of these isn't there:

| Needed for | Parts |
|---|---|
| every bound service | the check at the broker, the check before content is handed out, product apps with an address of their own for the sign-in, ending an authorization, applying the marks after a restore |
| Slack also | signed events, limits and streams [per app](37-managed-workspaces.md#oauth-apps) |
| Google also | revoking at the service, and a refused renewal that ends the authorization |

## Order of work

1. App and `authorized_for` on each credential, the pending sign-in that fixes them, and the host's list.
2. The decision, the consumer, and the mode in the handshake.
3. The check at the broker.
4. The check before content is handed out, `abilities` and the reasons.
5. Taking on products: secrets and callback addresses.
6. The list of kept things and erasing; then ending an authorization.
7. Slack's signed events. Google's revoking.

Tests that decide:

- A credential authorized for A refuses B although the host permits both, until the person consents to B.
- An agent made from a CLI sign-in is a person's program, also after several exchanges and with another client id in the
  request.
- With the gateway's check taken out, a hosted broker refuses each way out and the fake service received nothing.
- Broker and gateway disagree about the mode, both ways round, and one of them doesn't send it: the stricter side holds.
- A late, pasted, swapped or restored credential inherits neither app nor `authorized_for`.
- A permission withdrawn after the answer: no waited call, preview, file or event gives it out.
- The gateway restarts within the hour for revoking: the hour ends when it would have.
- A credential replaced while its predecessor ends stays as it is.

## Decided and open

**Decided by the project's owner:**

- Outside products bring their own app for Slack and Gmail **at first**. That is where kelso starts, not a limit for
  good. Shared apps for outside products stay a goal, for uses the service has explicitly authorized.
- App, workspace, connection and delegated permission stay separate. The restrictions hold per connection and consumer,
  raw requests included.
- Claiming a managed workspace never widens what a credential from before may be used for. A new sign-in is possible.
- Scopes that Google restricts are treated like Gmail.

<a id="open"></a>**Open, with what this document assumes until it is decided:**

| Question | Assumed |
|---|---|
| May a person's programs, such as an agent they run themself, use a shared app for a bound use? | no. The host's entry for it exists, so that a yes needs no release |
| Does removing a connection also end the access at the service? | shared and product apps: yes. Own app: offered as a choice, because the organisation may use the app elsewhere |
| What stays in the log after an authorization ended? | that a call happened, when, who decided and the result. No ids or summaries from the service |

The rest of this document is proposed by the maintainers and settled with this design's review.
