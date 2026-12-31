# 40. Whose OAuth app, and for whom

> **State:** proposed ([ADR-0065](../adr/0065-oauth-app-and-consumer.md)). Nothing here is built.

A service gives access to an **app**, and some services tie what may be done with it to that app and to the product
that uses it. Today kelso knows which account a credential belongs to. It doesn't record which OAuth app made it, and
the broker can't see which program or product is calling. As long as every workspace brings its own app, that is
enough. It isn't when one app serves several workspaces, or when an outside product runs its own app through kelso.

This document says how kelso records both, where it decides whether a use is permitted, and what happens when an
authorization ends. It widens [Possible and permitted](39-long-reads.md#possible-and-permitted) from reading a history
to every use. **There is one check for both, not two.**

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
- App, [consents](#what-the-person-agreed-to) and secret are **sealed together**, in one commit, with one version and
  generation. A pasted replacement, another `app` slot, a sign-in that ends late and an old backup inherit neither.
- *Unknown* is a value of its own. It never counts as shared or a product's, and as own only
  [by an owner's statement](#an-app-that-isnt-known).

## What the person agreed to

`authorized_for` is a **list of consents** beside the credential, because one account can serve several consumers. Each
entry is one consent and holds:

| Field | Holds |
|---|---|
| consumer | this **workspace** and its people, or one named **product** |
| app, account | those the broker verified when the sign-in ended |
| scopes | those this consumer asked for and got |
| time, generation | when the person agreed; the generation is new with each consent |

The workspace's entry allows kelso itself and people's programs. With the workspace's own app it also allows the apps
the workspace has granted, because the workspace answers for its app. A product's entry allows that product and nobody
else.

### Another consumer

1. A product wants to use a connection that the workspace uses already. The person sees kelso's page, which names the
   product, and signs in at the service **once**. The service's page names only the app.
2. The pending sign-in holds the consumer, **from admitted state only:** in a managed workspace from the enrolment on
   the pool host, elsewhere from the consumer that began it. No parameter of a request, a callback or a completion can
   supply, change or widen it.
3. The sign-in asks for what the new consumer needs and what the other entries hold. When it ends, the broker checks
   that app and account are the same and that no entry would lose a scope. It then replaces the credential and
   **adds** the entry, in one commit. If the list has changed meanwhile, it checks again.
4. From then on both use the connection. Neither needs another consent when the other has used it.

If a check fails, credential and list stay as they were.

### What an entry can't do

- **It exists only after a sign-in that the broker finished itself.** The gateway can't add one, and no setting or
  permission of the host replaces one.
- **It keeps its own scopes.** If the credential gets more through another consumer, this one doesn't. An operation is
  judged by the scopes its manifest declares; one that declares none is refused. Raw requests and MCP tools can't be
  judged like that, so they need an entry with all scopes of the credential. Both apply where an entry has fewer
  scopes than its credential.
- **It doesn't outlive its ground.** Another app or account, a pasted token, an ended authorization and a
  [take-over](#a-later-take-over) end all entries. A renewal ends none.
- **It can be withdrawn alone.** Its watches, queued events and kept things end with it, and a mark keeps an old
  backup from bringing it back. The service isn't told, because the others still use the credential. The last entry
  ends the authorization.
- **A managed workspace has one entry,** for its product.
- A slot with a credential of its own has a list of its own.

**A pasted token** brings no consent for a product. With an own app, verified or stated by an owner, the paste itself
is the workspace's entry. With any other app there is none.

A credential from before this field has no entry. That allows nothing for a bound use, and changes nothing elsewhere.

### The credential before it

**Slack's documents don't say whether a second sign-in leaves the earlier token valid,** or whether it gives the same
token again. They say that the scopes of a later installation are [added to those of the
token](https://docs.slack.dev/authentication/installing-with-oauth), and that an access token without rotation [never
expires](https://docs.slack.dev/authentication/using-token-rotation). The limit of two active tokens there is about
renewals. So this design relies on neither answer:

- The new credential is stored before the old one is dropped, and the old one is never used again.
- **The old one is never revoked.** Revoking a Slack token without rotation [usually ends the whole
  authorization](https://docs.slack.dev/authentication/using-token-rotation), and at Google it ends the new token too.
- A sign-in that breaks off or is refused may already have changed the old credential at the service. If it no longer
  works, the connection asks for a sign-in. If it may have gained scopes, no entry gains them: until a check has shown
  the credential's scopes, raw requests and MCP tools are judged as if it held everything that sign-in asked for.

## The consumer

The gateway derives the consumer from its own records and signs it into every grant and source.

| Record | Consumer |
|---|---|
| a signed-in web session | **kelso itself** |
| a token of the CLI or `kelso mcp`, an access token, a token of a public or self-registered client, and every agent derived from one of them | **a person's programs**. Nobody can tell which program holds such a token |
| a token issued with a managing app's key, and what it derives | the **product** that the host's list names for this managing app |
| a token of an app registered in the workspace, and its agents | the product that the host's list ties to this app id; without an entry, **another product** |
| anything else | *unknown*: refused for a bound use |

- **The host ties registrations together.** A product may have a managing app and ordinary registrations. Only the
  host's list says that they belong to one product, never an equal name or client id.
- **No request can name a consumer.** Token exchange keeps the consumer of the token it starts from, however deep.
- **It is carried unchanged** through renewals, stored approvals, sources, subscriptions, queued events, kept items,
  file handles, call records and receipts. Today a source is shared by everybody with the same connection, kind,
  arguments and person. Consumer and the generation of its entry join that key, so that one product's watch never
  feeds another's.

## The host's list

A small list on the broker host. No API route, owner, managing app or agent can change it.

| Entry | Holds |
|---|---|
| App | service, client id, expected app id, at Google the project; shared, or the product it belongs to |
| Product | its id, its managing app, its ordinary registrations |
| Permission | app, consumer, ability, and which authorization of the service it rests on. For a product's app also that the product asked for it |
| Setting | the host's values for [limits that have a switch](#limits-and-their-switches) |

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
- The default is standalone. **There nothing changes:** no question, no refusal, no new sign-in, pasted tokens
  included. App and consents are recorded, but refuse nothing. Removing a connection does what it does today. Ending
  the access at the service and erasing the log are [choices, and off](#what-ends-where). Only reading a history
  follows [39](39-long-reads.md#possible-and-permitted) in both modes.

## Permitted use

This is the rule on a hosted install. **First, for every app:** `authorized_for` has an entry for the consumer, and
the entry covers the use. The host's permission comes on top and never replaces it. If a credential was authorized for
product A and the host allows products A and B, B is refused until the person consents to B.

Then, for a bound use:

| App | Consumer | Operations, raw requests, MCP tools, events, files | History |
|---|---|---|---|
| Shared | kelso itself | yes | off; the host permits it per app |
| Shared | a person's programs | off; the host permits it per app ([open](#open)) | off; the host permits it per app |
| Shared | a product | not available; the host permits it per app and product | off; permitted separately |
| Product app | the same product | yes | off; the host permits it per app |
| Product app | anybody else, kelso itself included | not available; the host permits it per consumer, if the product asks for it | not available |
| Own, verified or [stated](#an-app-that-isnt-known) | whoever the workspace allows | as today | after the owner's statement ([39](39-long-reads.md#possible-and-permitted)) |
| Unknown | anybody | refused until an owner [states](#an-app-that-isnt-known) that it is the workspace's own app | the same |

**Which uses are bound** stands in the manifest:

- **Slack:** every use.
- **Google:** every use of a credential that holds a scope Google restricts, Drive's included, or any Gmail scope,
  sending included. Calendar isn't bound. On a credential that holds both, a request is free only if its **route**
  proves that it is Calendar's. An operation's name isn't proof, and a raw or MCP request that can't be placed is
  refused. Google calls sending alone sensitive, not restricted. So the host can free the route that only sends; then
  it counts like Calendar. Drafts, reading and changing mail stay bound.
- **Others:** none so far.

### An app that isn't known

For a pasted token the service often doesn't name the app. The rule is that of
[39](39-long-reads.md#possible-and-permitted): **an owner of the workspace may state "this is our own app".** It is
the same statement and the same question as for a history, not a second one.

- It is [confirmed by an owner](26-owner-confirmed-connections.md), stands in the broker's record and is a line in the
  audit log. Without a pinned passkey it is made on the broker host.
- **It holds for that credential alone.** Any replacement ends it.
- The app stays recorded as unknown. If it turns out to be a shared or a product's app, the statement ends.
- The host can forbid such statements. A managed workspace has no owner, so it has none.
- kelso can't check it. The owner answers for it by name.

## Where it is decided

**One pure function** decides. It takes the credential's app and `authorized_for`, the consumer, the use, the host's
entries and the resolved mode, and answers *allowed* or a reason. It reads and stores nothing. Broker and gateway use
the same code, at two kinds of place:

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

**The refusal** is `use_not_permitted` (403), as in [39](39-long-reads.md#possible-and-permitted), before anything is
sent and before anybody is asked. New reasons:

| `reason` | Meaning | Who can change it |
|---|---|---|
| `not_authorized_for_consumer` | the person didn't agree to this consumer, or not to this use | the person, by signing in for it |
| `shared_app_outside_product` | the host hasn't permitted this use of the shared app | whoever runs kelso |
| `app_of_another_product` | the app belongs to another product | whoever runs kelso, if that product asks for it; otherwise use another app |
| `app_not_verified` | the app that made the credential isn't known | an owner, by the statement; or whoever may reconnect, by signing in |

The answer never names another product. `abilities` on a connection, and in the list of what a managing app can offer,
say the same before anybody signs in.

## What the broker can't know

- **Managed workspace in a pool:** the enrolment on the host fixes the product. The broker refuses every other consumer,
  whatever the gateway signs.
- **Ordinary workspace on a hosted install:** the broker accepts only consumers that the host allows for this enrolment.
  Each workspace has a signing key of its own, so its key and these consumers belong together.
- **What remains:** a compromised gateway can name another consumer that the host allows there and that has an entry
  for this credential. It can also begin a sign-in for one such consumer and show the person the name of another,
  because the service's page names only the app. This holds for shared and for product apps. The receipt keeps what it
  claimed. A signing key per consumer wouldn't help, because the same gateway would hold them all. Only a separate
  signer would.

## When an authorization ends

### What ends where

The rest of this section is about services with bound uses. What it does depends on the install and the app:

| | Hosted, shared or product app | Hosted, own app | Standalone |
|---|---|---|---|
| Access at the service, when the connection is removed | ended ([open](#open)) | a choice when removing; off ([open](#open)) | a choice when removing; **off** |
| Entries of the log with the service's data | erased ([open](#open)) | a setting of an owner; off, so they stay | a setting of an owner; **off,** so they stay |
| Queued events, kept items, files and the rest | erased | erased | as today |

With both choices off, a standalone install destroys its own copy of the credential and keeps its log, as today. The
steps below run there only as far as somebody chose them.

### The steps

| Signal | What ends |
|---|---|
| Slack [`app_uninstalled`](https://docs.slack.dev/reference/events/app_uninstalled/) | every credential of this app in this Slack workspace, in all workspaces here |
| Slack [`tokens_revoked`](https://docs.slack.dev/reference/events/tokens_revoked/) | those of the users and bots it names |
| a refused renewal (`invalid_grant`), or a refused credential that a check confirms | this credential. It doesn't prove that the app was removed |
| the connection is removed in kelso, or its last consent is withdrawn | this connection |

1. **Mark.** Written first, and once: app or project, installation or account, slot, generation, the event's id, and
   the end of the time for revoking. It survives a crash and is applied again after a restore. A signal about an older
   authorization never touches a newer one. Where the order can't be told, the credential is checked first.
2. **Fence.** This generation gets no new use, and nothing that comes late is written: no answer, event, approval or
   renewal.
3. **Settle and end drafts,** in the order that deleting a workspace has: first every call that can still make a draft,
   then the drafts. What can't be ended is named in the record.
4. **Revoke,** then **destroy** the credential.
5. **Erase** what the table above says, then write the record.

If the credential is dead already, steps 3 and 4 record that.

### Revoking at the service

Google's [OAuth policies](https://developers.google.com/identity/protocols/oauth2/policies) ask apps to revoke tokens
they no longer need and then to delete them. So kelso gets a step for it, for each service that offers one.

- **One hour at most.** The end of the hour is stored with the mark and never starts anew: not with another try, a
  restart or a restore. Each try must fit into what is left. Meanwhile the credential can do nothing else.
- **Then it is destroyed in any case,** also after an answer that never came.
- **The record says what is known:** `revoked`, `refused` or `unknown`; `not_attempted` with the reason if kelso
  didn't try.
- **At Google a revocation ends the person's tokens for the whole project,** also those of [its other
  clients](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke). So kelso doesn't revoke
  while another live connection uses the same project and account; at Slack, the same app and account. This is decided
  one at a time per project and account, together with new sign-ins, across all stores of a pool. kelso can't know of
  clients outside the host's list, and says so when an app is added.

### Erasing what kelso kept

**The list comes first.** Before anything is erased, the job stores which kept things belong to the connection and its
generation: queued events, withheld and kept items, approvals with their summaries, previews and evidence, files and
handles, call records, keys against repeats, entries of the log, and what the broker holds. Some of them don't name
their connection and are found only through others.

- **Where the log is erased, entries go whole,** protected ones of approvals included, each with a record of the
  erasure. An entry changed in part would no longer match its commitment. What kelso itself must keep goes into a new
  entry. The log still verifies. The erased approval can no longer be proven by itself.
- A write that is still open keeps its bare outcome until its time is over, so that a repeat can't send it twice.
- It ends before a workspace's log is sealed.
- **No promise about copies outside kelso:** exports, and what a caller stored. Backups run out by themselves; the
  operator states when. The record says both.

### Events over HTTP

The [webhook ingress](23-events-and-watches.md#webhook-ingress-later) takes a poke and nothing else. The two signals
above are an exception, because no poll can fetch them. The broker checks the signature with the app's signing secret,
which it holds, refuses what is [older than five
minutes](https://docs.slack.dev/authentication/verifying-requests-from-slack) or known already, and finds the
credentials by app and installation. Such an event can only end something.

## Growing scopes

**At Google one connection starts narrow and grows.** A sign-in for calendar can later be followed by one for mail.
The second is explicit and asks for the whole set of scopes. The account must be the same. The old credential is
replaced only once the new one is stored, and [isn't revoked](#the-credential-before-it). That needs no second
connection to the account, and what makes an account the same doesn't change. kelso doesn't ask Google to [include
scopes granted before](https://developers.google.com/identity/protocols/oauth2/web-server#incrementalAuth), because
those can come from other clients of the project.

**Getting narrower** needs the person to remove the app's access at the service first. Slack, for example, gives every
new token all scopes the person ever granted the app, and kelso refuses a token that holds more than the sign-in asked
for.

## A second connection to one account

A product's own app and a shared app are two apps, so they need two credentials. In a managed workspace that is no
problem, because it has a store of its own. In one ordinary workspace it takes a second connection to the account,
which the broker [refuses](06-broker-protocol-and-grants.md#account-pin-and-the-account-index) unless the operator
allows it on its host.

**An owner may allow it too,** with the passkey the broker pinned. The confirmation names both connections, the
account and both ceilings, and holds for this pair only. The page says what it costs: the narrower ceiling no longer
limits the account, both poll for themselves, and revoking one may end the other. The gateway alone still can't open
one. A managed workspace has no owner, so nothing changes there.

## A later take-over

[A take-over](37-managed-workspaces.md#a-later-take-over) needs an ADR of its own. This design keeps the way open:

- Nothing carries over by itself. Every authorization from before ends with all its consents, and a new one takes a new
  sign-in.
- Nothing is banned for good. The new owner may allow the same product again by a new sign-in, through its app or a
  shared one. It is then judged like any other consumer.
- An enrolment names its product for good, and a credential its app. So a take-over makes a new generation or a new
  store and doesn't edit the old one.
- Another app keeps the account only where the account's id doesn't depend on the app. A Slack bot belongs to its app,
  so it becomes a new connection.

## Turning a service on

On a hosted install a service with bound uses is off. Turning it on is a setting of the host. It **refuses and names
what is missing** while one of these isn't there:

| Needed for | Parts |
|---|---|
| every bound service | the check at the broker, the check before content is handed out, product apps with an address of their own for the sign-in, ending an authorization, applying the marks after a restore |
| Slack also | signed events, limits and streams [per app](37-managed-workspaces.md#oauth-apps) |
| Google also | revoking at the service, and a refused renewal that ends the authorization |

## Limits and their switches

**A limit that protects only the user has a switch, and this table says whose it is and where.** The host's switches
are in its list on the broker host. An owner's are confirmed by the passkey the broker pinned, or made on the broker
host. Each change is logged.

| Limit | Default | Who changes it |
|---|---|---|
| A shared app is closed to a person's programs | closed ([open](#open)) | the host, per app |
| A shared app is closed to outside products | closed | the host, per app and product |
| A product's app is closed to everybody else | closed | the host, per consumer, at the product's request |
| An unknown app is refused on a hosted install | refused | an owner, by the [statement](#an-app-that-isnt-known). The host can forbid it |
| Sending through Gmail is a bound use | bound | the host, for sending alone |
| Ordinary reads through a shared app go back [30 days](39-long-reads.md#without-the-permission-of-a-shared-app) | 30 days | the host, per app: shorter, or longer with the reason |
| One connection for each account | one | an owner, for [one pair](#a-second-connection-to-one-account); the operator on the broker host |
| The access at the service ends with the connection | [by install and app](#what-ends-where) | own app and standalone: whoever removes the connection. Shared and product apps: the host, per app |
| The log loses the service's data after an end | [by install and app](#what-ends-where) | own app and standalone: an owner. Shared and product apps: the host, per app |

**No switch,** because these protect other people or make the other limits hold: the app is the one the broker
verified, or an owner's statement by name; the consumer never comes from a request; the stricter mode wins; an entry
never gains scopes without a sign-in; a credential that is ending is destroyed after an hour at the latest; nothing
carries over at a take-over; a service can't be turned on while a part is missing.

## Order of work

1. App and the list `authorized_for` on each credential, the pending sign-in that fixes them, and the host's list.
2. The decision, the consumer, and the mode in the handshake.
3. The check at the broker.
4. The check before content is handed out, `abilities` and the reasons. The owner's statement and the second connection.
5. Taking on products: secrets and callback addresses.
6. The list of kept things and erasing; then ending an authorization.
7. Slack's signed events. Google's revoking.

Tests that decide:

- A credential authorized for A refuses B although the host permits both, until the person consents to B. Then both
  work in turn without another sign-in.
- B's sign-in brings more scopes: A gets none of them, not by an operation, a raw request or an MCP tool, also when that
  sign-in broke off after the service had granted them.
- Two consumers sign in at the same time: both entries are there, or one sign-in is refused. None is lost.
- A's consent is withdrawn: B goes on, nothing of A's is given out, and a restored backup doesn't bring A back.
- A replaced credential is never revoked.
- An agent made from a CLI sign-in is a person's program, also after several exchanges and with another client id in the
  request.
- With the gateway's check taken out, a hosted broker refuses each way out and the fake service received nothing.
- Broker and gateway disagree about the mode, both ways round, and one of them doesn't send it: the stricter side holds.
- An owner states an unknown app as the workspace's own: it works for that credential and ends with a replacement. A
  gateway can't make the statement, and the host can forbid it.
- A connection is removed on a standalone install without a choice: nothing goes to the service, and the log stays
  whole.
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

<a id="open"></a>**Open. Each answer only changes a default:** both ways are part of this design, and the switch between them is
in [the table](#limits-and-their-switches).

| Question | Default until it is answered | The other answer |
|---|---|---|
| May a person's programs, such as an agent they run themself, use a shared app for a bound use? | no; the host can permit it per app | yes; the host can forbid it per app |
| Does removing a connection also end the access at the service? | shared and product apps: yes. Own app: not chosen, because the organisation may use the app elsewhere | the same choice, set the other way at first |
| What stays in the log after an authorization through a shared or product app ended? | that a call happened, when, who decided and the result. No ids or summaries from the service | everything, as for an own app |

A standalone install keeps today's behaviour whatever the answers are.

The rest of this document is proposed by the maintainers and settled with this design's review.
