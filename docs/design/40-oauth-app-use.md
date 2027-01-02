# 40. Whose OAuth app, and for whom

> **State:** proposed ([ADR-0065](../adr/0065-oauth-app-and-consumer.md)). The [order of
> work](#order-of-work) says what is built: kelso records the app and for whom a person agreed, and broker and gateway
> refuse a consumer who withdrew or for whom nobody agreed.

A service gives access to an **app**, and some services tie what may be done with it to that app and to the product
that uses it. Today kelso knows which account a credential belongs to. It doesn't record which OAuth app made it, and
the broker can't see which program or product is calling. As long as every workspace brings its own app, that is
enough. It isn't when one app serves several workspaces, or when an outside product runs its own app through kelso.

This document says how kelso records both, where it decides whether a use is permitted, and what happens when an
authorization ends. It widens [Possible and permitted](39-long-reads.md#possible-and-permitted) from reading a history
to every use. **There is one check for both, not two.**

kelso doesn't judge a service's terms. Whoever answers for an app states what it may be used for, and kelso holds that
line. A verified app id isn't a service's approval of anything.

**Not all of it comes at once.** [The first version](#the-first-version-and-later) is smaller, and says so where it
refuses something. Parts marked *later* are here so that the first stored form fits them.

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
- A credential from before this was recorded gets its app at its next renewal, and no consent.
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
| scopes | what was asked for **this consumer** and granted, and what [the service added](#scopes-that-the-service-adds) if nobody else's sign-in can have brought it |
| time, generation | when the person agreed; the generation is new with each consent. In a pool's store it is the sign-in's; any other store counts its consents itself |
| state | *active* or *withdrawn* |

The workspace's entry allows kelso itself and people's programs. With the workspace's own app it also allows the apps
the workspace has granted, because the workspace answers for its app. A product's entry allows that product and nobody
else.

### Scopes that the service adds

A service may grant more than kelso asked for, or name a scope only when the credential is renewed. Nobody is refused
for that after an ordinary sign-in, unless the scope can be somebody else's:

- **The workspace's entry covers everything its credential can do,** as for a pasted token. There is nobody to protect
  from it.
- **A product's entry gets an added scope only if no other sign-in can have brought it.** Slack, for example,
  remembers what a person granted an app, by whatever connection. The scope is the product's if the client was
  registered for this sign-in alone, as at MCP servers that register clients. With an app that sign-ins share it is
  the product's if the connector's manifest doesn't name it, because then nobody agreed to it through kelso. If the
  connector's MCP server uses that app too, as Slack's does, it isn't the product's: a sign-in there may ask for any
  scope that the server lists. At an MCP server used with such an app, kelso doesn't know what others asked for, so no
  added scope counts. If kelso asked for none by name, each one that the service names is an added one.
- **What stays out refuses with a reason of its own,** `scopes_not_agreed`, and only what needs it: an operation that
  declares such a scope, a raw request, an MCP tool. Signing in again in the same way doesn't change it, and the text says so.
- *Later:* once the host's list names OAuth apps, one that belongs to one product alone needs no such care: whoever
  agreed to it agreed to that product.

Not covered: an MCP server that gives every registration the same client, and two connectors that share one app at a
service which remembers grants, where one names a scope and the other doesn't.

### Another consumer (later)

In the first version a connection has one active entry, and another consumer's sign-in on it is refused with that
reason. From [step 3](#order-of-work) on, only the workspace can sign in again on a credential whose list is empty;
until then such a sign-in works as before. So a sign-in never has to ask for anything on behalf of others yet.

1. A product wants to use a connection that the workspace uses already. The person sees kelso's page, which names the
   product, and signs in at the service **once**. The service's page names only the app.
2. The pending sign-in holds the consumer, **from admitted state only:** in a managed workspace from the enrolment on
   the pool host, elsewhere from the consumer that began it. No parameter of a request, a callback or a completion can
   supply, change or widen it.
3. The sign-in asks the service for what the new consumer needs **and** what the other entries hold, because one
   credential serves all. If the credential has no entries, it asks for all that the credential holds. The page then
   asks the person for the workspace too, and the workspace gets an entry for it. Without one the credential would be
   the product's alone, and the workspace's unbound uses would end. The broker's pending sign-in keeps the two sets
   apart, and kelso's page shows them apart: what the product gets, and what is asked for only so that the others go
   on working.
4. When it ends, the broker checks that app and account are the same and that what was asked for the others was
   granted. It then replaces the credential and **adds** the entry, in one commit. The new entry gets what was asked
   for its consumer, as far as the service granted it, and nothing of the others. If the list has changed meanwhile,
   the broker checks against the new one.
5. From then on both use the connection. Neither needs another consent when the other has used it.

If a check fails, credential and list stay as they were.

For example, A may read mail, and B asks for the calendar only. The sign-in asks for both, but B's entry has the
calendar alone. B can't read mail with it, and can't send raw requests or use MCP tools.

### What an entry can't do

- **It exists only after a sign-in that the broker finished itself.** The gateway can't add one, and no setting or
  permission of the host replaces one.
- **It keeps its own scopes.** If the credential gets more through another consumer, this one doesn't. An operation is
  judged by the scopes its manifest declares; one that declares none is refused. Raw requests and MCP tools can't be
  judged like that, so they need an entry with all scopes of the credential. Both apply where an entry has fewer
  scopes than its credential.
- **It doesn't outlive its ground.** Another app or account, a pasted token, an ended authorization and a
  [take-over](#a-later-take-over) end all active entries. A renewal ends none.
- **It can be withdrawn alone.** Its watches, queued events and kept things end with it, and a mark keeps an old
  backup from bringing it back. The service isn't told, because the others still use the credential. The last active
  entry ends the authorization.
- **A withdrawn entry stays, as *withdrawn*.** Without it, an empty list would look like a credential from before this
  field, which is free for unbound uses. The decision sees the state and refuses this consumer on this connection,
  unbound uses included. The state is kept with the connection, not with the credential: it outlives a replaced
  credential and a deleted one: what needs no credential, such as a file behind a link, stays refused. Only a new
  consent of the same consumer ends it.
- **A newly pasted token is a new consent of the workspace,** if somebody pastes it who may manage the connection. So
  a connector that takes only pasted tokens recovers. It ends the withdrawal of the workspace's entry, not that of a
  product that is a guest there. **In a managed workspace it is the consent of the product that manages it,** the only
  consumer there, and ends that product's withdrawal as a new sign-in does. If the host's list doesn't say which
  product that is when the token comes, it ends nobody's. **The act counts, not the token:** the same one pasted again
  is a new consent too. No consent is a token that an app's request entered, one that was being checked when the
  withdrawal came, or an [old entry](06-broker-protocol-and-grants.md#a-sealed-entry-is-for-one-change) that the
  gateway sends again. *Built.*
- **A staged typed entry in a managed workspace** is its product's consent, bound to that session and generation.
  The broker records it encrypted with the token and its probed identity, without an OAuth app, and renews it only
  when activation commits. A failed, expired or dropped try renews nothing. Ordinary pasted-entry behaviour stays as
  above; the staged path gives no guest product consent and does not establish who owns a Telegram bot.
- **Whoever runs the host can end a withdrawal by entering a token there.** Somebody who may enter a token may manage
  the connection, so the broker takes it for a consent. Ordinary token entry over a managed store's tunnel stays
  refused; the session-bound staged path above relays only ciphertext. The change log on the host shows local entry. A
  token that is nobody's consent, because the list names no product, is stored, and the command says that a withdrawal
  goes on.
- **In a managed workspace a withdrawal doesn't depend on the product's name.** There is one consumer. So where a
  credential doesn't say whose it is, as a pasted token doesn't, any product's withdrawal refuses its use, also when
  the host's list names another product since. A new token ends all of them. The workspace has no consent there that
  could be withdrawn, and the command refuses it.
- **A restore needs the withdrawal again.** The state lies in the broker's store, and an old copy of that file doesn't
  have it. So a withdrawal names the generation up to which it holds, and can be repeated: the restored store then
  refuses that consent and gives none of those generations again. Who remembers it outside the store and repeats it
  comes with [step 5](#order-of-work). **Until then, restoring an old copy brings an old consent back,** unless the
  operator repeats the withdrawal: the command that made it prints the one to run again.
- **The operator lists and withdraws entries on the broker's host.** *Built:* `kelso-broker consent list` shows each
  credential's entries with their state, and `consent withdraw --connection <id> (--product <id> | --workspace)`
  withdraws one consumer's, up to the newest number given so far or the one in `--up-to`. That includes sign-ins and
  tokens under way. It works for a credential that doesn't open too, stands in the change log, and isn't open to the
  gateway. What the last active entry's withdrawal ends, and erasing what came with it, are step 5: until then the
  credential stays, and the check refuses its use. In a broker pool both commands work on one workspace's store.
- **A managed workspace has one entry,** for its product.
- A slot with a credential of its own has a list of its own.

**A pasted token** brings no consent for a product that is a guest in the workspace. The paste is the workspace's
consent, or in a managed one its product's, to **everything the token can do there,** so nothing is refused because its
scopes aren't known. The decision takes it from the token itself, and only the withdrawal of whoever's consent it is
stands against it. For a [bound use](#permitted-use) it counts only with an own app, verified
or stated by an owner.

A credential whose list is empty, such as one from before this field, allows nothing for a [bound use](#permitted-use).
For every other use nothing changes. **Only the workspace can sign in again on it,** as on a pasted token: a product's
sign-in would take it from everybody who uses it. Once the workspace withdrew, a product may. *Built.* No app could
begin a sign-in before this rule, so no credential lost the workspace that way. A managed workspace has one consumer and
needs no such rule.

**A credential with entries for products only is theirs alone,** unbound uses and raw requests included. The person
agreed to that product and to nobody else, and [later](#another-consumer-later) can agree for another too. A
withdrawal doesn't open it either. An entry that was withdrawn from an earlier credential says nothing about whom the
present one is for.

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

The gateway derives the consumer from its own records and signs it into every grant. *Built:* it names kelso itself, a
person's programs, or the app by its id. The [receipt](12-audit-log.md#the-receipt) and the log's entry repeat it, and
reconciliation compares the two. An app's watch has a source of its own that names the app; one that names nobody is
that of the workspace's people and their programs. The receipt of a poll names nobody: its source does. The calls
at a browser provider ([38](38-browser-sessions.md)) name nobody yet. The broker finds
the app's product in the host's list, so far only when a sign-in begins. A grant names nobody when the gateway doesn't
know for whom it is. A broker that doesn't announce that it takes the field everywhere (`consumer_protocol` 2) gets
grants without it and records no consent.

| Record | Consumer |
|---|---|
| a signed-in web session | **kelso itself** |
| a token of the CLI or `kelso mcp`, an access token, a token of a public or self-registered client, and every agent derived from one of them | **a person's programs**. Nobody can tell which program holds such a token |
| a token of an [agent of the workspace](05-identity-and-tokens.md#agents-of-the-workspace), and its helpers | the same, **a person's programs**: what the workspace's entry allows, and nothing once it is withdrawn. That no person stands behind it makes it no consumer of its own |
| a token issued with a managing app's key, and what it derives | the **product** that the host's list names for this managing app |
| a token of an app registered in the workspace, and its agents | the product that the host's list ties to this app id; without an entry, **another product** |
| anything else | *unknown*: refused for a bound use |

- **The host ties registrations together.** A product may have a managing app and ordinary registrations. Only the
  host's list says that they belong to one product, never an equal name or client id.
- **No request can name a consumer.** Token exchange keeps the consumer of the token it starts from, however deep.
- **It is carried unchanged** through renewals, stored approvals, sources, subscriptions, queued events, kept items,
  call records and receipts. A queued event belongs to its subscription, and that to one consumer. A file handle needs
  no name of its own: the grant of the download names who fetches it.
- **An app is part of a source's key,** so that one product's watch never feeds another's. Until the host's list is
  asked, two apps of one product have two sources. The generation of its entry joins the key with [step
  4](#order-of-work), when the gateway learns of entries.

## The host's list

A small list on the broker host. No API route, owner, managing app or agent can change it. *Built* are the products:
`kelso-broker host-list apply --file <file>` replaces the list, `host-list show` prints it, and the gateway is told only
whether the broker is [hosted](#standalone-or-hosted). An app stands in it once.

```json
{"hosted": true, "products": [{"id": "planner", "name": "Planner", "managing_app": "app_…", "apps": ["app_…"]}],
 "own_apps": [{"service": "slack", "use": "history", "rests_on": "…"}]}
```

**`own_apps` opens a use to the organisations' own apps** at one service, for their own people and agents, on a hosted
install. Without an entry it is off there, if the service [ties it to the app](#permitted-use). `rests_on` says in a line
what whoever runs kelso goes by, and stands in the change log with the list. `history` is the only use so far. An
installation that somebody runs for themself needs no entry. A broker from before this refuses a list with the field.

**A product's id stays for good; its name may change.** Consents name the id: under another one the product is another
consumer, and its own people can't sign in again on their connections. `host-list apply` warns of that, and says how
many sign-ins it concerns. A withdrawal names the id too, so it stops holding for an app that leaves the product: the
command counts those as well. The list belongs to one broker, so a host with several applies it on each.

**A broker pool has one list for all its stores** (`kelso-broker pool host-list`). It always counts as hosted. A store reads it
whenever it needs it and takes none of its own, so a change counts in every store at once; each writes every change into its own
change log, in order. One that isn't in use, or couldn't write, catches up when it is opened or the list is applied again. A new store isn't
used before it has written down with which list it begins. The pool
keeps the last 100 changes for that; a store that missed more has an entry with the code `changes_missing` in their place. The
command asks the stores in use whose sign-ins the change concerns, and says how many it couldn't ask. It waits 15 seconds for them
in all. If somebody else changes the list while it asks, it asks once more, and then gives up without a change.

An app that the list doesn't name is recorded without a consent. It is another consumer than anybody who has one, so its
sign-in on their credential is refused like a listed app's. Only a gateway that doesn't say who begins, because it is
older, can still replace such a credential. Today an app's token can't begin a sign-in at all, because no app gets the
scope for it.

| Entry | Holds |
|---|---|
| App | service, client id, expected app id, at Google the project; shared, or the product it belongs to |
| Product | its id, its managing app, its ordinary registrations |
| Permission | app, consumer, ability, and which authorization of the service it rests on. For a product's app also that the product asked for it |
| Setting | the host's values for [limits that have a switch](#limits-and-their-switches) |

From [step 3](#order-of-work) on, a sign-in that comes back with another app than the expected one is refused; until
then the broker only records the app that came. Changes to the list are in the broker's change log. How products are
taken on, how their secrets are entered and which callback address they use comes later and doesn't change these
entries.

## Standalone or hosted

An install that somebody runs for themself is **standalone**. A gateway and brokers that serve other people's workspaces
are **hosted**. The difference matters for a credential whose app is unknown.

- The host sets the mode **on the broker only**, with `"hosted": true` in its [list](#the-hosts-list). The broker tells
  the gateway in each state report, so that a change counts at once. The gateway has no setting of its own that could
  differ. *Built.*
- Each broker of a hosted install is set to hosted. So it refuses also when the gateway doesn't check. A store of a
  broker pool is always hosted.
- **What isn't known counts as hosted:** a list that can't be read, a broker that hasn't reported yet, a value the
  gateway doesn't know. Only a broker from before this setting counts as standalone, because it can't be hosted.
- A workspace that connects a broker of its own to a hosted gateway sets that broker's mode itself. Its credentials and
  apps are its own then.
- The default is standalone. **There nothing changes:** no question, no refusal, no new sign-in, pasted tokens
  included. App and consents are recorded, but refuse nothing. **So the promise that a credential for one product is
  used for nobody else is one of a hosted kelso.** Who runs kelso for themself decides about their own apps, also over
  an entry for one product only. The one exception is a *withdrawn* entry: its consumer stays refused, and so does one
  that isn't known while there is such an entry. Nothing is withdrawn unless somebody does it, and a new sign-in or a
  newly pasted token ends it as on a hosted install. Removing a connection does what it does today. Ending the access
  at the service and erasing the log are choices there, and [off](#four-different-acts). Only reading a history
  follows [39](39-long-reads.md#possible-and-permitted) in both modes.

## Permitted use

This is the rule on a hosted install. The order matters:

1. **Is the use bound?** The manifest says it for the service, and at Google also the credential's scopes and the route.
2. **If it isn't,** the workspace's policy decides, as today. No verified app, entry, statement or new sign-in is
   needed for a credential without entries, or with one of the workspace. A credential with entries for [products
   only](#what-an-entry-cant-do) is refused to everybody else. Where a consumer has an entry it keeps to the entry's
   scopes, and one whose entry is *withdrawn* is refused. So a GitHub connection from before, a pasted GitHub token
   and a credential for the calendar alone go on as they are. A consumer that isn't known can be any of them, so it
   gets no more than every entry on the credential gives.
3. **If it is,** `authorized_for` must have an entry for the consumer that covers the use. The host's permission comes
   on top and never replaces it. If a credential was authorized for product A and the host allows products A and B, B
   is refused until the person consents to B.
4. **Then the table decides:**

| App | Consumer | Operations, raw requests, MCP tools, events, files | History |
|---|---|---|---|
| Shared | kelso itself | yes | off; the host permits it per app |
| Shared | a person's programs | [yes, unless this service and use isn't cleared yet](#a-persons-own-agent-and-a-shared-app) | off; the host permits it per app |
| Shared | a product | not available; the host permits it per app and product | off; permitted separately |
| Product app | the same product | yes | off; the host permits it per app |
| Product app | anybody else, kelso itself included | not available; the host permits it per consumer, if the product asks for it | not available |
| Own, verified | the organisation itself: its people, their agents, kelso | as today | off until the host [opens it](#the-hosts-list) for the service ([39](39-long-reads.md#possible-and-permitted)) |
| Own, verified | a product | as today | off; nothing turns it on yet |
| Unknown | anybody | refused until an owner [states](#an-app-that-isnt-known) that it is the workspace's own app | the same |

**Which uses are bound** stands in the manifest:

- **Slack:** every use.
- **Google:** every use of a credential that holds a scope Google restricts, Drive's included, or any Gmail scope,
  sending included. Calendar isn't bound. On a credential that holds both, a request is free only if its **route**
  proves that it is Calendar's. An operation's name isn't proof, and a raw or MCP request that can't be placed is
  refused. Google calls sending alone sensitive, not restricted. So the host can free the route that only sends for
  outside products too; then it counts like Calendar, for everybody, and a
  credential for one product only stays that product's there too.
- **Others:** none so far.

*Not built yet* for Google: its manifest binds no use, so the switch below holds nothing back there. Until it does, a
host shouldn't offer a shared Google app with mail scopes or Drive's restricted ones.

*Built* for a history, where the manifest says it:

```yaml
tied_uses: [history]
```

A tied history needs permission for a shared or product app, and for an outside product through a customer's own app.
The outside-product decision is separate from the organisation's own use; this version has no way to enable it through a
customer's app. The manifest declares the use alone, without fields for fixed rules or an owner's statement that isn't
implemented. Lint (`tied_use`) refuses a use it doesn't know or one that stands there twice.

An organisation's own work through its own app needs no owner's statement. Hosted own use is a separate decision of the
operator's list, closed until that service and use is opened. Unknown apps on a hosted installation stay refused; the
owner's statement remains future work. Missing or unreadable broker state says that kelso doesn't know yet, and asks to
check whether the broker is connected, without advice to change permission settings. A known own app with a closed switch
names the operator; an unknown app names its unknown ownership first, even if the switch is closed.

**What Slack says** (read on 2027-01-01):

| Source | What it says |
|---|---|
| [conversations.history](https://docs.slack.dev/reference/methods/conversations.history), [conversations.replies](https://docs.slack.dev/reference/methods/conversations.replies) and the [change of 2025-05-29](https://docs.slack.dev/changelog/2025/05/29/rate-limit-changes-for-non-marketplace-apps/) | new apps and new installs after 2025-05-29 outside their own organisation, without Marketplace approval, get one request a minute and at most 15 messages per call. Older installs, apps in their own organisation and Marketplace-approved apps keep Tier 3; the history maximum is 999, replies 1,000 |
| [Distribution](https://docs.slack.dev/app-management/distribution/) | internal apps are installed in the workspace or Enterprise organisation where they were created |
| [API terms](https://slack.com/terms-of-service/api), "Commercial Distribution", in effect since 2025-10-10 | distributing an app commercially needs a separate agreement, also where customers get a custom app or a template for one that connects to a product. That doesn't apply if the app and what is connected to it were created for use only by a single third party |

**Slack's rules and kelso's caution are separate.** The sources above distinguish organisation-only apps from commercial
distribution and give them different limits; they do not require extra Slack permission for every hosted use by an
organisation through its own app. Closing hosted own histories until the operator opens `own_apps` is kelso's own cautious
default. Slack's commercial-distribution rules apply to outside products also through customer-created apps. The separate
outside-product decision keeps that use closed here until product permission can be represented. "Slack: every use" above
is kelso's classification for later enforcement, not a claim that Slack asks for extra approval for each ordinary read.

### A person's own agent and a shared app

**A person may use an agent of their own through kelso's shared app.** That is an ability kelso is meant to have, for
every service. No rule here forbids it in general.

It is switched off **for one service and one use** only where it isn't certain that the service permits it, and until
that is cleared. A new connector doesn't start switched off because another one is.

| Service | Use | Now |
|---|---|---|
| Slack | all | off until cleared |
| Google | with the scopes Google restricts: reading and changing mail, Drive's restricted ones | off until cleared |
| Google | the rest, sending mail and Calendar included | on |
| others | all | on |

- Microsoft's terms ask for the person's express and specific permission. The page before the sign-in asks for it
  ([32](32-mail.md#what-people-learn-before-they-sign-in)); no use is switched off.
- The host's list holds these switches. Turning one on names what the clearance rests on. It needs no release.
- On a credential that also holds a restricted scope, a request is let through only if its route proves that it needs
  none.
- While a use is off, the page and `abilities` say so before the sign-in, and name the way that works: an own app.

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
- **It says whose the app is, and is never a consent.** With it a credential works as one of an own app does: for whom
  its entries say. Only one that has no entry of its own at all, as from before this field, works for everybody whom
  the workspace allows. A credential for product A stays A's.

## Where it is decided

**One pure function** decides. It takes the credential's app and `authorized_for`, whether the use is bound, the
consumer, the use, the host's entries and the mode, and answers *allowed* or a reason. It reads and stores nothing.
*Built* as `pkg/appuse`. Broker and gateway use the same code, at two kinds of place:

| Before a request leaves | Before content is handed out |
|---|---|
| broker, a call: after the slot and the route are known, with that slot's credential; again after a renewal that changed it | answers of calls, also waited, repeated and recovered ones |
| broker, a watch: every request of a poll, the first of a new source included, and each streamed event | previews of approvals and releases, released values |
| broker: uploads, downloads, mail, listing MCP tools | images, file handles, staged files |
| broker, a sign-in: when it begins, so that nobody agrees to something that is refused afterwards | event queues: list, wait, stream, dead letters; MCP resources |
| gateway: before an approval is made, before signing, when a held call runs | withheld and kept items; the log with its content, in the API |

- **The places are a table in the code.** Every operation and every internal reader has a row, and a test fails for one
  without. So a new way out is thought about when it is made. *Built:* in the broker each function that opens a stored
  credential, builds a request, dials or hands events on either asks or has a reason why it doesn't. In the gateway each
  function that opens something sealed has, each that seals something or holds a call says what it came by, and each
  operation of the API and each MCP tool has its place.
- **A source is never refused as such.** It says that it fails with `use_not_permitted`, and goes on by itself once
  somebody agrees again. An event for a consumer that may not have it is dropped, and the source's next batch reports a
  gap. The others on the same stream go on. A batch is decided when it is made: one that waits for the gateway's
  confirmation is sent again without another question.
- **Exceptions with rows of their own:** renewing, revoking and destroying a credential, and ending [kept
  drafts](09-connectors.md#items-kelso-keeps-alive). They give nothing to a caller. *Built:* the broker knows the end of
  a kept draft by its operation (`keep.end` in the manifest), which looks for the draft under its own grant. The
  request names the recorded draft, and the broker answers [for that one alone](09-connectors.md#watch-specs): whether it is
  there, and when it posts, never a text. Every other read, every renewal and raw request stays refused. **What the broker
  can't check** is that the draft is one of kelso's: that is the gateway's record, and the broker has no list of them. The
  gateway deletes the draft when its renewal is due, and reports what was confirmed for every recorded part. A page
  that cannot be faithfully projected is a failed deletion: the record stays for another try and the person is told.
  A missing part has an uncertain past, including a pending copy that may never have been made. Consent given again
  before a later try keeps the draft.
- **Older versions.** The new fields come with a protocol number in both directions. A gateway sends no bound use to a
  broker that doesn't know it, and a broker refuses a bound use without the fields. It has no fallback.

**What the gateway has already** (*built*). It goes by what the connection's broker reported last: for each slot for whom
people agreed, for which scopes, and who withdrew, with the gateway's own app ids and without a name from the host's list,
and which slots hold a credential.

- **The last report holds** also while the broker is offline. A report that comes late changes nothing, and neither does
  a broker from before this, or one that can't read its list or a credential. A slot of which no broker said
  anything refuses nobody, so an own app or a pasted token that nobody withdrew costs no question and no step.
- **Two things withhold it: a withdrawal, and a credential for others only.** It was fetched while that was permitted, and
  stays until whoever it was fetched for takes the consent back, or until the slot holds a credential to which people
  agreed for others and not for them. The second counts only where consents are needed, so not in standalone mode. What else
  refuses them a new call, such as more scopes than were agreed to or a change of the host's list, takes nothing away.
  Where the list no longer says whose an app or a consent is, they may belong together. The function has a mode of its own
  for this, so that a call that was made isn't taken for one that doesn't say what it needs.
- **A withdrawal outlives its connection.** With the connection's record the broker forgets who withdrew. The gateway keeps
  what was reported of a connection that its broker no longer has, or that is removed: deleting it is nobody's consent.
- **The consent of the consumer for whom the content was fetched counts**, not that of whoever reads it. So kelso keeps
  with a held call, a result, a withheld value, an event and a log entry which consumer, and which slots of the
  credentials, it came by, and refuses to keep or to hand out content without that.
- **The slot is the one that brought it.** An MCP session uses the sign-in for its server, or the connection's own
  credential while there is none, and the broker says which it was. What a later call would use doesn't matter. If a
  broker doesn't say, each slot that it may have been counts. A reported slot the connection can have counts even if
  the gateway didn't predict it: their manifest versions may differ. An unknown slot leaves the predictions alone.
- **A service question and its retained result keep that origin too.** The human question is visible only after the
  existing kept-content check and the person's current content profile permit its exact words. Resuming the call checks
  the original actual sign-in's consent before any response or later step. The result is workspace-sealed and readable
  only by its requesting agent, through the same checks as other kept content; withdrawal withholds it without consuming it.
  A question still open at a withdrawal is cancelled, because no answer to it could be sent.
- **A call to come needs everything that the broker asks for**, by the first of its slots that holds a credential. That is
  decided before anybody is asked, before signing, and once more in the transaction that records a yes: somebody may have
  withdrawn in between. A no is always recorded. Of an approval from before the gateway kept what its call needs, only the
  withdrawal is asked; the broker decides the call.
- **Withheld, not erased.** Once somebody agrees again, it is there again. Only events are dropped, as at the broker.
- **It is seen.** Nothing looks empty instead. A call and its answer are refused with the reason and who can change it. An
  approval and a log entry have `withheld` with both, in place of the content, and a queue gives a
  [gap](23-events-and-watches.md#the-queue) that says so. Such an approval can't be signed, only denied.
- **The log isn't changed**, and still verifies. What stays of an entry when its content is
  [deleted](12-audit-log.md#what-stays) is shown. An entry that names no consumer, as one of kelso itself, is shown
  whole, and so is the operator's export on the gateway's host and what goes to a log sink: an export must hold
  every body, or nobody can check it.
- **A withdrawal counts here once the broker has reported it**, which it does at once while it is connected. Today one is
  made only on the broker's host. If a person can order one through the gateway later, it counts at the gateway from the
  order on.

`serve --raw-off` stays as a further switch of the operator. It works in the gateway only and leaves MCP tools open.

**The refusal** is `use_not_permitted` (403), as in [39](39-long-reads.md#possible-and-permitted), before anything is
sent and before anybody is asked. New reasons:

| `reason` | Meaning | Who can change it |
|---|---|---|
| `not_authorized_for_consumer` | the person didn't agree to this consumer, or not to this use | the person, by signing in for it, or by connecting the account separately if the credential is another consumer's |
| `scopes_not_agreed` | the service [gave the credential more](#scopes-that-the-service-adds) than was agreed to for this consumer, and the use needs that or doesn't say what it needs | the person, by signing in in a way that asks for it, if there is one; signing in again in the same way changes nothing. Another app of its own does too |
| `signed_in_to_read` | in a managed workspace, the person [signed in only to read](37-managed-workspaces.md#choosing-how-a-person-signs-in), and the use changes something | the person, by signing in again in a way that writes |
| `shared_app_outside_product` | the host hasn't permitted this use of the shared app | whoever runs kelso |
| `app_of_another_product` | the app belongs to another product | whoever runs kelso, if that product asks for it; otherwise use another app |
| `own_app_not_enabled` | a history through an own app isn't [open](#the-hosts-list) at this service on this hosted install | whoever runs kelso; on an installation of one's own it works already |
| `own_app_outside_product` | on a hosted install, a product asks for a history through an app that isn't its own | nobody yet |
| `app_not_verified` | the app that made the credential isn't known | no setting in this version states ownership; the owner's statement is future work |
| `broker_state_unknown` | kelso has no broker report yet, or the broker couldn't read the app-use state | check whether the broker is connected and wait for its report; no permission setting to change |

**If the host's list can't be read** and the use would be refused, the answer is `store_unavailable`, not a reason: only
the operator can help, and the text says so. **In a managed workspace the list decides who the product is.** If it
names none or another one, a credential that somebody signed in to for the first is refused, although nobody withdrew.
So naming another product starts anew: the old credential is deleted, and a person signs in again.

**What is missing makes the answer stricter:** a mode that isn't set is hosted, so the caller turns "not set" into
standalone. A list that wasn't read, an app without its service, and one that can't be compared with a listed app of the
same service, because each shows only the other name, count as not verified. A consumer of any other kind isn't known.

If both the table and the missing consent refuse, the reason is the table's, so that nobody signs in for something
that is refused afterwards. For a history the reasons of [39](39-long-reads.md#possible-and-permitted) are added.

The answer never names another product. `abilities` on a connection, and in the list of what a managing app can offer,
say the same before anybody signs in. For an empty managed pool store, the broker's existing consent report also
carries [sign-in offers](37-managed-workspaces.md#oauth-apps), chosen by its host: connector, authorization, whether the
app is the product's or shared, or `no_oauth_app`. It sends no new client id or product name. Unknown reports grant no
availability, and these offers do not replace the per-credential use decision.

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

### Four different acts

The whole-authorization choices and separate secret job below describe the later phase; the pooled workspace-deletion
first step is defined under [Revoking at the service](#revoking-at-the-service).

| Act | What it does | What stays |
|---|---|---|
| **Take away** an agent's or app's access | it can't use the connection any more; a product's consent can be withdrawn with it | the connection, for everybody else |
| **Disconnect** in kelso | nobody uses the connection any more | the authorization at the service |
| **End the authorization** at the service | the service no longer accepts it | what kelso stored |
| **Delete** the credential and its data | kelso no longer has them | the authorization at the service, unless it was ended |

One page can offer several together, but each has a state and a result of its own, in the page, the API and the
record. An act never claims another: "disconnected" doesn't say that the service ended anything.

**When disconnecting also ends the authorization at the service:**

| | Default |
|---|---|
| The provider demands it | yes |
| No other use is disturbed | yes |
| Another connection here still uses the same authorization | not yet; the last one that goes ends it |
| Own app, and other tools may use the same authorization | **the person chooses.** kelso can't see such tools, so the page says what else would stop. Without an answer it isn't ended, and the result says so |
| Standalone | as today: offered as a choice, not done by itself |

For shared and product apps kelso knows the uses in its own stores, and the host states others when it adds the app.

**Deleting never gets in the way of ending.** If both are asked for, or a connection, a workspace or a broker's record
is deleted while an ending is under way, the credential goes to the [job that ends it](#revoking-at-the-service). No
call can use it from that moment. The job survives a restart and doesn't need the deleted record or the workspace's
store.

This section is about services with bound uses, and about others as far as somebody chose to end or erase.

### The steps

**Current pool support:** OAuth apps can be offered from a pool. Calls, polls and background reads share the
app's rate by service workspace and method group when the app is known; connections whose app cannot be learned take no part in that shared count ([37](37-managed-workspaces.md#oauth-apps)). Socket Mode content is unavailable in a pool. Signed lifecycle
events, an index of installations across stores and durable uninstall fences are later work, as are the steps
below. Slack itself refuses old tokens after an uninstall. On each store's next call `token_revoked`,
`account_inactive` and `app_uninstalled` are credential failures and its connection is shown as having no access,
just as on a single broker; a new installation supplies new tokens. Ending access in one store never uninstalls
the shared app or revokes the tokens of the other stores.

**Open for both a single broker and a pool:** kept answers aren't rechecked with Slack on every retrieval.
`gateway/internal/pipeline/approved.go:mayHave` decides whether local policy and consents still permit handing
them out. An uninstall alone doesn't erase those answers or update every store before its next call. Erasure
on the service's word comes with its signed lifecycle events and the storage work below.

| Signal | What ends |
|---|---|
| Slack [`app_uninstalled`](https://docs.slack.dev/reference/events/app_uninstalled/) | every credential of this app in this Slack workspace, in all workspaces here |
| Slack [`tokens_revoked`](https://docs.slack.dev/reference/events/tokens_revoked/) | those of the users and bots it names |
| a refused renewal (`invalid_grant`), or a refused credential that a check confirms | this credential. It doesn't prove that the app was removed |
| somebody [deletes the credential](#four-different-acts) or ends the authorization, or the last consent is withdrawn | this connection |

1. **Mark.** Written first, and once: app or project, installation or account, slot, generation, the event's id, and
   until when the ending is tried. It survives a crash and is applied again after a restore. A signal about an older
   authorization never touches a newer one. Where the order can't be told, the credential is checked first.
2. **Fence.** This generation gets no new use, and nothing that comes late is written: no answer, event, approval or
   renewal.
3. **Settle and end drafts,** in the order that deleting a workspace has: first every call that can still make a
   draft, then the drafts. This has a fixed, short time. What can't be ended in it is named in the record, and isn't
   tried again.
4. **Erase** [what may not stay](#what-may-stay-afterwards). This never waits for the service: a slow ending keeps one
   secret longer, not the content.
5. **Revoke,** if the authorization [is to end](#four-different-acts) at the service, then **destroy** the credential.
   If it isn't to end there, destroy it at once. Steps 4 and 5 run beside each other.
6. **Write the outcome.**

If the credential is dead already, steps 3 and 5 record that. For the person the connection is gone after step 2,
whatever follows.

### Revoking at the service

#### First step: pooled workspace deletion

This step records manual revocation guidance and attempts independent GitHub tokens. Only a workspace
in a broker pool gets an ending order. Ordinary store replacement and standalone brokers keep their existing behavior.
A pasted credential, an old credential without issuance provenance, or a token with a refresh pair is not revoked.
Only GitHub's single-token endpoint is eligible, for a token obtained by this broker's exchange for this connection.
Google and Linear end a wider authorization; Slack may reuse a token. GitLab and Notion do not yet have a sufficiently
established exclusive-token contract here. They, and every other service, get no request and name their manual page.
No message depends on whether another workspace uses an app or account, or hints that one does.

Each release manifest has `end_access.page` and `end_access.instructions`, a public page and one plain sentence.
GitHub alone also has `end_access.single_token`: `kind: github_app_token` and the fixed URL
`https://api.github.com/applications/{client_id}/token`. This recipe means DELETE, app client Basic authentication,
a JSON `access_token` body and confirmation only on HTTP 204. It never uses the grant-wide endpoint. The address comes
from the release, never an order; the broker's ordinary outbound checks still apply.

After calls and drafts settle, the workspace store is marked `ending`, with an absolute deadline. From that mark it
serves only ending: no calls, reads, watches, late writes or ordinary renewal. The store itself holds the credential
and the mark; there is no separate secret job, owner register or gateway deadline witness. The broker operator sets
the time, seven days by default. None means one attempt of at most ten seconds; a crash during it gives `not known`.
Retries and restarts keep the mark's deadline. A restore from before the mark starts a new time: it can only retain an
unused, sealed credential longer for the operator who restored it, and cannot affect a newer authorization.
The store is destroyed when the ending finishes or the time is over; deletion waits at most for that time.
Existing store confirmations, epochs, former-store handling and lost-pool settlements stay in force.
The existing `RemoveStore` order carries `PURPOSE_WORKSPACE_DELETION`; absent or unknown purposes mean remove only.
This includes former stores removed by a workspace deletion. The first purpose wins: a store already being removed
for replacement or another reason is not upgraded to ending. Removal is recorded in the existing pool register before
the ending mark is written; a crash between those writes removes only on restart, without inventing an ending order.

The pool host sets `service_ending_for` in its `broker.json` before starting `pool run`: absent means seven days,
`"none"` means the one ten-second attempt, and a positive Go duration such as `"24h"` sets another window. Changes
apply only to newly marked stores. Each request gets at most ten seconds and never outlives the mark's deadline;
transient failures retry with exponential delay bounded by that deadline. GitHub rate-limit refusals, including
403 responses identified by its headers or documented secondary-limit wording, use the shared connector parser.
`Retry-After` or the exhausted primary limit's reset time sets the next try (capped at one day,
a minute when no usable advice exists), capped by the store deadline. Other 403, 404 and 422 responses are final refusals. A lost answer followed by a refusal stays
unknown, because the first request may have ended the token. Only a later affirmative confirmation can establish success.
New exchanges record provenance inside the encrypted token bundle, never a token fingerprint. Old bundles lack it.
The OAuth app secret must already permit the recipe's origin as well as its token endpoint: entering a GitHub app
with `pool oauth-app set` records both. Existing secret destination pins are never widened silently; without that
permission the broker sends no request and leaves manual guidance.

Terminal per-connection results travel with the existing `StoreRemoved` confirmation and stay in the pool's existing
removal tombstone for replay. They hold no account name or credential. The gateway temporarily keeps them with
present and former store confirmations, under the same epoch locks; the outside note reduces them to service counts.
The seal clears these temporary connection references, and a later replay cannot add them back. An inventory too large
for the existing frame limit omits optional outcomes and is unknown; it never holds up destruction confirmation. A returned store
before the seal requires a fresh confirmation, and stale or missing results cannot establish that access ended.

The terminal result is `ended`, `not ended` or `not known`. Only the service's affirmative confirmation gives `ended`;
an error or a lost answer never does. Replaying a request is allowed only because this endpoint names the independent
old token and cannot affect a newer authorization. A new sign-in therefore neither stops this ending nor waits for
app/account locks; there is no post-sign-in probe or broad-revocation warning for it. No fingerprints or ownership
registry are needed: proven broker issuance for this connection, without a refresh pair, is the eligibility test.

The deletion record and app response follow [37 Access not ended at services](37-managed-workspaces.md).
Individual disconnect controls and whole-authorization ending remain later work.

#### Later: ending a whole authorization

The following broader machinery protects other uses and newer authorizations when a request can end more than one
token. It is not required by the independent-token step above. App ownership and authority must be established before
such requests are enabled; a broker setting cannot waive another person's protection.

Google's [OAuth policies](https://developers.google.com/identity/protocols/oauth2/policies) ask apps to revoke tokens
they no longer need and then delete them; that does not authorize ending other clients' access.

- **Out of use at once.** After a removal or a deletion no call, watch or renewal for one can use the credential. If
  the service can't be reached or fails, the broker keeps it, sealed, **for ending the authorization and nothing
  else.** Drafts are done with before, so no cleanup can ask for it either. What is kept is a record of its own: the
  secret, what a renewal needs if the service demands one for the ending, the app, the account, the end of the time,
  and what the last try gave. Nothing in the broker can send another request with it.
- **For up to 7 days,** with growing pauses between the tries. Whoever runs the broker can set another time. Its end
  is stored with the mark and never starts anew: not with another try, a restart or a restore. Each try has a short
  limit of its own and must fit into what is left.
- **It is destroyed by the first of these:** the service confirms the end; the service says definitely that the
  authorization is already gone, which an expired access token doesn't prove; the time is over; or somebody who may
  delete the connection says **"destroy it now".** The page says before that kelso then can't end the access any more.
- **A lost answer isn't a success.** The next try finds out, or the ending stays uncertain.
- **Once a newer authorization is stored, kelso sends no further try for the older one:** not after a pause, not from
  another workspace of the pool, and not after a restore.
  - A new sign-in doesn't wait for an ending. The page says before that it stops the ending.
  - Tries for an app or project take turns with sign-ins there, from exchanging the code until the service has named
    the account. Before that nobody knows the account, and a hint in the request doesn't count. This lasts for a few
    requests, never as long as the person takes or the days of the ending.
  - The commit that stores the new credential destroys the old one that was kept. From then on the new connection is
    the one that ends the authorization. If the sign-in is refused, the ending goes on.
  - The new credential is checked once it is stored.
  - After a restore no try starts before the newer authorizations of this app or project and account are known, in all
    stores of the pool. Where that can't be told, there is none, and the ending becomes `could_not_be_ended` when its
    time is over.
- **What kelso can't promise:** a try that was sent before, and whose answer was lost, may still be carried out by the
  service later. It can then end the new authorization too, even after its check. kelso can't call it back or see it
  coming.
  - If such a try is open in this workspace, the page says so before the sign-in: "An earlier request to end this
    access has had no answer. It may still end the new access. Then you have to sign in again." If it is open in
    another workspace of the pool, kelso knows that only once the service has named the account. Then the page says
    after the sign-in that the service may still end this access, and nothing about where that comes from.
  - If it happens, the next request is refused by the service, and the connection asks for a new sign-in as for every
    dead credential. The page and the record add that an earlier ending may be the cause, and since when it was open.
    For that kelso keeps the fact and the time, not the secret.
  - Nothing is reported as done that the service refused. The person signs in again.
- **The record also says what the last try gave:** `revoked`, `refused` or `unknown`; `not_attempted` with the reason
  if kelso didn't try.
- **At Google a revocation ends the person's tokens for the whole project,** also those of [its other
  clients](https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke). So kelso doesn't revoke
  while another live connection uses the same project and account; at Slack, the same app and account. kelso can't
  know of clients outside the host's list, and says so when an app is added.

### What the person sees for a whole authorization (later)

The page, the API and the record show the state as it is:

| State | Meaning | Shown with it |
|---|---|---|
| `ending` | the broker is still trying | since when, until when, how to end it at the service by hand, and "destroy it now" |
| `ended` | the service confirmed it, or said that it was gone already | when |
| `could_not_be_ended` | the time ran out, the credential was destroyed before, or the authorization is still or again in use | which of these, that the access may still exist, and how to end it at the service by hand |

In each state the connection is gone from kelso already. Another workspace that uses the same authorization is never
named. The last state outlives the connection, the workspace and the broker's record, and a restore doesn't turn it
back.

Only an answer or a signal of the service gives `ended`. If the person says that they ended it by hand, the record has
that as their statement, and the point is closed. The account's name stays only as long as the point is open. For a
deleted workspace the point is the host's.

### What may stay afterwards

After an app was uninstalled or an authorization ended, **only operational data stays, and only as far as it may be
kept. What came from the service goes.**

- **Goes:** content of the service in queued events, withheld and kept items, previews, summaries and evidence of
  approvals, files, call records and the log. Ids and names from the service count as its content where they must be
  deleted.
- **May stay:** that a call happened, when, who decided and the result. A hash or a value derived from content isn't
  harmless by itself.
- The rest of the log stays, and stays verifiable.
- An open write keeps its bare outcome until its time is over, so that a repeat can't send it twice.
- Backups are part of the requirement: the operator states when they run out. kelso can't promise anything about
  exports and what a caller stored.
- For its own app the organisation answers itself, so an owner may choose to keep the log's entries whole. On a
  standalone install that is the default, as today.

This is the requirement only. How storage, the log's hash chain, backups and retention meet it is [proposed in design
12](12-audit-log.md#deleting-content-while-the-evidence-stays).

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

## Several authorizations for one account (later)

One account may rightly have several: through a shared app and a product's own, or through one app for different
purposes. Consumers of one app share [a credential](#what-the-person-agreed-to). For the rest there can be several
connections to one account. Today the broker
[refuses](06-broker-protocol-and-grants.md#account-pin-and-the-account-index) the second one, so that nobody gets
round a ceiling with it, and it goes on doing so until everything below is built. **That protection stays, but it
belongs to the account and not to the first connection,** as [in a
pool](37-managed-workspaces.md#the-account-keeps-its-limit):

- **The broker keeps a limit for each account.** At first it is the ceiling of the first connection. Each connection
  may do what its own ceiling and the account's limit both allow, checked at every request.
- **A further connection within the limit** needs no special permission. It can't do more than the account could
  before, so a gateway gains nothing by making one.
- **One that shall do more** widens the account's limit. That takes an owner's confirmation with a passkey the broker
  pinned, or the operator on the broker host. It names the account, all its connections, and what the account may do
  afterwards. The ceilings of the other connections stay as they are.
- **A lock holds for the account.** So does a limit that somebody sets for the account. Whoever narrows only one
  connection is shown what the account can still do through the others, and can narrow the account instead.
- **Disabling or removing a connection doesn't free the account from its limit.** One that the broker host disabled
  stops the account until the host says otherwise.
- **Rates and calls at the same time are counted once for the account,** not once for each connection. The account is
  the one the service names, with its server, never an e-mail address or an OAuth client.
- Each polls for itself, and ending one authorization may end another; the page says so.

In a managed workspace the account's limit exists already, and one connection per account stays the rule of its first
version. Another product has a workspace and a store of its own.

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
| every bound service | the check at the broker, the check before content is handed out, product apps with an address of their own for the sign-in, ending an authorization with its fence and its stored end, erasing, applying the marks after a restore before any try |
| Slack also | signed events, limits and streams [per app](37-managed-workspaces.md#oauth-apps) |
| Google also | revoking at the service, and a refused renewal that ends the authorization |

## Limits and their switches

**A limit that protects only the user has a switch, and this table says whose it is and where.** The host's switches
are in its list on the broker host. An owner's are confirmed by the passkey the broker pinned, or made on the broker
host. Each change is logged.

| Limit | Default | Who changes it |
|---|---|---|
| A shared app is closed to a person's programs, for a use that isn't cleared | [per service and use](#a-persons-own-agent-and-a-shared-app); otherwise open | the host, per app and use |
| A shared app is closed to outside products | closed | the host, per app and product |
| A product's app is closed to everybody else | closed | the host, per consumer, at the product's request |
| An unknown app is refused for a bound use on a hosted install | refused | an owner, by the [statement](#an-app-that-isnt-known). The host can forbid it |
| Sending through Gmail is a bound use for outside products | bound | the host, for sending alone |
| Ordinary reads through a shared app go back [30 days](39-long-reads.md#without-the-permission-of-a-shared-app) | 30 days | the host, per app: shorter, or longer with the reason |
| Later: all connections to an account stay within [its limit](#several-authorizations-for-one-account-later) | the first connection's ceiling | an owner; the operator on the broker host |
| Disconnecting ends the authorization at the service | [by provider and other uses](#four-different-acts) | own app and standalone: whoever disconnects. Shared and product apps: the host, but not where the provider demands it |
| An ending at the service is tried for a limited time | [7 days](#revoking-at-the-service) | whoever runs the broker; "destroy it now": whoever may delete the connection |
| The log loses the service's content after an end | [yes; standalone no](#what-may-stay-afterwards) | own app and standalone: an owner |

**No switch,** because these protect other people or make the other limits hold: the app is the one the broker
verified, or an owner's statement by name; the consumer never comes from a request; a mode that isn't known is hosted;
an entry never gains scopes without a sign-in; a credential that is ending can't be used for anything else and has an
end; nothing carries over at a take-over; a service can't be turned on while a part is missing.

## The first version, and later

The first version holds what the check needs, and nothing that no one uses yet. What is left out is **refused with a
reason or isn't offered.** It never falls back to something else without saying so.

| Part | First version | Later |
|---|---|---|
| Consents | the list is stored in its final form: consumer, scopes, generation and state. One entry is active. Another consumer's sign-in on the connection is refused | [several active entries](#another-consumer-later) |
| Several authorizations for one account | refused as today | [with the account's limit](#several-authorizations-for-one-account-later), its locks, and rates counted for the account |
| Products | the operator writes the few apps, products and addresses into the host's list by hand, and sets secrets as today | taking them on without the operator |
| Services | Slack and Google, each with its own small rule for what is bound. Everything else goes on as today, standalone or hosted | others when one needs it; no general framework before |
| Turning on | Slack and Google's restricted scopes stay off on a hosted install until their [parts](#turning-a-service-on) are there | |
| Erasing | a design and a change of its own, but needed before a service with bound uses is turned on | |
| A take-over | none | [its own design](#a-later-take-over) |

**Not to be put off,** because a service can't be turned on without it: the check at the broker and before content is
handed out, the fence, the stored end of an ending, the restore rule, and the honest states.

A part that is built later adds to what is stored and doesn't change it. So nothing needs to be prepared for it now
beyond the fields above.

## Order of work

For the first version:

1. App and the list `authorized_for` on each credential, the state *withdrawn* with the connection, the pending
   sign-in that fixes them, and the host's list with its products. *Built.* A broker pool keeps the list for all its
   stores. A managed workspace's sign-in records a consent once the list names the product of its managing app. The
   list's other entries come with the step that reads them.
2. The decision and the mode (*both built*), and the consumer in every grant and source
   (*built*).
3. The check at the broker. *Built:* the consents of a credential, the workspace's for a pasted token, who may sign in
   on one without any, the check at every way out with its refusal, and the operator's commands to list and withdraw
   entries, in a pool for each store. The check knows histories that a manifest ties to the app (step 4), including `slack.channel.activity.list` (fake-tested and tried against Slack). Other uses
   aren't bound before a withdrawal is remembered outside the broker's store (step 5): otherwise a restore would permit
   again what was withdrawn. A [sealed entry](06-broker-protocol-and-grants.md#a-sealed-entry-is-for-one-change)
   carries a number of the broker (*built*), so one the gateway held back is no consent after a withdrawal. Kept items
   from before the consumer was recorded name nobody and are not carried over: an unknown consumer may be refused, and
   then such an item is no longer renewed. One more thing is needed before that: a token that an app's request entered
   must not count as the workspace's consent, which today only its record leaves out and not the decision. Before
   products get MCP connections: on a hosted install an admin's page asks as kelso itself, so it can't list the tools
   of a connection that a product signed in to.
4. The check before content is handed out (*built*), `abilities` and the reasons (*built* for a history). The owner's statement.
5. Erasing, by the design for it; then the four acts and ending an authorization.
6. Slack's signed events. Google's revoking.

Tests that decide:

- A credential authorized for A refuses B although the host permits both. In the first version B's sign-in on the same
  connection is refused with a reason, and A's credential stays as it is.
- On a hosted install a GitHub connection from before, a pasted GitHub token of an unknown app and a calendar-only
  credential work as before, without an entry or a statement. Slack and mail credentials without an entry are refused.
- On a hosted install a credential authorized for A alone refuses B, kelso itself and a person's programs also for a use
  that isn't bound, by an operation and by a raw request, and also after an owner stated that the app is their own.
- A's consent is withdrawn on a standalone install: A is refused there too, and everybody else goes on.
- A's consent is withdrawn: an unbound request of A is refused too, also after the credential was replaced, after a
  token was pasted and after a restore. If A is the workspace, a token that is pasted by somebody who may manage the
  connection ends the withdrawal, also the same one; an old sealed entry doesn't. A connection whose list was always
  empty still works for unbound uses.
- A replaced credential is never revoked.
- An agent made from a CLI sign-in is a person's program, also after several exchanges and with another client id in the
  request.
- With the gateway's check taken out, a hosted broker refuses each way out and the fake service received nothing.
- The gateway doesn't know a broker's mode, or not yet: it goes by the rules of a hosted install.
- An owner states an unknown app as the workspace's own: it works for that credential and ends with a replacement. A
  gateway can't make the statement, and the host can forbid it.
- A person's own agent uses a shared app: it works for a service without a switch, is refused for a use that isn't
  cleared, and works there once the host turns it on.
- A connection is removed on a standalone install without a choice: nothing goes to the service, the log stays whole,
  and the result says that the authorization still stands.
- A connection, its workspace or the broker's record is deleted while the service doesn't answer: the ending goes on,
  nothing else can use the credential, and one that failed is `could_not_be_ended` and never `ended`.
- A late, pasted, swapped or restored credential inherits neither app nor `authorized_for`.
- A permission withdrawn after the answer: no waited call, preview, file or event gives it out.
- The service fails while an authorization is ending. A call, a poll or a raw request gets nothing from the first
  moment, the tries go on after a restart and a restore, and the time ends when it would have.
- "Destroy it now", the end of the time and "already gone" each destroy the credential, and only the last gives
  `ended`. An expired access token doesn't.
- Content is erased while the service doesn't answer.
- A credential is replaced while its predecessor ends: kelso sends no further try and doesn't replace or destroy the new
  credential.
- A new sign-in to the same authorization is stored between two tries, during one, in another workspace of the pool, and
  before a restore: the fake service receives no try that was sent after that.
- The fake service holds a try back, kelso gives up waiting, a new sign-in is stored and its check succeeds, and only
  then the service carries the try out: the next call is refused, the connection asks for a new sign-in and names the
  possible cause, and nothing says `ended` or that the call worked. The page had warned, before the sign-in in the
  same workspace and after it in another, without naming the other.

Tests for the later parts:

- After B's consent A and B both work in turn, without another sign-in.
- A may read mail, and B signs in for the calendar only: the service is asked for both, B's entry has the calendar
  alone, and B gets no mail by an operation, a raw request or an MCP tool. The same holds when both sign in at once. Nor
  does this product's sign-in take the workspace's unbound uses from a credential whose list was empty.
- B's sign-in brings more scopes: A gets none of them, not by an operation, a raw request or an MCP tool, also when that
  sign-in broke off after the service had granted them.
- Two consumers sign in at the same time: both entries are there, or one sign-in is refused. None is lost.
- A's consent is withdrawn: B goes on.
- A second connection to an account, made by the gateway alone, does nothing that the account's limit forbids, also
  after the first was disabled or removed. An owner's confirmation widens the limit and leaves the first connection's
  ceiling.

## Decided

**Decided by the project's owner:**

- Outside products bring their own app for Slack and Gmail **at first**. That is where kelso starts, not a limit for
  good. Shared apps for outside products stay a goal, for uses the service has explicitly authorized.
- App, workspace, connection and delegated permission stay separate. The restrictions hold per connection and consumer,
  raw requests included, also at a service that ties nothing to the app.
- Claiming a managed workspace never widens what a credential from before may be used for. A new sign-in is possible.
- Scopes that Google restricts are treated like Gmail.
- A person's own agent may use a shared app. It is switched off per service and use only while the permission is
  uncertain, now for Slack and for the rights Google restricts.
- Taking away access, disconnecting, ending the authorization and deleting are four acts. Ending is the default where
  the provider demands it or no other use is disturbed. For an own app the person chooses. A failed ending is never
  reported as done, and deleting doesn't prevent it.
- After an uninstall only operational data stays that may be kept. Content from the service goes.
- Several authorizations for one account are legitimate, but no way round a ceiling.

**Not settled here:**

| Point | Where |
|---|---|
| Whether Slack, and Google for its restricted scopes, permit a person's own agent on a shared app | to be cleared with them; the answer turns a switch |
| How storage, hash chain, backups and retention meet [what may stay](#what-may-stay-afterwards) | a design of its own. A service with bound uses isn't turned on before it is built |

The rest of this document is proposed by the maintainers and settled with this design's review.
