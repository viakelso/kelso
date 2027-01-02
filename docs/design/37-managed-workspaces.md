# 37. Managed workspaces

> **State:** largely built; people connect accounts at GitHub, GitLab.com, Google, Linear, Microsoft, Notion and Slack, by signing in there
> ([ADR-0061](../adr/0061-managed-workspaces.md)). [How to begin](../setup/product.md) is a page of its own. Everything below is a requirement for building it, except where a
> sentence says what holds today. The broker can already number sign-ins, [destroy a
> credential](#destroying-a-credential) and [keep an account's limit](#the-account-keeps-its-limit) in a pool's store,
> and the pool opens one for each enrolled workspace. The gateway keeps the [managing apps](#the-ceiling-and-the-stop) with their
> ceiling, [keys](#keys) and stop, and which workspace each runs. It makes the [live check](#the-ceiling-and-the-stop)
> at every request, token and background job of a managed workspace and before each grant, and holds every decision to
> the [ceiling](#policy-within-the-ceiling). An app gets its [own token](#acting-for-a-user). With it
> it can list and retire its keys, create, read, list, suspend, delete and restore its workspaces and set their policy, add and
> remove their users, list and disconnect their connections, and ask what became of a request.
> A workspace gets its store from a [broker pool](#broker-pool) and becomes `active` once its background work runs too.
> While the grace period of a deletion runs, it can be taken back as described. Afterwards the gateway
> [deletes the workspace to the end](11-data-model-and-keys.md#deletion-and-crypto-shredding). Access at the services ends with it
> only for GitHub tokens without a refresh token, which kelso tries to revoke there
> ([Revoking at the service](40-oauth-app-use.md#revoking-at-the-service)). Both hourly limits are enforced: users receiving assertion tokens, and workspaces with a deletion, user removal or account disconnection. The runtime part of several workspaces per gateway, W2a of [29](29-workspaces-and-teams.md#what-is-built), serves converted token routes, broker tunnels and jobs. The assertion grant is built, with the simple unkeyed work sessions described below. Client-signed approvals are built; work keys are not built yet.
>
> **The contract exists before the server:** the routes, fields and codes are in the
> [OpenAPI document](../../api/openapi/kelso.v1.yaml), tag `managed`, and the assertion has a
> [schema](../../api/schemas/user-assertion.v1.json) and
> [vectors](../../api/testvectors/user-assertion.json). The refusals have a
> [schema](../../api/schemas/managed-answers.v1.json) too. A [small product](../../web/packages/sdk-ts/examples/managed-product.ts) shows how they fit
> together, and there is a [fake gateway](../../conformance/managed/README.md) to build and test a product against, with
> suites for the product and gateway. The management, assertion and product suites also run against a real gateway and broker pool. Discovery advertises `managed_workspaces`, `connect_sessions`, `user_assertion_v1` and a stable `history`.

A product built on kelso gives each of its customers, a person or a team, a workspace. Their people connect accounts on
a short page in the product's style and never sign up for kelso. The product then calls operations for them, through the
same API, policy, approvals and audit log as everyone else.

## Words

| Term | Meaning |
|---|---|
| **Managing app** | An app that the operator allows to run workspaces. It has a record of its own, apart from the [registered apps](../adr/0031-registered-app-clients.md) of a workspace: no return addresses for people's sign-ins and no consent page. A product that also wants people with kelso accounts registers an ordinary app beside it |
| **Managed workspace** | An ordinary workspace plus a record naming its managing app |
| **Customer** | Whoever the product made the workspace for, a person or a team. kelso stores only the product's opaque id, the workspace's `external_id`, and doesn't know which of the two it is |
| **User** | Someone the product acts for: in kelso a membership without an account ([27](27-platforms-and-tenancy.md#the-managed-user)) that carries only the product's opaque id, the user's `external_id` |
| **Home workspace** | The workspace the gateway was set up with, where people sign in and the app is registered |
| **Connect session** | One attempt to connect or reconnect one account |
| **Broker pool** | One broker process that serves many managed workspaces |

## Who may do what

| Who | May | May not |
|---|---|---|
| Operator, on the host | make an app a managing app, set its ceiling, keys, return addresses, branding and OAuth apps; stop it; delete a workspace | see content through the API |
| Managing app | create, suspend, resume and delete its workspaces; add and remove users; choose policy within its ceiling; run connect sessions | raise its ceiling; reach another app's workspaces; read a credential; add an owner, an admin or a passkey |
| Managing app with a user's token | what that user may do under policy, within the ceiling | act in another workspace |
| User | use their connections through the product; approve there | sign in to kelso |

**No owner.** Creation makes the workspace, its keys and its built-in roles, and no user. The last-owner rule
([29](29-workspaces-and-teams.md#leaving-removal-and-the-last-owner-rule)) doesn't apply to a managed workspace.
Users are always `member`. Nothing gives the app the general admin scopes: management uses its own narrow routes.

**kelso doesn't know the customer.** It asks for no name and no e-mail address, and vouches for nobody's identity. The
product's id is needed to act and approve in a user's name, and says nothing more: it is never proof of who someone is.
Products should send a random or internal id, not an e-mail address.

**First version: personal connections only.** Each connection belongs to one user. Shared connections, such as a team's
bot or service account, come later. For each of them the product will name the users who may act through it and the
users who may approve, because there is no owner to fall back on.

A managed user's token and its derived agents read `/v1/me` and only that user's own accepted personal accounts with
`GET /v1/connections` and `GET /v1/connections/{id}`. Token selection and the operator's connector ceiling still narrow
that view; pending proposals and other users' accounts are absent. Ordinary app-consent records are not involved.
They get a reduced view of a connection: the account, its connector, whether it works or why not, and what it can do. What
concerns the operator (brokers, ceilings, the OAuth app, set-up steps, host commands) is left out. A removed account stays
readable by its id and with `include_removed`. `/v1/me` names no page of the gateway's web admin, which these users can't open.
The product disconnects an account through its management route; the user's act key cannot destroy credentials.

## The ceiling and the stop

The operator sets a ceiling per managing app:

- scopes, connectors, operation patterns such as `github.issue.*`, and whether raw requests, GraphQL and MCP tools are
  allowed (off by default);
- the loosest [permission](30-agent-permissions.md#categories) per category for the product's own calls. `outward` and
  `high_risk` are `ask` unless the operator raises them ([Policy](#policy-within-the-ceiling));
- **two hourly limits**, which the operator must state, `none` included: for how many different users the app may get
  tokens, and in how many different workspaces it may destroy something (delete the workspace, remove a user, destroy a
  credential). Over a limit the request is refused with `app_limit_reached`, and the operator is alerted. Suspending is
  never limited, and kelso's own cleaning up doesn't count;
- whether the app may delete a workspace [without the grace period](#lifecycle) (off by default);
- **`automation`** and `mint_taint_floor`, as for every app ([23](23-events-and-watches.md#taint-who-read-what)):
  whether a model reads what the users' own tokens read, and the taint its agents start with. Both must be stated, and
  the product can't change them. They decide [what a new piece of work starts with](#which-work-session-a-token-has);
- **`steering`**: the [protection against steering](30-agent-permissions.md#protection-against-steering) for derived
  tokens. It is `ask` for all connections unless the operator turns it `off`. A product can't change it.

kelso has no built-in caps on the number of workspaces or users. Failures of an app that has
authenticated count for the app and the workspace, never for its address: one server speaks for all its customers.

**One live check** decides whether something may happen now. It reads the database, fails closed, and asks for one of
three classes. The class follows from the action, never from the caller. An action without a class counts as *use*.

| Class | Actions | Allowed when |
|---|---|---|
| **Use** | issuing or exchanging a token, minting an agent, every request with a user's token, deciding an approval, starting a watch or renewing its source, staging or activating a credential, any call to a service | the app is active, the workspace is its own and `active`, the user is active, and the ceiling allows it |
| **Manage** | the routes of the **manage** key | the app is active, the workspace is its own, and its state allows the change ([Lifecycle](#lifecycle)) |
| **Clean up** | cancelling sessions and approvals, releasing sources, dropping and destroying credentials, removing rows | always, also when the app is stopped or the workspace suspended |

Cleaning up is kelso's own work, recorded in the transaction that caused it and repeated until it is done. It names the
exact workspace and target, can only take away, and never activates, widens, renews or calls an operation. No token
carries this class.

**Reading an outcome** belongs to *manage*: with its **manage** key the app can look up what became of a request by its
`Idempotency-Key` while the workspace is `active`, `suspended` or `deleting`, until the rows are removed. The answer is
that of [13](13-public-api-and-integrations.md#looking-up-a-key), without content. So a suspension never hides whether a
request sent just before took effect.

A key belongs to the principal that used it, so the lookup takes the user's kelso id and finds the requests the app sent
with that user's own tokens. An agent's keys are its own. For an id the workspace never had the answer is `not_found`,
not `user_unknown`, so that a wrong id never looks like the end of an access.

**The check also runs before every grant is signed,** with the class of that grant. Every path that signs a grant gets its
signer from one place, and the signer asks at each signature, so queued work, approved calls and an agent's child tokens
can't go round it. A run that needs several grants can be stopped between two of them. It then ends with the check's
refusal, and says that it broke off if a part of it was sent before. If the answer to a write never came and the stop
comes before kelso could look what became of it, the outcome stays `unknown_outcome`: a stop says nothing about it.

**What it costs.** The check reads both sides of the database, in two short transactions, before each signature, in every
workspace but the install's own. That holds for ordinary workspaces too: a record lost on one side must not turn a managed
workspace into an ordinary one, so neither side alone can say that there is nothing to ask. A page of twenty requests asks
twenty times.

Watches need one more step. A broker polls a source on its own until the source expires (24 hours unless renewed,
[23](23-events-and-watches.md#source-records)). So suspending, stopping or lowering the ceiling also releases the
sources no longer allowed: any change of the ceiling, also a wider one, decides the workspace's watches anew in the next
round, and one that is no longer allowed, or no longer has `events:watch`, pauses with the reason `policy`. A broker
that is offline then can go on polling until they expire. What it polls is dropped at the gateway: it takes the batch,
so that the broker doesn't send it again, and queues it for nobody. When the check can't be made, the gateway doesn't
take the batch, and the broker sends it again later. A batch that was being screened when the stop came or the ceiling
was lowered is dropped too, also if its watch was resumed before the screening was done: resuming begins new work. The
subscription then gets a gap.

`kelso-gateway admin managing-apps stop --app <app>` ends all of an app's access from the next check on. **The boundary is
the check before a signature:** a check that begins after the stop refuses. A signature whose check had begun when the stop
took effect counts as made before it. Such a grant may still run until it ends, at most 60 seconds after the stop and 30 more
that the broker allows for clocks that differ, also when the broker holds it back for a rate limit. Its end is set before the
check begins, so a gateway that pauses between the check and the signature doesn't make it last longer. A request already
sent to a service can't be recalled; it finishes and its outcome is recorded.

**A stop has a number,** which only grows. It is raised in the transaction of the stop, and a start leaves it. What waits
or goes on by itself (an approval and its call, a watch, a source, an event stream, a transfer) carries the number under
which it was begun, or last resumed by the product, and the check refuses it when that is older than the last stop,
whether or not kelso has cleaned up yet. kelso's own work has no token but carries the number too: looking up an author's
rights for a batch of events, deleting a kept item. Two things don't ask for it
([below](#background-work-while-suspended)): the renewal of a scheduled draft, and deleting a draft in a workspace that is
being deleted. No stop from before may keep such a draft alive.

So nothing approved before a stop runs after the next start, a run in hand signs nothing more, and a watch from before the
stop gets no events and no longer holds its source until it is resumed. The next round pauses it with the reason `stopped`
and a `watch.paused` event, so that the product sees what it has to resume. A **token** given out before the stop works
again after the start: the stop is the operator's emergency brake, not the retirement of a key.

A managing app's watches use this live authority, rather than a consent in the ordinary app registry. The same
holds for its users' helpers, within their own narrower rights. Proposals and renewals check the live authority;
batches and deliveries check it again. A disconnected broker may still poll under its standing source lease until
it expires (at most 24 hours); none of that work is handed out under the ended authority. There is no fresh gateway
authorization per poll ([23](23-events-and-watches.md#source-records)).

Suspending and resuming a workspace has such a number too, and so has every change that takes something out of the ceiling.
A late clean-up touches only what is older than the number it was written for.

An approval from before the latest stop or the latest narrowing of the ceiling can't run any more, given or not. Within
about a minute, also while the app is still stopped, kelso cancels it: its state is `cancelled`, the app gets
`approval.cancelled` as for any other, and the audit log says why. If somebody tries to run an approved one first, it
ends as `failed` with the code `stopped_since` or `ceiling_narrowed_since`. Nothing was sent in either case. With tens of
thousands of workspaces of one app the tidying up can take several minutes; what is refused doesn't wait for it.

### Background work while suspended

kelso's own [background work](16-operations.md#background-work) asks the same check before it uses a workspace, and an
error counts as no.

| While the workspace is suspended or its app stopped | Work |
|---|---|
| goes on, as cleaning up | removing what has ended, pausing watches, taking sources back from their brokers, telling brokers which connections to disable, signing out devices without a live sign-in |
| goes on, because it uses nothing | the audit log with its checkpoints, the care of the keys (rotation, moving data to a new key), and working out and reporting the state of connections |
| goes on, as the one exception | renewing a scheduled draft that kelso keeps |
| goes on once a deletion is recorded as final | deleting kept items at their service, before its credentials are destroyed |
| rests | proposing and renewing sources, resuming watches, deleting kept items at their service, notifications |

- **A scheduled draft is still moved on** ([09](09-connectors.md#items-kelso-keeps-alive)), because one that isn't posts by
  itself. That holds during a stop, a suspension and the time in which a deletion can be undone, under a lowered ceiling and
  after a key was retired, but only for a draft that was recorded before and with its recorded input. kelso does it in its
  own name, and the audit log says so. `managing-apps stop` says how many drafts are kept. If a renewal fails meanwhile,
  nobody in the workspace is told; the gateway's log has an error with the time at which the draft would post. The same goes
  for a draft that somebody moved to an earlier time in the service, which kelso then lets go. Where the
  check can't be made, or the workspace is being removed for good, nothing is renewed. That is decided first and by itself:
  a stop doesn't hide it, though a refused request names the stop.
- **Notifications** aren't kept for later. What waits may reach its own end meanwhile, and after resuming a person gets one
  message about what is still open, not one for each that was missed.
- **Drafts of a removed connection** ([09](09-connectors.md#items-kelso-keeps-alive)) are deleted once the workspace may be
  used again, and its broker disables the connection after that: deleting them calls the service. Until then the gateway
  signs no grant for the connection. One that posts meanwhile is recorded, and named after resuming.
- **Drafts of a workspace that is being deleted** are deleted at the service, whoever suspended the workspace or stopped its
  app before: with the credentials the only way to do it goes, and each draft would post by itself. That begins when the
  deletion is recorded as final, by no gateway's clock; until then they are renewed. A draft of a connection that somebody had
  removed before waits as well: it is deleted after a restore, or with the others. No other call reaches a service for such a workspace.
  Nobody in the workspace is told of a draft that can't be deleted. The gateway's log and the audit log name it, and so does
  the home workspace's log, with the connection, the draft's id and the time it posts. A call that ran when the deletion began still
  records the draft it made, so that this one is deleted too. All of this holds for a workspace that no app runs as well: from
  the moment its deletion is recorded, every other call there is refused with `workspace_deleting`, without a `detail`.
- **Credentials aren't renewed.** Renewing calls the service, so it is use. A broker renews a sign-in only right before a
  call or a check of the connection, and never by itself, so nothing has to go on for a workspace that rests. After a long
  suspension, or a restore, the next call renews it. A service may have ended a sign-in meanwhile, and then the person has to
  connect again.

## Keys

The app has two key sets. A key works only for its own purpose, and each set can hold two keys during a rotation.

| Set | Used for | A thief with only this key can | and can't |
|---|---|---|---|
| **manage** | client authentication for a `client_credentials` token, which opens the management routes | create, suspend and delete workspaces, destroy credentials, run connect sessions | call operations, act as a user, approve |
| **act** | client authentication when exchanging an assertion, signing assertions, signing approval decisions | act as any user of the app within the ceiling, and approve as them | manage workspaces, connect or destroy accounts |

A quorum of users is no protection against a thief who holds the **act** key. The operator's ceiling and stop are.

**What the hourly limits count.** Different users and different workspaces within the last 60 minutes. One that is
already counted, and a repeated request, takes no new place. Checking and counting are one transaction. A place is taken
before the token is given out or something is destroyed, and holds for 60 minutes from the last time; ordinary use of a
token doesn't extend it. So the user limit is the number of users with access within the last hour. Whoever has a place
is never refused because of others; a new one over the limit is told when the next place is free. An outcome that was
lost keeps its place until the hour is over.

**What the hourly limits do.** They stop a thief from reaching every customer at once, and they raise an alarm. They
don't stop one who goes slowly, protect the users reached within the limit, or tell a thief from the product: a thief
can use the limit up, and the product is then refused too. Both limits are counted in the database, across all
workspaces of the app; what is stored is a hash that names neither the user nor the workspace. The alert is an error in
the gateway's log and an entry in the audit log of the installation's own workspace, at most once an hour for each app
and limit. Passing it on, by mail for example, is left to the operator's monitoring.

**Retiring a key.** The app can retire any of its own keys with its **manage** key, but never add one; adding stays with
the operator. Retiring a key, by either side, ends every token issued with it and every token derived from those. A
retired key never comes back: its `kid` isn't used again in the app, nor the key itself in either set or in another app.
Whoever steals a **manage** key can retire the product's keys. That is an outage, not an access.

**One act key per token request.** Client authentication and the assertion must be signed with the same **act** key;
otherwise the request is refused as `keys_differ`, and nothing is stored or counted: both signatures can still be used,
each beside one of its own key. So each token depends on one key. A retired key beside a working one is refused as such.

The keys and the stop are kept once per managing app, outside any workspace. Each workspace gets an ordinary app record
that points to them. A used `jti` is remembered **per managing app across all workspaces**, not per workspace as for
other apps: one app authenticates with the same keys and audience in many workspaces, so a per-workspace memory would
let one assertion be used in each.

## Acting for a user

The app exchanges a signed assertion for a normal access token:

```
POST /oauth2/token        client authentication: private_key_jwt; DPoP proof
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<JWT>
```

The management routes take a token of their own, with the scope `workspaces:manage` and nothing else:

```
POST /oauth2/token        client authentication: private_key_jwt; DPoP proof
grant_type=client_credentials
scope=workspaces:manage
```

It lives for 5 minutes, without a refresh token, and is bound to the key of the DPoP proof. Its type is
`kelso-app+jwt`, not that of an access token, and it names the app, not a user. No other route takes it, `/mcp` included,
and no other token opens a management route. It can't be ended alone: at every request the gateway reads whether the app
is stopped and whether the **manage** key it was issued with still works. The audit log of the home workspace has an
entry for each one. The client authentication is refused from its `exp` on, without an allowance.

Which set the client authentication's key is in decides: a **manage** key gets only the second token, an **act** key
only the first. The other one is `invalid_client`.

**Profile v1.** The version is in `typ`, so a different profile is a different format and never a silent change:

| Part | Rule |
|---|---|
| `typ` | `kelso-user-assertion-v1+jwt`; anything else is refused |
| `alg`, `kid` | `ES256` or `EdDSA` (Ed25519); `kid` is required and names a key of the app's **act** set |
| `iss` | the app's client id, equal to the authenticated client |
| `sub` | the product's own id for the user (`external_id`), compared exactly; an unknown one is refused as `user_unknown` |
| `aud` | kelso's issuer identifier, as the only value |
| `wsp` | the workspace id; the workspace must be managed by this app, else `workspace_unknown` |
| `scope` | what the token may do, within the ceiling: scope names with one space between them, at least one. The request has no `scope` beside it |
| `iat`, `exp`, `jti` | `iat` not in the future, `exp` after `iat` by at most 5 minutes, with the 5 s clock allowance used for every proof; used once, also across restarts; `jti` has 16 to 256 characters |

Every part is required; unknown claims and header members are refused. `assertion_invalid` names the part in `detail`:
the header member or claim, `signature`, or `claims` for one that is unknown or can't be read. Client authentication
stays a separate JWT with its own rules ([ADR-0031](../adr/0031-registered-app-clients.md) §2). Assertions, client
authentication and approval decisions keep separate replay records, and none is accepted in another's place.

[RFC 10070](https://www.rfc-editor.org/rfc/rfc10070.html#section-4) lets an authorization grant name the issuer or the
token endpoint, and client authentication only the issuer. The profile takes the issuer for both. The idea of such an
assertion is close to the ID-JAG draft, but this isn't ID-JAG: there the issuer is an identity provider. Support for it
would be another profile next to this one.

The answer is a DPoP-bound access token without a refresh token, in the form an app's token for a person has today:
`sub` is the user, `client_id` is the app, and there is no `act`. `act` stays for real delegation, to an agent for
example. So the chain has one member, the user, which client approvals require. An `Idempotency-Key` belongs to the user
and the app, as today, so a later token of the same user finds it. Policy, approvals and audit see an app acting for a
user, as today. The person's agreement is between them and the product; the workspace's log records that access came
from the app's assertion, not from a consent on kelso's page.

**The acting user is named, as the product's statement.** Every call, approval and audit entry made with such a token
names the user it was made for: kelso's `usr_…` id, the product's `external_id`, and the app that stated it
(`stated_by`), together as `acting_user`. The API and the log mark this apart from a user who signed in to kelso, so
nobody reads it as an identity kelso checked. An agent's calls name the user at the root of its chain in the same way.

### Which work session a token has

The managing app's live automation setting chooses the session raised by a read, for both operations and event
queue or stream delivery. The next read with an already-issued token uses that setting too; the client mirror is
not its authority. Only the interactive app's own token uses a separate reader session. Its agents always raise
the session they write under.

Taint, the confidentiality mark, pseudonyms, withheld items and approvals belong to a [work
session](05-identity-and-tokens.md#work-sessions). A product gets a new token with a new assertion every few minutes.
A clean session with each would wash off what the user's work has read, and an approval would lose its session. One
session for ever would never lose a taint. So the product names the piece of work:

```
POST /oauth2/token
grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
assertion=<JWT>
kelso_work=<key>          optional: 16 to 128 of A-Z a-z 0-9 . _ ~ -
```

The key stands beside the assertion and not in it: the same caller signs both, and profile v1 stays as it is.

| Work | Key |
|---|---|
| a chat | the conversation's id |
| a background job | the id of the run, made by the product's code |
| a mailbox | one for each mail or thread, never one for the mailbox; the mail is [named for the agent](#what-the-product-must-do) |

**The answer** names the session in `kelso_session`, and says in `kelso_work_state` whether the work is `new` or
`continued`. It says `new` until an agent's token has been derived under the key. Using the user's own token doesn't end
that, so a lost answer or several requests at once hide nothing from the one that starts the agent. A gateway that
doesn't know the key leaves the field out. **When a conversation the product already had is `new`,** kelso no longer
knows what it has read: the product names a [starting taint](#what-the-product-must-do) for its agents.

1. **The same workspace, app, user and key is the same session,** whichever token asks. Two requests at once make one
   session. The same key for another user is another session.
2. **Without a key** all tokens of the user share one session.
3. **A session's end doesn't clean** while kelso remembers the key (point 4). A session ends after 24 hours without a
   request and after 7 days in any case, as every other, or because somebody closes it. The next assertion with its key
   goes on in a new session that starts with the old one's taint and mark. For taint the two are one: what a call that
   began in the old one still reads counts in the new one. Pseudonyms and withheld items stay behind, and an approval
   that waited is not carried out. The tokens of a closed session stay dead. A new assertion works, because it is the
   product's order and not the closed session's; it isn't clean, or an agent could clean itself by closing its session.
   Any token of a session may close it, as everywhere, also an agent's. All agents of a key share a session, so one of
   them can end the others' tokens and the approvals that wait, but the taint stays with the key.
4. **How long a key is remembered:**

   | | Remembered | Limit for one user |
   |---|---|---|
   | a key whose session lives | always | none |
   | a key with taint, its own or its agents' | until 90 days after its last request | 100,000, see below |
   | a key without taint | until 90 days after its last request | 1000; the one unused for longest is forgotten first |
   | the work without a key | until 90 days after its last request | doesn't count |
   | the own tokens' shared session of an `automated` product | until the user is removed | doesn't count |

   Of a key whose sessions have ended kelso keeps only a hash and their taint and mark. A key it doesn't know, or has
   forgotten, begins a new session, and the answer says `new`. That is never an error. A key without taint loses its
   mark when it is forgotten, and the product can't make that good: it can name a starting taint, but no mark.

   **Above 100,000 keys with taint** a further one is remembered only while its session lives. kelso then can't tell
   such a key from one it never saw. So from then until 90 days after the last request with one of them, every key of
   this user that kelso doesn't know begins at the taint `high`:

   - With the protection against steering its agents ask before every write, and their opaque writes (raw requests,
     GraphQL, MCP tools) are **refused**. A product whose agents write that way can't do so in new work of this user.
     Direct calls go on as before.
   - It can last about 180 days after the keys came in, for a user who goes on working. A key that begins at `high` has
     taint itself, so it prolongs this until enough of the old keys have been forgotten, and then the 90 days run.
   - Strangers can bring it about where each mail has its own key: with 100,000 mails within 90 days, about 1,100 a
     day. They can't clean a key that way.
   - kelso alerts the operator when it begins, and the workspace's log records its beginning and end. The operator can
     end it for a user. kelso then forgets this user's keys whose sessions have ended, those with taint too, and keys
     it doesn't know begin clean again. Their conversations are `new`, so the product names a starting taint for them.
5. **What a new key begins** depends on `automation`, which the operator stated:

| | A user's own tokens | A new key |
|---|---|---|
| `interactive`: no model reads what they read | their reads raise the user's one reader session, under which nothing writes, and not the session of the key | begins a clean session |
| `automated` | share one session, whatever the key. Their reads raise it, and it keeps its taint until the user is removed | separates only the agents' sessions |

A model that reads for a user can take what it read from one piece of work to the next, and kelso doesn't see that.
That is why the key separates nothing for an `automated` product's own tokens. It follows that **once such a token has
read a stranger's text, every agent of this user starts tainted, under every key.** One hit of a detector makes every
write of an agent ask and refuses their opaque writes, until the user is removed or the operator turns the protection
off. A false hit is enough, and so is one mail that a stranger wrote to cause it. So an `automated` product reads with
agents, one key for each task, and uses the user's own token only for what it writes and for what no stranger wrote. A
way for the operator to clear this session's taint on purpose must exist before the first `automated` product goes
live. It doesn't change the contract.

**What is built today:** work keys are not implemented. A sent `kelso_work` is ignored, without a work-state answer. Each user has one session for their own tokens and one for all derived agents. In an `interactive` product what an own token reads raises neither: each token gets a separate session for its reads, under which nothing writes. The two keep their accumulated taint and mark across new assertions, session expiry and closing, until that user is removed. An ended session starts a new one with the old state; its old tokens and waiting approvals stay ended. Several requests at once share the same work.

**Without keys a product is safe but asks more.** Taint only gathers in the one session. After the first stranger's text
all agents ask more and their opaque writes are refused, and that doesn't end while the user is active.

**A direct call is never held or refused because of taint or the mark.** Taint is recorded in the log and shown in
approvals, but for a [direct call](#policy-within-the-ceiling) it changes no answer, also not through a written rule that
matches on it: with `outward: allow` it sends, after whatever the session has read, `interactive` or `automated`. A
product that reads all day what strangers write to a person, with its own models, is `automated`, and it can still send
what this person confirmed there. That the person did is the product's word, as it is for an approval it signs. **If such
a write was steered by what a stranger wrote, kelso neither stops it nor asks; the product alone answers for it.**
Whoever wants the person's word signed, for the exact text and target, sets `outward: ask` and lets the confirmation be
the [decision on the approval](35-client-approvals.md#protocol): that takes a statement of kelso first, so call,
statement and decision are three requests. A confirmation signed in advance and sent with the call isn't offered; it
would be another signed format.

**For derived tokens taint counts.** In a managed workspace the [protection against
steering](30-agent-permissions.md#protection-against-steering) is `ask` for them, for all connections. Only the operator
turns it off, in the [ceiling](#the-ceiling-and-the-stop), because the four permissions a product sets don't include it.
A derived token that isn't an agent's, for example for fewer scopes, stays in the session of the user's own token. So in
an `interactive` product its reads raise the reader session too, and its own writes never meet what it read. A model must
not work with one.

**Agents.** A product's model works with an agent's token, derived with `kelso_session=child`. In a managed workspace
that session belongs to the key too: all agents derived under one key share one, and deriving a token again goes on in
it. Otherwise the agent's next token would be clean. It starts at the highest of the taint of the user's session, the
app's `mint_taint_floor`, what `kelso_taint_from` names and `kelso_session_taint`; each later exchange can raise it and
never lowers it. Points 3 and 4 hold for it as well. `kelso_session=new` is refused, and so is any session by its id.

#### What the product must do

kelso can't check these:

- **Name what an agent is handed, also within the same piece of work.** In an `interactive` product the user's own reads
  don't raise the session of the key. When the product's code reads a mail with the user's token and gives the text to an
  agent, the agent starts clean, with a correct key, unless the exchange names the mail in `kelso_taint_from`
  ([23](23-events-and-watches.md#taint-who-read-what)).
- **Name the taint of what is older.** `kelso_taint_from` takes only what was read or delivered in the last 7 days. For a
  memory, a summary, a conversation whose key is `new` again or one from before a restore, the exchange says
  `kelso_session_taint=base`, or `high` if the product doesn't know what is in it. In a managed workspace that is
  allowed together with `kelso_session=child`, because it can only raise. The other way is to go on under the old key,
  except after a restore. A product that can do neither has a `mint_taint_floor` of `base` or higher.
- **Begin a piece of work by a person or by the product's own code, never by a model.** A model that could would clean
  itself.

#### What a mistake can lose

**A hostile product gains nothing.** It signs its users' approvals itself, and its direct calls send within the ceiling
without a question.

**An agent's session has less taint than what the agent has read** when the product didn't name what it handed over,
when a model gets new keys by what it reads, or when a conversation goes on under a key that is `new` again and the
product names no taint. Then everything is lost for this agent that depends on the session's taint, and nothing else:

- with the protection against steering, everything the [taint gate](07-policy-model.md#taint-gate) does. After any
  stranger's text, that is the question before each operation whose flow includes `public_sink`, also one of the category
  `write`, such as a reaction, a label or a draft, and the refusal of opaque writes (raw requests, GraphQL, MCP
  tools). After a detector hit it is the question before every other write as well;
- also with the protection off: that an approval from a session with a detector hit is [decided
  alone](30-agent-permissions.md#approving-in-bulk) and never in a group, for `outward` and `high_risk` too;
- the [check of links](10-content-pipeline.md#outbound-checks) in what a tainted session writes (planned);
- what a written rule makes depend on the taint;
- the note in an approval that the work has read untrusted content. The same for the mark: the note about private
  content, and a written rule that matches on it.

**It doesn't lose the question before `outward` and `high_risk`** where the policy or the ceiling asks: neither depends on
the taint. Where both allow it, an agent sends without a question, and then nothing but the taint would have made it ask.

The workspace's log records each session that begins or goes on, for whom, with which taint and from which earlier one.
Many new ones for one user show there.

**What is kept in the database.** The hourly limit counts different users, so it doesn't bound the keys of one user: a
product with a key for each request, or a thief of the **act** key, adds up to two sessions for each. Therefore the row
of a session that has ended is deleted 7 days later, with its pseudonyms and withheld items. The key keeps the taint and
the mark by itself. A row that something else still needs, such as an approval kept for its record, goes with that. The
log's entries stay as long as [its retention](#lifecycle) says.

A restore brings back the taint of the backup, as everything else of that time. A key that got its taint after the
backup is then clean again, and its answer can say `continued`. So once the [`history`](#after-a-restore) has changed, the
product names a [starting taint](#what-the-product-must-do) for every conversation it already had.

**Not built:** work keys, and everything above that depends on them. Tokens for users are issued today with [one session
for a user's own tokens and one for all their agents](#which-work-session-a-token-has). That opens no account to anybody
else, but a product must know:

- **Taint stays.** Once an agent has read a stranger's text, all agents of this user ask before public writes, and their
  raw, GraphQL and MCP writes are refused. After a detector hit every write asks. That lasts until the user is removed or
  the operator turns the protection off. Nobody can clear it for one user yet, so an `automated` product should not go
  live.
- **In an `interactive` product the user's own reads don't mark the agents.** Name what you hand over in
  `kelso_taint_from`, or the agent starts clean.
- **Any agent can close the session that all agents of the user share.** That ends their tokens and waiting approvals.
- **No session's row is deleted before the workspace is.** In an `interactive` product each token that reads adds one, so
  use a token until it expires.

## Refusals

This section is the only definition of the refusal codes. A product must react differently to a stop, a suspension, a
removed user and a failure of kelso. So each cause has one stable `code`, the same at the token endpoint and on every
request. `can_pass` stands beside it and says whether the same request may succeed later as it is; only
`unauthenticated`, which names no cause, goes without.

| `code` | Cause | `can_pass` | Token endpoint | Request |
|---|---|---|---|---|
| `invalid_client` | the client authentication failed; no further cause | no | 401 `invalid_client` | – |
| `unauthenticated` | the token or its proof wasn't accepted; no further cause | not given | – | 401 |
| `assertion_invalid` | the assertion is malformed, wrong, expired or used before; `detail` names the claim | no | 400 `invalid_grant` | – |
| `keys_differ` | client authentication and assertion are signed with [two different **act** keys](#keys) | no | 400 `invalid_request` | – |
| `workspace_unknown` | the app has no such workspace, also when another app has | no | 400 `invalid_grant` | 404 |
| `app_stopped` | the operator stopped the app | yes | 400 `unauthorized_client` | 403 |
| `workspace_creating` | not ready yet | yes | 400 `unauthorized_client` | 403 |
| `workspace_suspended` | `detail`: `by_app` or `by_operator` | yes | 400 `unauthorized_client` | 403 |
| `workspace_deleting` | in deletion; `detail`: `by_app` or `by_operator` | while it can be restored | 400 `unauthorized_client` | 403 |
| `workspace_deleted` | gone for good | no | 400 `invalid_grant` | 403 |
| `user_unknown` | the workspace never had such a user, or removed them | no | 400 `invalid_grant` | 403 |
| `user_disabled` | the user is there but disabled; the same code and answer as for [every other token](05-identity-and-tokens.md) | yes | 400 `unauthorized_client` | 403 |
| `ceiling_denied` | outside the ceiling, or a connector or a [way to sign in](#choosing-how-a-person-signs-in) that [isn't offered](#oauth-apps); `detail` names the scope, connector, operation or permission, the connector and the way, or `grace` | yes | 400 `invalid_scope` | 403 |
| `app_limit_reached` | an hourly limit; `detail`: `users` or `destructions` | yes | 429 `temporarily_unavailable` | 429 |
| `check_unavailable` | the live check can't read what it needs | yes | 503 `temporarily_unavailable` | 503 |
| `internal` | an error of kelso | yes | 500 `server_error` | 500 |

One more code belongs to a single route: [`connect_code_invalid`](#the-session-object), 403, `can_pass` no. A
request can also fail as any other request does ([13](13-public-api-and-integrations.md#errors)): `invalid_input`, or
`not_found` for a connection, a connect session, a key or an `Idempotency-Key`. None of these says anything about the
workspace or the user.

Three more belong to the parameters of a token request that say [which work it is
for](#which-work-session-a-token-has):

| `code` | Cause | `can_pass` | Token endpoint | Request |
|---|---|---|---|---|
| `invalid_input` | `kelso_work`, or another of these parameters, is malformed or in the wrong place; `detail` names it | no | 400 `invalid_request` | – |
| `insufficient_scope` | `kelso_session` is anything but `child`: `new`, or a session by its id, with the same answer whether it exists or whose it is | no | 400 `invalid_scope` | – |
| `taint_source_unknown` | `kelso_taint_from` names what this user's tokens weren't given in the last 7 days | no | 400 `invalid_request` | – |

A token whose session has ended or was closed gets `session_ended`: 409 for a request, and 400 `invalid_request` for an
exchange, `can_pass` no. The next assertion [goes on with the work](#which-work-session-a-token-has).

**The order of the checks.** The first one that fails gives the code:

1. the caller: client authentication, or the token with its proof;
2. at the token endpoint, the assertion and the form of the other parameters;
3. **ownership**: the workspace belongs to this app. For a workspace of another app the answer is `workspace_unknown`,
   whatever its state, its users or its ceiling are;
4. the app's stop, the workspace's state, the user (first whether there is one, then whether they are disabled), the
   ceiling, the limits, in this order;
5. at the token endpoint, what `kelso_session` and `kelso_taint_from` name.

A check that can't be made ends with `check_unavailable`; nothing after it is named.

**Where the fields are.** On a request they are members of the problem document ([RFC
9457](https://www.rfc-editor.org/rfc/rfc9457.html)). At the token endpoint they are members next to the standard
`error`. [RFC 7523 §3.1](https://www.rfc-editor.org/rfc/rfc7523.html#section-3.1) requires `invalid_grant` for an
invalid assertion, and [RFC 6749 §8.5](https://www.rfc-editor.org/rfc/rfc6749.html#section-8.5) wants new `error` values
registered, so `error` keeps its standard values. `invalid_grant` appears only in the rows above that show it. An error
that fits no row is `internal`. (Today shared code turns every `not_found` and `unauthenticated` into `invalid_grant`.)

```
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{"error": "unauthorized_client", "error_description": "The workspace is suspended.",
 "code": "workspace_suspended", "detail": "by_operator", "can_pass": true}
```

```
HTTP/1.1 403 Forbidden
Content-Type: application/problem+json

{"type": "https://viakelso.com/errors/workspace_suspended", "title": "Workspace suspended", "status": 403,
 "code": "workspace_suspended", "detail": "by_operator", "can_pass": true}
```

```
HTTP/1.1 400 Bad Request
Content-Type: application/json
Cache-Control: no-store

{"error": "invalid_grant", "error_description": "The workspace has no user with this id.",
 "code": "user_unknown", "can_pass": false, "history": "hst_…"}
```

```
HTTP/1.1 503 Service Unavailable
Content-Type: application/json
Cache-Control: no-store
Retry-After: 5

{"error": "temporarily_unavailable", "error_description": "Try again later.",
 "code": "check_unavailable", "can_pass": true, "retry_after": 5}
```

**What a client may conclude**

- **Only `workspace_deleted` and `user_unknown` can end an access,** and only by
  [the rule below](#when-the-history-changes). A client treats every other code, an unknown code, a body it can't read and no
  answer as "not now", and deletes nothing.
- **`unauthenticated` names no cause.** The token may have expired or ended, or the proof, its key or the clock may be
  wrong. A client tries once more with a new assertion, whose answer may name a cause. If the new token is refused in
  the same way, the fault is in the client's proof, and it stops trying.

### When the history changes

`history` is an opaque random id of the database's past. The offline command changes it after a backup restore
([After a restore](#after-a-restore)), when statements from before may no longer be true. Histories have no order: two of them
can only be equal or different. These answers carry the one they were read from:

- the token answer and `/.well-known/kelso`;
- the refusals `workspace_deleted`, `workspace_unknown` and `user_unknown`;
- reading and listing workspaces, and the outcome of a request, `not_found` included.

**The two sides of the database.** Users and tokens are in the workspace's schema, apps, keys and stops on the identity
side, and runtime transactions use one side. Each keeps the history; the offline schema-owner command resets both
in one transaction, giving both the same new one while no gateway runs:

- A gateway remembers the history it started with. It doesn't start when the two sides differ, and stops serving, after at
  most 15 seconds, when one of them has another history than at the start.
- `workspace_deleted` and `user_unknown` are answered only when both sides show that history. Otherwise the answer is
  `check_unavailable`.

A backup restore alone does not change it: the operator must run the command before serving outside products again.

**The rule.** A client keeps one record that all its processes share: the `history` it knows, whether it has
**reconciled** with it, and a `generation`, a random value that is new with every change of the other two.

1. A request remembers the record as it was before the request was sent.
2. An answer with another `history` than the remembered one ends nothing: it may be late, or the first after a restore.
   The client then reads `/.well-known/kelso`. If that also gives another history, it becomes the known one, not
   reconciled. Only the first history a new client learns counts as reconciled.
3. `workspace_deleted` and `user_unknown` end an access in **one step of the client's store**, and only if the answer has
   the remembered history, the record still has the remembered generation, and it is reconciled. The step names kelso's
   ids, `wsp_…` or `usr_…`: a user made again since has another one.

Every change of the record has the same condition, that its generation is still the remembered one. When a condition
fails or the store can't write, nothing has happened, and the next request decides. So nothing rests on what one process
remembers.

**To reconcile** means, once `/.well-known/kelso` gives the known history:

1. Keep all local ids, and the record of what the client ordered to be deleted or destroyed. Delete nothing locally.
2. List the workspaces and repeat those deletions. They are carried out again, also when they were confirmed before.
3. A workspace or user that is missing now, but that the client still wants, is lost with the backup and not ended:
   create it again, and let the person connect again.
4. Take no missing `Idempotency-Key` from before as proof that nothing was sent.
5. Mark the record reconciled, if it still has the generation it had before step 1. Otherwise start again.

When a client restores a backup **of its own**, it gives the record a new generation and marks it not reconciled before
it serves anybody.

**What this can't do.** kelso doesn't know what a client meant to delete. If the client loses its own list of deletions,
kelso can't give it back, and what a restore brought back to life stays alive until somebody deletes it again. And until
the first answer after a restore, nobody at the client knows of it: a refusal from just before still ends the access.

## Policy within the ceiling

The product sets a workspace's policy as the four permissions of [30](30-agent-permissions.md#rules) (`read`, `write`,
`outward`, `high_risk`) or as the name of a shortcut, which sets these four and nothing else. What it leaves out at
creation is what `trusted-writes` sets, or the ceiling where that is stricter. The app's choice is recorded first and
then put into the workspace's own policy, in the order the choices were made. If that breaks off, the gateway finishes it
by itself. A change that was answered with an error may therefore still take effect, and can be sent again. A value looser than the ceiling is
refused when it is set; the refusal names the permission. What a later change leaves out stays as it is, also where the
ceiling was lowered below it meanwhile. At every decision the strictest of the policy and the ceiling counts, so a lowered ceiling works
at once.

**The connectors, the operations and the doors for raw requests, GraphQL and MCP tools are a list of what may be
called.** They are checked against the operation called, like the operations of a token, and not against what that
operation [covers](07-policy-model.md#covered-ops). A pattern is an operation's id, or the beginning of one up to a dot
and then `*`. kelso's own operations need their place in the list too: `kelso.browser.open` for opening a browser
profile, `kelso.content.release` for showing a withheld value. A read that belongs to a call on the list needs no place
there: one that a write makes as part of itself, and the item its [answer](07-policy-model.md#covered-ops) shows. The
connector and the permission for reading hold for both. The lookup of a call's target is a read of its own and needs its
place, as with a token's operations. A raw request needs its door and its connector; the
patterns don't narrow what an open door lets through. The permissions speak about what a call does, so they count for
covered operations too. No permission, per-action override, written rule or approval reaches past the list, and past
`deny`; past `ask` only an approval does. For opening a [browser profile](38-browser-sessions.md) all four permissions
count.

The refusal is `ceiling_denied` and names the scope, the connector, the operation, the door or the category. The scopes
hold for a token given out before, and come back when the ceiling is raised again. **What was decided before the ceiling
was lowered gets no further grant,** also when it was raised again meanwhile: the check before each grant compares the
number of narrowings, and a run that is stopped so ends with `conflict`, `ceiling_narrowed_since`. An approval asked for
before then doesn't run either, and no new call joins it. The same holds for kelso's own work, such as looking up an
author's rights for a watch: it carries the number it began under. Only the renewal of a [scheduled
draft](#background-work-while-suspended) goes on. Deleting a kept item at its service isn't decided by the ceiling; if
it is lowered meanwhile, the deletion begins again with the next round.

**Whether an agent of a product asks before it sends or deletes follows from the policy and the ceiling,** as for
every other call. Without the operator's word the ceiling asks for both. The product can choose something stricter for
a workspace and never something looser, and saying that its user agreed gives it nothing. Two kinds of call differ in
one thing, taint:

- **A direct call** is one with a token that came straight from an assertion. The gateway reads this from the token's
  family record, which has no parent. It isn't a claim, and neither the length of the chain nor the kind of principal
  shows it: a token the app derives for a narrower session has the same user and a chain of one.
- **Every other call** is an agent's, or one with any derived token. Taint counts for these calls and
  [never for a direct one](#which-work-session-a-token-has).
- What waits for an approval keeps the caller it had. Approving it doesn't turn it into a direct call.

This holds for tokens kelso can tell apart. A product that lets an agent use its direct token defeats it, as it could
sign the agent's approvals itself. So a product keeps its **act** keys, its direct tokens and the keys that prove them
where no agent can read them, and gives an agent no tool that sends requests of the agent's choice with them. The sample
product must do the same. A direct call isn't proof that a person confirmed anything; that remains the product's word.

## Connecting an account

```
product server → POST …/connect-sessions {user, connector, return_url, state[, sign_in, connection]} → a session, with its url
browser        → url → page in the product's style → provider → kelso's callback → return_url?session&state[&code]
product server → POST …/connect-sessions/{id}/complete {code, user}             → the session, completed
```

`connection` names the connection to sign in to again; then only the same account will do. Without it any account is
taken, and one the user has connected already is [reconnected](#two-sign-ins-to-one-account). `state` is the product's own random
value for this browser and has nothing to do with the session's `state`, which says how far it is. `sign_in` is
[the way to sign in](#choosing-how-a-person-signs-in); a product that has no wish leaves it out.

### Choosing how a person signs in

Some services know several ways to sign in: Slack connects the person or the app's bot, and some have one only to read. The
product's list of connectors names those that the pool offers, and a session takes one of them:

```
GET /v1/managed-workspaces/connectors?workspace=wsp_…

200 {"new_accounts": "changes_allowed", "items": [{"connector": "slack", "name": "Slack", "offered": true, "oauth_app": "host", "sign_ins": [
      {"id": "oauth_app", "description": "As the app's bot, in the channels it is added to", "method": "oauth2", "signs_in_as": "bot",
       "asks_for": ["Read the channels that the bot is in, …", "Send, change and delete messages, …", …], "asks_to_write": true, "default": true},
      {"id": "oauth_user_read", "description": "As yourself, only to read", "method": "oauth2", "signs_in_as": "person",
       "asks_for": ["Read all public channels, and the private channels and direct messages that you are in, …", …], "asks_to_write": false, "default": false}, …]}, …]}

POST /v1/managed-workspaces/{ws}/connect-sessions
{"user": "u_81…", "connector": "slack", "sign_in": "oauth_user_read", "return_url": "https://app.example/connected", "state": "…"}

201 {"id": "cse_…", "state": "created", "user": "u_81…", "connector": "slack", "sign_in": "oauth_user_read", "new_accounts": "changes_allowed", …}
```

- **The id is the connector's own name for the way** (its manifest's authorization) and never changes its meaning. The texts are
  English words for people and may change. They say what the services' documentation says of the rights that kelso asks for, and rather
  too much than too little; the service words its own page. Notion is asked for no rights: what its app may do is set at Notion, so its
  words name the most that can be.
- **What each way asks for is known without a workspace too,** so a product can explain it to somebody new. The list then has all ways
  of each connector that the app may use, without `offered`; a workspace's pool may offer fewer.
- **A wrong choice is refused before there is a link:** an id that the connector doesn't have with `invalid_input`, one that isn't
  offered in this workspace with `ceiling_denied`. If it stops being offered later, the link doesn't work any more; no other way takes
  its place.
- **The choice is bound to the session.** kelso's page says which one it is, and the broker signs in with exactly that one.
- **Without a choice** the one marked `default` is taken, and the session names none. When `connection` is given, its own way is
  kept, and the session names it: another could ask for more than the person agreed to, or end with `other_account`. Only the pool knows
  that way. While the gateway hasn't heard it, as after a restart or when the pool is away, the session is refused with
  `check_unavailable`, unless the product names a way. If the pool has reported and there is no way to keep, as with a token that was
  pasted on its host for a service whose tokens a person can't paste here, trying again doesn't help: the session is refused with
  `invalid_input`, detail `sign_in`, until the product names one. Without `connection` nothing is kept, also when the person then signs in to an account they have connected: the default is taken,
  which may ask for more than before. The broker holds to it too: asked to sign in to a connection again without a way, it
  takes the one of the credential there, and refuses if it can't tell.
- **Only to read** holds whatever the service grants. A new connection gets a ceiling that only reads, and that becomes
  [the account's limit](#the-account-keeps-its-limit): who later connects the same account with a way that writes still only reads, with
  `limited: true`, until the pool's host opens it. An account that is connected already and is signed in to again only to read keeps its
  ceiling, but while that sign-in is in use the broker takes the connection as `access: read`, whatever the token could do: for operations,
  raw requests, GraphQL, MCP tools and files, also after a renewal. A change is refused with `use_not_permitted`, reason
  `signed_in_to_read`, or `scopes_not_agreed` if the service gave more than was chosen, which the gateway sees before the broker; signing in again with the other way brings changes
  back. On the host, `ceiling show` prints the ceiling without that and says it beside.
- **`method`** is `oauth2` where the person signs in at the service, and `sealed` where they [paste a token](#pasting-a-token) on kelso's
  page. A product treats both alike: the same session, return and code.
- **`before`** has what the person should know first, in sentences, and `admin_may_have_to_approve` says that a company's administrator
  may have to approve the app. Only Microsoft has them now ([32](32-mail.md#what-people-learn-before-they-sign-in)). kelso's page shows
  `before` whether or not the product chose a way.
- **Slack has one bot for each of its workspaces.** If another user has it connected, the session fails with `bot_already_connected`, and
  the product can offer a way with `signs_in_as: person`.

`new_accounts` says what the pool's host lets an account do that is connected from now on
([the creation cap](#the-creation-cap-of-an-app)): `read_only`, or `changes_allowed`. Absent means not known, and a product treats it so and
not as a permission. It is information for the person and no promise: the broker decides when the account is connected, and the
connection's `limited` says what came of it. With `read_only` the page says it in a sentence. A session for a connected account doesn't
have it, because that account keeps what it may do.

### Pasting a token

Telegram's bot tokens and the access tokens of Mattermost and GitLab are pasted on kelso's page, not in the product:

| Connector | `sign_in` | The person gives | What the token can do |
|---|---|---|---|
| `telegram` | `bot_token`, the default | the token from BotFather | all that the bot can |
| `mattermost` | `token`, the default | the server and the token | all that its account can; better not an administrator's |
| `gitlab` | `token`, never the default | the server, `gitlab.com` or their own, and the token | what its scope `api` or `read_api` says |

- **A token keeps the rights it was made with.** kelso can't make them smaller at the service, and `asks_for` says so. kelso's own
  limits hold all the same: the policy, the ceiling, and `new_accounts`.
- **They are offered only where the pool takes them.** For Mattermost and GitLab the pool's host first
  [admits servers](#admission-of-servers-for-typed-sign-in); until then `not_offered` is `needs_operator`, or
  `no_oauth_app` at GitLab if its OAuth app is missing too. GitLab without an OAuth app
  is offered with the token alone and has no default, so a session has to name the way, or is refused with `ceiling_denied`.
- **The person sees, in this order:** who asks and what a token lets kelso do; the field for the server, where there is one; the field
  for the token, with where to make one and the server it goes to; then whose token it was, on which server and with which rights, or that
  these aren't known. Only "Yes, back to …" makes the code. "No, don't connect it" ends the session with `by_person`.
- **A mistake is corrected in the same session:** a wrong server or token brings the form back with what to do. Five tokens may reach
  the service; then the session fails with `tries_exhausted`. The session lasts 30 minutes from the click.
- **Signing in again** keeps the way and the server. GitLab's OAuth and its token can take each other's place at `gitlab.com`. An
  account on another GitLab server has no OAuth here: a session that asks for it is refused with `invalid_input`, detail `sign_in`.

**A mailbox** (`mail`, `sign_in` `password`, the default) is connected in the same way with a password or an app password, for reading by
IMAP and, if the person wants it, sending by SMTP with the same login and password:

- **The address is enough where kelso knows the provider:** Gmail, Fastmail, iCloud, Yahoo, GMX and WEB.DE. The page fills in the
  servers and links to the provider's help on app passwords, or on turning IMAP on. For every other address, or when the person
  wants it, the page asks for the servers, ports and encryption.
- **Microsoft's mail doesn't work this way:** Outlook.com, Hotmail, Live and Microsoft 365 take no passwords over IMAP any more, not even app passwords. The page
  says so from the start, and again for such an address or server before anybody can type a password. To read it there is
  [a connector of its own](32-mail.md#microsoft-graph).
- **Without a server for sending** the connection can read, sort and delete mail; a send is refused.
- **A login that isn't an address** can send only with an address to send from, which the page then asks for.
- **The product learns the address,** as `account_label`. The first page says so.
- **A password has all rights of the mailbox**, and kelso's own limits hold as for a token.
- **The pool's host admits mail servers** too, with the service `mail`; until then `not_offered` is `needs_operator`.

How the token or password travels is in [Typed secrets on the staged path](#typed-secrets-on-the-staged-path), and the page's part in
[The form for a token](#the-form-for-a-token) and [for a mailbox](#the-form-for-a-mailbox).

### What each side must do

A link by itself proves nothing about who opens it. An attacker can start a session and send the link to someone else,
whose account would then be connected for the attacker. The defence is the last step, so the product:

1. creates the session only for the user signed in to it, and redirects the browser there directly;
2. keeps `state` in that user's browser session, and checks it on return;
3. calls `complete` from the handler of `return_url`, with `user` taken from **its own signed-in session**, never from
   the URL, the form or the connect session.

kelso can check that `user` is the session's user. It can't check that the product looked at its own sign-in. The SDK
helper and the sample product must do all three, and the conformance suite must test a product's handler with a
stranger's browser. kelso itself:

- opens the page with a `GET` that changes nothing, so link previews are harmless. The person's click is a `POST` that
  only this page can send. It consumes the link and sets a cookie for this session;
- accepts the provider's callback only with that cookie and the OAuth `state` made for it;
- shows the product and the service before the provider's page, and says that the account will be used by the person who
  started this in the product;
- compares `return_url` exactly with the registered ones, https only, when the session is created, at the click and again
  before every return. Once the operator has removed the address, the browser stays on kelso's page and gets no code;
- otherwise brings the browser back with `session` and `state` whenever it holds the session's cookie: after success, a refusal, a
  wrong account, an error or "Back". Only success adds a `code`. The address never says why, or which account, service
  or user it was. A used or expired link and a callback without the cookie end on a page of kelso's own, without a way
  back, and change nothing;
- gives the code only to the browser that finished. Reading the session never returns it, so a product can't complete by
  polling;
- keeps links, codes, `state` and the addresses it redirects to out of logs, loads nothing from third parties, and sends
  `no-store` and a referrer policy under which no other site learns the page's address. The page can't be framed.

### States

| State | Next | When |
|---|---|---|
| `created` | `started`, `expired`, `cancelled` | the link is valid for 10 minutes. In a workspace still `creating` the page waits; the person can go on once it is `active` |
| `started` | `awaiting_completion`, `failed`, `expired`, `cancelled` | the person clicked; OAuth waits 10 minutes, a typed-secret attempt 30 minutes |
| `awaiting_completion` | `completing`, `failed`, `expired`, `cancelled` | the credential is staged at the broker; the code is valid for 5 minutes |
| `completing` | `completed`, `expired`, `failed`, `cancelled` | the gateway recorded the completion; the broker's answer decides which |
| `completed`, `failed`, `expired`, `cancelled` | — | final; readable for 7 days, or until the workspace's rows are removed |

Suspending or deleting the workspace, removing the user or stopping the app cancels its open sessions, `completing`
ones too. So does [disconnecting an account](#disconnecting-while-a-sign-in-waits) for the sessions it is about. **A final state never changes.**

### The session object

This section is the only definition of a session's fields, reasons and answers. Creating, reading, cancelling and
completing a session all answer with the same object:

| Field | Present | Meaning |
|---|---|---|
| `id` | always | `cse_…`; no secret, and proves nothing |
| `state` | always | one of the [states](#states) |
| `user`, `connector` | always | as given at creation; `user` is the product's `external_id` |
| `sign_in` | when one was chosen, or kept with `connection` | the [way to sign in](#choosing-how-a-person-signs-in) that the session is bound to |
| `new_accounts` | only in the answer that creates the session, for a new account, when it is known | `read_only` or `changes_allowed` |
| `deadline` | in `created`, `started`, `awaiting_completion` | when this state expires |
| `url` | only in the answer that creates the session | the link for the browser. It is given once; a lost one means a new session |
| `reason` | in `failed`, `cancelled` | from the list below |
| `connection` | only in `completed` | `id`, `account_id` and, for some services, `account_host` ([which account it is](#knowing-an-account-again)), `account_id_steady` where kelso can tell, `account_label` (text from the service, to be escaped), `limited` |
| `reconnected` | only in `completed` | whether the account already belonged to a connection of this user, which then kept its id |

```
POST /v1/managed-workspaces/{ws}/connect-sessions
{"user": "u_81…", "connector": "github", "return_url": "https://app.example/connected", "state": "…"}

201 {"id": "cse_…", "state": "created", "user": "u_81…", "connector": "github",
     "deadline": "2027-01-10T10:10:00Z", "url": "https://kelso.example/connect/wsp_…/cse_…/…"}
```

```
POST /v1/managed-workspaces/{ws}/connect-sessions/cse_…/complete
{"code": "…", "user": "u_81…"}

200 {"id": "cse_…", "state": "completed", "user": "u_81…", "connector": "github", "reconnected": false,
     "connection": {"id": "con_…", "account_id": "583231", "account_id_steady": true,
                    "account_label": "octocat", "limited": false}}

202 {"id": "cse_…", "state": "completing", "user": "u_81…", "connector": "github"}
```

```
GET /v1/managed-workspaces/{ws}/connect-sessions/cse_…

200 {"id": "cse_…", "state": "failed", "user": "u_81…", "connector": "github", "reason": "service_refused"}
```

The code is in none of these answers. Before `completed` the account may be a stranger's, so nothing the product can
read names it: no session, list of connections, event, log entry or error.

| State | `reason` | Meaning |
|---|---|---|
| `failed` | `declined` | the person said no at the service |
| `failed` | `other_account` | reconnecting, but another account was chosen |
| `failed` | `already_connected` | the account belongs to another user's connection in this workspace; neither is named |
| `failed` | `bot_already_connected` | the same for the app's bot, which a service's workspace has once: another user has it connected. Signing in as a person can work |
| `failed` | `account_busy` | the account's old credential couldn't be destroyed yet; trying again later can work |
| `failed` | `account_limited` | the operator has [blocked or limited this account](#an-account-the-operator-has-limited); trying again doesn't help |
| `failed` | `other_person` | the product completed the session for another user than the one it was made for |
| `failed` | `service_refused` | an administrator must approve first, or the service blocks the app |
| `failed` | `service_unavailable` | the service failed or gave another error |
| `failed` | `refresh_required` | the service gave only access that ends soon and can't be renewed, so nothing was kept; the person has to agree to lasting access |
| `failed` | `tries_exhausted` | the service refused the [pasted token](#pasting-a-token) too often; a new session gives new tries |
| `failed` | `setup_error` | the OAuth app is set up wrongly, or the pool's host no longer admits the account's server; for the operator, not the person |
| `failed` | `kelso_error` | an error of kelso |
| `cancelled` | `by_person` | "Back" on kelso's page |
| `cancelled` | `by_app` | the product cancelled it |
| `cancelled` | `superseded` | a newer sign-in of the same user to the same account [took its place](#two-sign-ins-to-one-account) |
| `cancelled` | `access_ended` | the workspace, the user or the app no longer allows it, or the account was [disconnected](#disconnecting-while-a-sign-in-waits) meanwhile |

The provider's own error is mapped to this list and never passed on, as on the setup page
([06](06-broker-protocol-and-grants.md#errors-the-setup-wizard-explains)).

**The code** has 256 random bits and is stored only as a hash. It belongs to one app, workspace, session and staged
credential.

**`complete`** changes a session only in `awaiting_completion`, before its deadline. The first call with the right code
is **accepted**: in one transaction it fixes the code and the user of that call and leaves the state.

| Session | Right code, the session's user | Right code, another user | Wrong code |
|---|---|---|---|
| `awaiting_completion` | accepted: `completing`, then the broker's answer decides | accepted: `failed` with `other_person`, never activated | refused |
| after an accepted call | the session as it is now, if that call named this user; else refused | the same rule | refused |
| `expired` or `cancelled` without an accepted call | the session as it is now | refused | refused |
| `created`, `started` | – (no code exists) | – | refused |

- *The session as it is now* is `200`, or `202` while it is `completing`. It works as long as the session can be read,
  also after the code has run out, and never starts or changes anything.
- `complete` answers after **5 seconds** at most, and a moment for kelso's own work: with `202` when the broker hasn't decided by then.
  The order to the broker goes on, and no repeat sends a second one. So a product gives the call 10 seconds or more, and reads the
  session, or repeats the call, until it is final. There is no `wait=none` as for
  [disconnecting](#destroying-a-credential): there it means that nothing may be waited for, not how soon the answer comes.
- *Refused* is always `403` with the code `connect_code_invalid`, and changes nothing. This includes the right code with
  another user than the accepted call named.
- With `other_person` the staged credential can't be used from that moment, and its destruction is ordered. The state
  doesn't say that the broker has confirmed it.

**Cancelling** answers with the session too: `200` in its final state, which may be one it had before, or `202` while
the broker decides whether an activation came first. It waits for that for 5 seconds at most too.

### Staged credentials

Each sign-in gets a **generation**, a number that only grows within a workspace's store and never repeats while the
store isn't restored. What a restored store must learn before it gives one is part of [opening it](#after-a-restore).
The broker assigns it and binds it to the session before it exchanges anything with the provider. Refreshing keeps the
generation. (The store's versions restart after a delete today, so they can't serve.) A slot has at most one live and
one staged credential, and only these transitions, each one transaction at the broker:

| Order | Effect | Otherwise |
|---|---|---|
| **Stage N** | after the exchange and the identity probe: if N isn't retired and is newer than every generation the slot ever staged, stores it as staged, with a deadline, and retires an earlier staged one | N was staged before: the first answer again, nothing changes; else refused |
| **Activate N** | if N is staged and its deadline hasn't passed: checks pin, account index and limits again, makes N live and destroys the old live one. If the same user has the account connected by now, N goes to [that connection](#two-sign-ins-to-one-account) | N was activated before, even if it has been replaced since: the same answer again; else refused |
| **Drop N** | retires N and destroys it if it is staged. If N isn't staged yet, it can't be any more | N was activated: says so, and changes nothing |
| **Destroy up to N** | retires every generation up to N and destroys the live and the staged credential among them, and [this user's other staged sign-ins](#disconnecting-while-a-sign-in-waits) to the account | nothing left: the same answer again |

- **A lost begin number needs no sign-in authority to settle.** A drop may carry generation zero with the complete original
  binding. The broker resolves the existing number, or records a bound final cancellation if begin never arrived, even
  without the original connection record. It creates no OAuth flow or input target. A late begin sees that cancellation.
  Only this never-begun cancellation is temporary: the maximum grant life, both clock allowances and the inclusive boundary
  second (121 seconds today). Repeated drops do not renew it; normal expiry work deletes both the receipt and binding.
  Ordinary begun outcomes keep their existing retention. Before allocating an unknown attempt, OAuth and sealed preparation
  check the original signed grant expiry again under the state/store lock; a queued begin cannot outlive this fence.
  The gateway never signs a new begin for a terminal session and uses its destructive signing path for the drop.
- **A retired generation never comes back.** The broker keeps, per slot, the newest generation ever staged, the retired
  ones and the outcome of each order, durably and in the transaction of the order itself. A generation is retired when
  it is dropped, destroyed, replaced or past its deadline. *Stage* and *activate* check this record when they commit,
  not only when they begin, so neither a delayed order nor an exchange that ends after a cancellation brings anything
  back. The record holds no secret. It outlives the credential, a new store key and a restart, and goes only with the
  store.
- **An order may name a number the store hasn't given,** after a restore. The store then goes on above it, so that a
  retired number is never given again. A number more than 2^32 ahead is refused, so that one order can't use them up. A
  compromised gateway can still do it with about two million orders, which takes more than two days at the rate a store
  takes them, and then the store takes no sign-in. That is accepted: whoever can do it can destroy every credential
  there in one order each.
- **A pool takes no pasted credential over the tunnel** (`put`, `rotate`). Its sender knows no generation, so one that
  arrives after a destruction would look like a new sign-in.
- Nothing can use a staged credential: no call, watch, refresh or check. The broker drops it at its deadline by itself,
  also while the gateway is away.
- **Races end at the broker.** Cancelling sends *drop*. If a signed activation arrived first, the session ends
  `completed`; if not, the activation is refused and the session ends `cancelled`. Until the broker answers, the session
  stays `completing`. A suspended or stopped product can't use the connection in either case.
- A refresh that ends after its generation is gone is thrown away.
- A lost answer is harmless: every order can be sent again.

**Reconnecting** stages the new credential next to the live one, which keeps working until activation. A session for a
new connection becomes a reconnect if the same user has the account connected already: people press "connect" again
after a lost sign-in or in a second tab, and shouldn't have to agree twice. The connection keeps its id, limit and
policy, and the session says `reconnected`. If the account's old credential is still to be destroyed, the broker does
that first; if it can't, the session fails with `account_busy`. Another user's account is refused, before the credential
is stored and again at activation, without naming the connection.

#### Durable staging records

The pool store keeps staged ciphertext outside its live credential bucket. Ordinary credential reads and reports have
no path to it. Its transaction records the session binding before an exchange and keeps a compact secret-free outcome
for the store's life for an attempt that began: session, generation, status, code, canonical connection, whether it reconnected, and a digest of its immutable binding. A cancellation before begin has only the short replay fence described above.
The digest covers workspace, managing app, session, generation, owner, proposed connection, slot, reconnect target and
authorization and original requested scopes; it never includes account data. Every repeated action checks it, including after an attempt ended or a
restored unknown generation was dropped; different data is `binding_mismatch`. Account id,
label and scopes are not copied into that outcome. A repeat reads them from the living canonical connection, including
when its credential has since been replaced. After access ends, it returns no account and says `access_ended`.

A measured batch of 100,000 cancelled-session outcomes, with 30-byte session ids, occupies 63,373,312 bytes (60.4 MiB)
in the BoltDB store, including page allocation. Outcomes of attempts that began have no count limit or age-based cleanup. The temporary receipt and binding for a cancellation before begin expire together after the grant fence. Other pending bindings and ciphertext, unlike their outcomes, go when the attempt ends.

The store and staged OAuth/tunnel handlers are built. A managed pool store with host-selected apps advertises
`Hello.staging_protocol = 1` (`staging_v1`); ordinary brokers advertise zero. Its signed credential actions are
`staging.begin`, `staging.stage`, `staging.activate` and `staging.drop`; an unknown action or absent protocol is refused.
Ordinary OAuth actions do not activate a staged credential. The signed reference binds session, generation, proposed
connection and slot; begin also fixes personal owner, optional explicit reconnect target and manifest authorization.
Workspace and managing app follow the authenticated store and immutable enrolment, never request-selected fields.
The broker chooses the allowed OAuth app. The grant binds all effect-bearing fields by their canonical digest.

The additive message names are `CredentialAction.staging` (`session`, `generation`, `connection`, `slot`) and
`CredentialAction.staging_begin` (`owner`, `reconnect`, `authorization`); both objects and the original outer `scopes`
accompany every order unchanged. Stage uses the existing callback fields. The reference owns generation: it is zero
on begin or a drop whose number is unknown, and otherwise equals the signed grant's `gen`; the old outer `generation` stays zero. A resolved default
variant or scope list does not replace the original selector/scopes on retries.
The grant's `staging_hash` is SHA-256 of canonical dCBOR of the `kelso.staging.v1` domain, the complete action binding,
original scopes, callback issuer and hashes of callback state/code (`grant.StagingHash`). The existing `sh` also binds
OAuth state on stage. `stagingwire.Hash` and `Match` define this shared wire binding; unknown fields are refused. `ExecResult.staging` carries `session`, `generation`, `status`, `code`, `deadline_ms`, `connection`,
`reconnected`, `limited`, optional private `account` and the computed `access_ended`. Account metadata is read from the
living credential, not retained in the outcome. It has `id`, `host`, optional `steady`, bounded plain-text `label`, `scopes`
and `no_scopes`. Begin puts its existing private `CredentialResult` (URL/state, client id, chosen variant/scopes) in
`StagingResult.oauth`. The authorize URL/state/PKCE binding lives only in the pending OAuth handler; its loss ends
`exchange_lost`. Activation checks the host's current permission for the chosen app again. `limited` compares the
canonical connection's effective ceiling with the proposed connection's ceiling as the broker stored it, across every
dimension; that one is sealed with the credential. What the [creation cap](#the-creation-cap-of-an-app) cut before it was stored
only the gateway knows, which kept what it asked for. So it says `limited` too where the stored ceiling is narrower than that.

| Action | Durable result |
|---|---|
| `staging.begin` | `begun`: generation, broker-chosen authorize URL/state, chosen authorization and 10-minute sign-in deadline; an exact repeat reuses the pending authorization |
| `staging.stage` | `staged`: fixed 5-minute completion deadline, canonical target when known, private account metadata; a repeat never exchanges again |
| `staging.activate` | `activated`: canonical connection and reconnected; a repeat retains this decision after replacement or destruction |
| `staging.drop` | `dropped` or `expired`; if activation won, `already_activated` with its activation result |

GitLab.com and Linear use this same path with their shipped full and read-only OAuth variants. GitLab's account pin
is the service user id at the pinned host; Linear's is the organization id and person id together. Reconnection cannot
replace that account. The token response supplies granted rights; selecting a full variant does not prove full rights.
Renewal serializes each credential slot and commits the rotated pair before use. A definitive refresh refusal asks for
a new sign-in, rather than reporting an outage. A lost answer remains uncertain: GitLab can refuse the spent token;
[Linear documents a 30-minute recovery window](https://linear.app/developers/oauth-2-0-authentication) for the same refresh
token, without extending that window on retries. This is a provider rule, not a new operator limit. Pasted GitLab tokens
keep their separate sealed-input path. Local removal does not claim that either service ended its authorization;
[the service-ending rules](40-oauth-app-use.md#revoking-at-the-service) still apply.

[Notion](https://developers.notion.com/guides/authorization/overview) also uses this path: its browser authorization
selects pages with `owner=user`, and exchange and renewal use
JSON with client Basic authentication. Its stable account is the workspace plus human owner, not the integration's
bot id; a missing stable owner cannot become staged. Page selection and integration capabilities stay enforced by
Notion, rather than becoming invented OAuth scopes. A replacement bot for the same workspace/person can reconnect;
a different person cannot. Rotated refresh pairs use the same serialized commit-before-use path. Notion has no
documented refresh-answer recovery promise here, so a lost answer is uncertain and a subsequent definitive refusal
requires a new sign-in. Service-side ending remains manual under the rules linked above.

Final refusal codes are `superseded`, `access_ended`, `other_account`, `already_connected`, `account_busy`,
`account_limited`, `expired`, `binding_mismatch`, `exchange_lost`, `refresh_required`, `oauth_failed` and
`probe_failed`. `refresh_required`: the manifest asks the service for lasting access (`access_type: offline`) and the
answer has no refresh token, so nothing is kept. Bad syntax or
unknown signed orders are `grant_invalid`; malformed staging bodies are `request_mismatch` or `binding_mismatch`.
Missing staging support is `staging_unsupported`. Transport, unavailable key
backend and uncommitted transaction failures are retryable and promise no durable success. Each repeat needs a new
grant, with the same session and generation; it does not reuse a grant nonce. Before the token request, a durable
`exchange_started` marker records the uncertain boundary. A duplicate shares the running in-memory exchange; after a
restart with no pending authorization it ends `exchange_lost` without sending the code again. A bound terminal retry
can read its outcome even after the proposed record was removed or disabled; it cannot change access. Drop likewise
works after removal and shares the store-wide destruction rate limit. New staging and activation retain the ordinary
personal-owner, ceiling and remote-management checks.

A repeated begin returns its same usable authorization URL and state, or a final `exchange_lost` if pending OAuth state
was lost. It never says `begun` without a usable URL. A crash after an exchange started but before its result was stored
fails closed and requires a new attempt; the broker never repeats an uncertain single-use exchange. Provider and probe
failures carry only a bounded class (`configuration`, `unavailable`, `rejected`), never provider text. Completion codes
and browser cookies have no place at the broker.

#### Typed secrets on the staged path

A managed pool store with its sealing key also advertises `Hello.sealed_staging_protocol = 1`. It takes the same four
orders for sealed input, separately from ordinary `put`/`rotate`, which stay refused in a pool. Session binding,
generation ordering, retirement, ownership, account limits, canonical reconnection and activation/drop transactions
do not change. Telegram's `bot_token`, mail's `password` and Mattermost/GitLab's `token` are implemented. Telegram's `getMe` probe identifies the bot, not the
human who controls it, and sends no message, webhook or subscription. Mail authenticates for reading and optional
sending without sending a test message. Mattermost and GitLab use read-only API probes. Other typed methods are not enabled here.

`CredentialAction.staging_input` is `{try_id, config, number, sealed}`. Begin carries try_id/config without number or
ciphertext, with reference generation zero. Later prepares keep the session's generation and deadline. Stage repeats
try_id/config and carries number/ciphertext instead of OAuth state/code/issuer; activate/drop carry no input.
Unknown/mixed fields are refused. `stagingwire.Hash` binds the input in the `kelso.staging.sealed.v1` domain, hashing
ciphertext before canonical encoding. Empty config maps are omitted, so protobuf normalization does not change the
signature. Existing OAuth hashes keep their encoding; `sh` is absent on a sealed stage and still required for OAuth.

Begin returns `StagingResult.input`, not `oauth`: `{method: sealed, try_id, config, destination, number,
number_deadline_ms, tries_left, authorization, same_account_unverified}`. The existing per-store signed sealing key,
broker identity and HPKE suite supply the rest of the seal target. The client verifies the identity and shows the
destination before secret entry, fetches again just before sealing, and seals only if configuration/destination are
still as shown. Reuse `SealEntry`; no new encryption scheme. Numbers have a separate staged namespace bound to the
attempt/owner/connection/slot, try and exact destination. They are random, in memory only, limited to 16,384 current
preparations per store and valid for at most ten minutes, ending earlier with the attempt. A newer prepared try ends
the unspent older number. Ordinary entry handlers never accept them. Restart loses the number but preserves an
unspent attempt: prepare gives it a new number within its original thirty minutes, without a new generation or try cost.

Configuration is fixed per try, not per session, so correcting a server need not start a new session. Telegram has no
configuration; nonempty configuration is refused for that method. A configurable service admits the address
before secret entry, seal each try for precisely that configuration and keep candidate configuration private until
activation. Explicit reconnect retains its server/account pin. The host chooses any manifest-valid public
address plus optional trusted origins, or only a list that may include trusted private addresses. Existing DNS/all-address/connect-time,
forbidden-range, TLS and redirect checks still apply; public mode asks no approval per server. Refusal comes
before secret entry or a service try: `destination_not_admitted` for a server that the host's rule leaves out, and
`endpoint_unreachable` for one whose address is private or forbidden, as for a name that doesn't exist. Mail must support reading alone; optional SMTP uses
the same password, and the form says that separate SMTP credentials are not yet supported. Mail, Mattermost and
self-run GitLab are specified below.

Five tries may reach the service within thirty minutes from first begin. A form, binding or seal refusal before
sending costs none. A durable per-try ciphertext/number digest claims the external boundary before the probe;
confirmed pre-send failures release the reservation, uncertain sends consume it. A duplicate reads its receipt without
probing again. After a crash an unresolved claim becomes `submission_lost`, consuming one try; a new try can proceed
in the same session. Only five charged receipts and the current uncharged preparation are kept with the pending
attempt; they go when it ends. Permanent outcomes keep the same compact form and cost as above.

A failed try returns `status: retry`, fixed `code`, `failure_class` and `input.tries_left`, with no account or usable
number. The gateway keeps the session `started` and prepares a fresh try after correction. The fifth charged failure
ends `failed`/`tries_exhausted`. Probe waits are bounded to twenty seconds. TLS verification failure is
`certificate_invalid`/`configuration`; no service request means no charged try. A transport failure is
`server_unreachable`/`unavailable`; refusal of a token is `credentials_rejected`/`rejected`, without service text. Telegram's
404 is one too: the token is part of the address, and that is the answer to one that was cut off.
Unusable identity answers are `probe_failed`; an unavailable service has class `unavailable`. The added `failure_part`
is empty for Telegram and is `reading`/`sending` in mail. Success stages the secret with the usual five-minute
completion deadline; the old live credential keeps working until activation.

The token records the managed product's consent without an OAuth app, encrypted with its identity and secret;
activation renews it only for the bound generation. It creates no guest product's consent and changes no ordinary
pasted entry. The gateway only relays ciphertext. Browser sealing does not protect against malicious gateway-served
JavaScript: a stronger guarantee needs a separately trusted client/origin and broker identity. The gateway's
part is [the form for a token](#the-form-for-a-token).

Sign-in offers use the existing optional `ConsentReport.sign_ins`. `SignInOffer.method` is `oauth2` or `sealed`;
an empty method from an older broker means OAuth. A supported sealed row has no OAuth `app` and an empty `reason`;
`staging_unsupported` means that method is unavailable for this store. The first such row is Telegram `bot_token`,
only for the immutable enrolment's known product. The gateway also requires the sealed-staging Hello capability.
OAuth's product/shared app and `no_oauth_app`/`app_needs_servers` reasons retain their meanings.

#### Mail passwords in stages

Mail's sealed `password` method uses one login and password for IMAP and optional SMTP. Reading alone leaves
`smtp_host` absent. A form must say: “Sending uses the same login and password as reading. A separate SMTP login
or password is not supported yet.” Each try's config contains only `imap_host`, `imap_port`, `imap_tls`, `smtp_host`,
`smtp_port`, `smtp_tls`, `login` and `from`, one address, which may be absent. Without it the sender is the login, and the
connection's own `from` stays. An explicit reconnect can't change it. The broker resolves and validates a private candidate record/fence; preparation
and staging do not change the live connection. Activation copies only these form fields to the canonical connection,
keeping its other settings, owner and ceiling. A changed live starting point or reconnect's server/login/TLS pin is
refused; a retry uses a new try id to correct the server as well as the password. Reusing an id with different config
is `binding_mismatch`. The per-try config digest and failure part survive restart; no extra permanent outcome metadata
is retained. Explicit reconnects retain the existing connection's pin and say `same_account_unverified`, because
login at a mail server is not a steady account identity.

Preparation checks current host admission and every resolved address before issuing a number. An unavailable DNS
answer is the existing `endpoint_unreachable` refusal: no entry target and no service try spent. A name that leads to an address
where nothing may be sent gets the same one, so that nobody learns which names the host's own network has; admission comes
before the lookup. Invalid forms and
`destination_not_admitted` likewise produce no entry target. Before opening the sealed password the broker checks
again; it checks admission before dialing, before authentication, in the staging and activation transactions, and
before cached-session use. A live connection retains the admission decision it opened under, so a later lookup
cannot renew withdrawn private permission; IDLE uses its existing periodic check too. No network wait holds a state/store write lock. Existing forbidden ranges, verified TLS,
response limits and time bounds still apply. The private candidate is absent from ordinary state reports and goes
away when the attempt ends.

The probe signs in and logs out of IMAP, then authenticates and quits SMTP when sending is requested. It sends no
message, subscription or mailbox mutation. Fixed `server_unreachable`/`unavailable` and
`certificate_invalid`/`configuration` distinguish network and certificate failures from
`credentials_rejected`/`rejected`; `name_rejected` or `password_rejected` is used only if the service distinguishes
which failed. Results carry `failure_part: reading|sending`, never server text. A definite failure before
credential authentication spends no try; once authentication might have left, an uncertain result counts. A
successful IMAP sign-in spends the try even if SMTP fails before authentication. Repeated results preserve the part
and spend nothing more. The existing thirty minutes, five service-reaching tries and five-minute staged completion
window apply without extension.

Mail offers use `method: sealed`, `authorization: password` and no OAuth app. A known product needs admission for an
IMAP destination (`public` or a listed `imap` origin); otherwise the offer has `reason: destination_not_admitted`.
Actual server admission is always checked when supplied. `SignInOffer.mail_providers` is a small public table beside
the manifest, not an external address lookup or admission list. Each `MailProviderDefaults` has `id`, exact `domains`,
non-secret server/port/TLS `config`, primary-documentation `source`, optional `password_help_url`/`app_password`,
`password_unavailable`, and `setup_help_url`/`imap_must_be_enabled`. The gateway matches the lower-case domain itself,
prefills full-address login and editable servers, and shows the destination before sealing. Suggestions never grant
admission. The table covers Gmail, Fastmail, iCloud, Yahoo, GMX, WEB.DE and Microsoft personal addresses. Microsoft
personal password sign-in is unavailable: that row has no servers and warns before password entry, and the page refuses
the servers too. GMX and WEB.DE need IMAP enabled first. Sources and help links ship with the broker.

`StagingInputResult.mail_provider` names a row only when the login domain and actual IMAP and optional SMTP settings
match its defaults; custom servers have no provider association there. The gateway's page goes by the server for reading, so that an
organisation's address at such a provider gets the same hints. On `password_rejected` or `credentials_rejected`, a row marked `app_password` may suggest an app password
and its help link, without claiming this person's account supports it. A network/certificate failure must not be
presented as an app-password problem. Account metadata remains private until completion. The gateway's
part is [the form for a mailbox](#the-form-for-a-mailbox).

#### Mattermost and GitLab tokens in stages

Both reuse `authorization: token`, `staging_input` and the sealed form's existing fields. GitLab must explicitly
select `token`: its empty selector is the default OAuth authorization, not a way to change method mid-attempt. The only editable form
configuration is `host`; other connector settings are preserved. The host admits `https://HOST:443` under the
`mattermost` or `gitlab` rule before entry, after probing, at activation and on use. A known product's sealed
offer needs a public rule or at least one listed HTTPS/443 origin; actual destinations are checked per try.
Configuration and its fence stay private until activation. Correcting a server/token uses a new try within the
same thirty minutes and five service-reaching tries; preparing again after restart renews an unspent number.
No protocol field or ordinary credential-entry fallback is added.
The Connect page trims surrounding whitespace and line endings from a pasted token before encrypting it, so
incidental paste padding does not cause an input error; the broker refuses every token byte at or below `0x20`,
or `0x7f`, before claiming a try.

Mattermost probes `GET /api/v4/users/me`, learning the service user id and bounded username, with the manifest's
bot/admin facts. A personal access token has that account's rights, not selectable scopes: the form explains this
and recommends a non-admin account. The administrator must enable token creation. GitLab probes
`GET /api/v4/user`, then optionally `GET /api/v4/personal_access_tokens/self` for matching user id, live status,
classic scopes and expiry. No message, mutation or project/channel enumeration is sent; other profile/response
data and token names/ids are discarded. Requests/responses and waits are bounded; credentials follow no redirect.

Verified GitLab `read_api` enables reads; `api` also enables writes, within the connection's ceiling and GitLab's
resource roles. The same verified scopes are recorded with the credential and its product consent, and returned
in the existing private `account.scopes`. Known scopes with neither API scope give `scopes_insufficient`.
Ordinary pasted-token entry accepts identity with unknown rights: an unavailable/unreadable self endpoint or
fine-grained rights outside the classic scope model keep that behavior. Empty scopes with `no_scopes: false`
mean **rights unknown**, not no rights or an invented permission. The service and kelso's ceiling still decide
each operation. The optional token-metadata request gets at most five seconds and half the remaining probe
budget, so a slow endpoint leaves time to stage unknown rights. Current admission is still rechecked in the
committing transaction. The form explains that broader token rights remain usable outside kelso and are not reduced by
its ceiling; completed access shows verified rights or says they are unknown. Typed GitLab.com uses this same
adapter with the host fixed to `gitlab.com`; its OAuth authorizations are unchanged.

The account key keeps its server authority and service user id, not its username. Mattermost's id is steady;
GitLab pasted tokens retain unknown steadiness and the existing reconnect warning. Neither probe proves that
two authorities name one server. Reconnecting with another host gives `server_changed`: **create a new connection
to use another server**. It does not migrate the old identity or its limit. The current manifests substitute a
hostname into HTTPS fences with no port configuration, so these methods support port 443 only. Another port
needs a separate small connector pull request: validated/defaulted port configuration, generated fences/router
support, admission origins and reconnect/probe/use tests, reusing the config map without a new tunnel field.
A path or colon in `host` does not bypass this restriction.

Staged HTTP tokens use fresh HTTP/1 connections, not an idle pool or multiplexed HTTP/2 session. The connection's
original admission/private decision is checked again after TLS before sending a credential; Mattermost socket
reads/writes retain that decision, and per-event use checks refuse withdrawn admission. Ordinary tokens and
OAuth sign-in keep their behavior. The pool host's forbidden ranges, verified TLS and exact fences still hold.

Fixed probe codes are `token_rejected` (invalid, expired, revoked or disabled without claiming to distinguish
them), `access_denied` (other forbidden access), `scopes_insufficient`, `server_unreachable`,
`certificate_invalid` and `probe_failed`. `failure_part` is empty; no service text is forwarded. Existing
pre-entry refusals spend no try. These tokens were copied, not minted for kelso: destruction destroys our retained
secret/account metadata and reports `not_ended` with the manifest's manual revocation instructions. It sends no
GitLab self-revoke or Mattermost token-deletion request that could break another user's integration.

Provider references: [Mattermost personal access tokens](https://docs.mattermost.com/developers/integrate/reference/personal-access-token),
[GitLab token self API](https://docs.gitlab.com/api/personal_access_tokens/),
[GitLab token scopes](https://docs.gitlab.com/security/tokens/access_token_scopes/).

**A connection whose server isn't known yet.** The record of a connection is proposed to the broker when the session starts, before
the person has named a server. GitLab's is proposed with `gitlab.com`, where its OAuth apps are too. Mattermost has no server of its
own, so the gateway proposes the placeholder host `not-chosen.invalid`, and for a mailbox the same as `imap_host` and `login`. The
broker accepts that only without any other setting, such as a pinned certificate, because nobody confirmed one, and only from a managed pool's store, for a
personal connection whose method takes the server with the secret, and nothing can be sent there: names under `.invalid` never resolve.
The staged sign-in brings the real server with each try, and activation writes it.

#### An account the operator has limited

If a lock or a limit set on the pool host refuses the sign-in to an account, the session fails with `account_limited`.
The person can't change that by trying again, so the product shows whom to contact, which is its own support and not
kelso.

- **The reason says no more than that:** not which limit it is, who set it, or whether somebody else has the account
  connected. So the broker looks at the operator's limits before it looks for another connection to the account, and a
  limited account never gives `already_connected`, `bot_already_connected`, `account_busy` or `superseded`. Only `other_account` comes first: it is
  about the account the person chose.
- The broker checks at staging and again at activation, so `complete` can answer it too.
- A connection to the account that works already stays, within [the account's limit](#the-account-keeps-its-limit), and
  keeps its credential when a reconnect fails like this.
- A limit that leaves the person some access isn't a refusal: the session ends `completed`, and the connection says
  `limited: true`.

#### Two sign-ins to one account

**The newer sign-in always wins**, for new connections and reconnects alike. Newer means the higher generation, which
the broker gives when the person clicks on kelso's page, not the later `complete`. The broker compares the account with
the user's connections twice, when it stages a credential and, in the transaction that makes it live, when it activates
one, because another session may have connected the account in between:

| The same user's connection to the account | At staging | At activation |
|---|---|---|
| none | staged for a new connection | a new connection; `reconnected: false` |
| one, for which no newer sign-in was ever staged | staged for that connection. Every older sign-in to the account that is still staged is dropped, and its session ends `cancelled` with `superseded` | goes live in that connection, which keeps its id; `reconnected: true` |
| one, for which a newer sign-in was staged: live, waiting, or ended by now (cancelled, expired) | not staged: `cancelled` with `superseded` | dropped: `cancelled` with `superseded`; the connection keeps the credential it has |
| one that is being destroyed | `failed` with `account_busy`, unless that can be finished first | the same |

So of two sessions for a new connection, both signed in to the same account, the older one completed first makes the
connection and the newer one reconnects it. Completed the other way round, the newer one makes the connection and the
older one is superseded. Both orders leave one connection, with the newer credential. If both activations wait for the
broker, their order is open: the older session may end either way, and one connection stays, with the newer credential.
If the newer one is cancelled or runs out before there is any connection, the older one still makes it.
If the connection belongs to another user, the session ends `failed` with `already_connected`
(`bot_already_connected` for the app's bot), at staging or at activation.

A sign-in may have been staged before the connection existed, in a slot of its own. When an activation makes the
connection, sign-ins of the same user to the same account that are still staged count as staged for it: the broker
takes the highest of their generations over as the newest one of the connection's slot.

#### Disconnecting while a sign-in waits

Disconnecting an account is the person's newer decision, so no open tab brings it back. The order to destroy a
connection ends the user's open sessions that

- name this connection, in whatever state, or
- are signed in to its account already (`awaiting_completion`, `completing`), also in a slot of their own.

They end `cancelled` with `access_ended`, and the gateway sends *drop* for what is staged before it orders the
destruction. If an activation reached the broker first, its credential is live in the connection, and the destruction
covers it: the order names the highest generation given so far. The result is the same whether the broker is there or
away.

- **One transaction at the gateway** records the state `disabled`, the end of the sessions, the drops and the order. So
  repeating the request ends no sessions, and doesn't have to: by then another connection may have the account.
- **The broker's order to destroy also retires every staged sign-in of the same user to that account,** in whatever slot,
  up to the number it names, in the same transaction. The gateway may not know yet that a sign-in was staged, and a drop
  can be late. A session whose sign-in was retired that way ends `cancelled` with `access_ended` too.
- A repeated order names the number of the first one, so it touches no later sign-in. A sign-in that was only clicked
  isn't retired.
- **A session that names a connection never makes another one.** If that connection isn't there any more, it ends
  `cancelled` with `access_ended`.
- A session that isn't signed in yet and names no connection stays open. Signing in after the disconnect is a new
  decision.

#### Knowing an account again

A product may want to know an account again after it was disconnected, to keep old links alive. Two connections have the
same account if `connector`, `account_host` and `account_id` are all equal, as strings. `account_label` is for people and
may change. `account_host` is the server, and is present only where an `account_id` is unique within one server; absent
on both sides counts as equal. `account_id` is opaque: what it is made of differs, and a product must not take it apart.
It compares ids for equality only, and names a connection it uses by the connection's own `id`, which never changes.

| Connector | `account_id` | Unique with | With another OAuth app |
|---|---|---|---|
| github | the numeric user id | the connector | the same |
| gitlab | the numeric user id | also `account_host` | the same |
| google | the account's `sub` | the connector | the same |
| slack | team and user id | the connector | the same for a person; a bot is the app's own user, so another one |
| linear | organization and user id | the connector | the same for a person |
| microsoft | the account's id at Microsoft | the connector | the same |
| notion | the workspace id and the person's id, joined with `:`; for an internal integration the bot's id | the connector | the same; internal integrations are tokens only |
| atlassian | the user's address in the API: it holds the site, and the user name on Data Center | the connector | tokens only |
| mattermost | the server's user id | also `account_host` | tokens only |
| telegram | the bot's numeric id | the connector | tokens only |
| mail | the login and the IMAP server | the connector | passwords only |

- **`account_id_steady`** says for each connection whether its id is the account's own (`true`), or one that can change
  (`false`): an integration's, one with a name or an address in it, or an earlier id of a Google or Notion connection that
  its next check replaces. It is absent where kelso can't tell. [09](09-connectors.md#steady-account-ids) has the rule of
  every connector.
- **What changes an id anyway:** a Slack workspace that joins an Enterprise organization can give its people new ids; an
  Atlassian site or a user name on Data Center can be renamed. The account then counts as another one: connecting it
  again makes a second connection, and a session that names the old one ends with `other_account`.
- **Google's** id was the mail address before connector version 1.17.0. A connection from then moves to the `sub` once, at
  its next check, if the address is still the same. A sign-in doesn't move it, since the address can be somebody else's
  by then; what to do when the old credential is dead is in [06](06-broker-protocol-and-grants.md#identity-probe). The
  address stays in `account_label`. It can change while the `sub` stays: the connection then asks for a new sign-in and
  keeps its `account_id`.
- **Notion's** id was the integration's bot before connector version 1.13.0. A connection from then moves to the id in the
  table once, at its next check. A sign-in moves it only if Notion answers with the same bot as before; how, and what to
  do otherwise, is in [06](06-broker-protocol-and-grants.md#identity-probe). A product then reads
  another `account_id` on the same connection `id`. No event tells it; the workspace's audit log has the old and the new
  id.

A compromised gateway can activate without the product. It gains the use of an account a person has just connected,
within the cap, as it could today ([04](04-threat-model.md#compromised-gateway)).

## Destroying a credential

Today only the broker host destroys a credential. In a pool the gateway may order it, for managed workspaces only.

| State | Meaning |
|---|---|
| `disabled` | the gateway refuses every use, and an order is recorded. It waits until the scheduled drafts kelso made with the credential are deleted |
| `destruction_pending` | the broker hasn't confirmed, for example because it is offline or its key store failed; the order is repeated |
| `destroyed` | the broker confirmed it |

- **"At once" means every use,** in the step that records the order. The credential goes after the scheduled drafts: a service
  posts those by itself, and only this credential can delete them. That is mostly a matter of seconds, or of some
  minutes while the broker is there but the service refuses or fails. While the broker is away kelso waits until it is back, or
  until two days before a draft posts, so that people still hear of it in time. For a draft of next month that can be weeks.
  When a draft's time isn't known, it is a week after kelso would have moved it on. In a workspace that is suspended or in its
  grace period they wait until it may be used again, or go with the deletion. Whoever can't wait that long says so (`wait=none`),
  also later in a repeat: then the credential goes now, and the drafts that are left post by themselves. Ending
  the access at the service too will come between the two steps.
- **What is left at the service is recorded** in the step that gives it up, and the connection shows it from then on
  (`scheduled_left`): in the answer, in a repeat and in the list, for a removed user's connections too. So an app that lost an
  answer, or whose order ended in the background, can still tell the person. The record has the connection and the time of
  each, nothing of a message, and goes with the workspace.
- **If the pool connects anew while an order waits for drafts,** its store doesn't hear of that order yet: it would destroy the
  credential first, and the drafts would post. The order follows over the store's tunnel once the drafts are deleted or given up.
  Nothing else can use the credential meanwhile, as before. An order that the store has confirmed once is never left out: the
  store may have come back from a backup.
- **What the app reads stays.** Once the pool has confirmed everything of a connection, that is `destroyed` with the time of this first
  confirmation, from which `backup_days` counts. A pool that is away, connects anew or hears a repeat changes nothing in it. Inside,
  a confirmation still counts for one connection of the pool only. So the answer goes back to `destruction_pending` when the
  store's tunnel is up and an order, also a repeated one, is unconfirmed ten minutes after it was given; or when the pool
  connected anew and the store hadn't caught up ten minutes later, also if the pool is away again by then. The answer to a
  repeat says with its status code whether this very order is confirmed.
- **An order goes only to the store that had the credential.** After a pool was revoked, the workspace's next store would confirm an
  order for an account of the old one too, because it confirms names it doesn't know. So nothing is ordered for such an account.
  Its access ends, and it stays `disabled`, or `destroyed` if the old store had confirmed it.
- **What `destroyed` means:** the credential can no longer be read through the store and its key backend, by anybody.
  The same holds for a replaced credential and for a staged one that was dropped. It is **no** promise about
  - a call that already runs, which ends with the credential it has read. Other copies in the broker's memory go with the
    credential, and one of a renewal under way when that ends;
  - old blocks and snapshots of the disk. The ciphertext may stay there, and with a key file the old key too;
  - copies of keys that the operator made.
- **What the operator must do:** back up the store keys apart from the stores, or not at all, and keep neither longer
  than the days stated as `backup_days`. Whoever has a copy of both from before can still read the credential.
- Nobody waits for a confirmation when a credential is replaced or dropped, so if the key store fails then, the next
  change or start makes up for it.
- **How:** each credential has its own data key, wrapped with the store key, as today. A pool's store has its keys
  under a random name of its own, which no other store shares, so a destruction can't reach another store's keys. It
  is checked before any key changes. A copy of a store has the same name. Within one process it isn't opened while the
  original is; a copy opened alone or by another process isn't noticed, and a sign-in or a destruction there can make
  the original unreadable for good. So never open a copy with the live key backend. The broker makes a new
  store key, wraps the remaining data keys with it, and destroys the old store key. Only then it confirms. After a
  crash it starts again with another new key, never with one that was left over: a newer copy of the store may know
  that one. One such change can serve several orders. A credential whose key is lost already, after a restore, doesn't
  hold a destruction up, and the next sign-in gets a new store key. A row that no longer has its form, or doesn't agree with
  its slot, does hold it up: other orders are carried out but stay unconfirmed until an order covers that row or the host has
  removed it by its name (`kelso-broker credential delete`). A store in use stays in use meanwhile. After a restart the store
  stays held until the host has removed the row, which works in a held store too. Files with older keys that an interrupted change left beside a key file go before anything is
  confirmed. A pool needs a key backend that can destroy one key at once
  ([11](11-data-model-and-keys.md#keywrapper-interface)), and its store doesn't open with another.
- **An order is a grant** for one connection, slot and generation. It works on a disabled connection, because the
  gateway disables first, and the connection's own rate doesn't limit it; all orders of a store share a rate of their
  own. An order for a connection or slot the store doesn't know is carried out too: its number is never given
  again, and no record of the name is kept, so that invented names can't fill the store. A store that isn't a pool's
  refuses it (`local_only`), and so does the store of an ordinary workspace in a pool. The slots of OAuth apps can't be named.
- **Every sign-in is numbered at the gateway before anybody can use it.** Before the broker is sent a credential for a slot, or
  begins a sign-in there, the gateway keeps the place for that slot's order; without one nothing is sent. The number that the
  broker gives is stored before anybody gets the sign-in's address or hears that it is done. In a workspace that is being deleted no
  sign-in begins, nor in a connection that has ended: whoever ends it orders its credentials destroyed in the same step, and a sign-in
  after that would leave one that nobody orders.
- **An order names the next number, not the highest one that is known.** So it covers a sign-in that began meanwhile and whose
  number hasn't arrived yet: whoever began that one is told to begin another, also when a further one began since.
- **What a store reports is no order.** Before it is used it says up to where each slot is retired, and for a slot in use that is
  the number before its credential. The gateway keeps that and repeats it, but it ends no sign-in that is under way.
- **An order covers whatever is in the slot, also a sign-in that the gateway knows nothing of:** one from after the backup that the
  gateway came back from, or one that the pool's host set itself. A slot stays ordered destroyed until the gateway has numbered a
  sign-in there again. Until then its order is raised to the highest number that the store reports at a connection of the pool. The
  store also answers an order with the number of a newer sign-in that it still holds. Such an answer confirms nothing, and the order
  is raised to that number. So a credential that the host sets in such a slot goes too, at the latest at the pool's next connection:
  whoever wants the account back signs in through the gateway.
- **A sign-in that the gateway lets in after an order isn't the order's,** also while its number isn't known yet. The gateway
  keeps each one that is under way, with its slot, the slot's newest order and the time it began. Meanwhile the order holds with
  its number and isn't raised. If the store says that it holds a newer number, or is about to be used again, the order stays
  open and is sent again. A sign-in is settled when its number is stored or the broker refused it. One whose answer never comes,
  because it was lost or the gateway stopped, is given up four minutes after it began: twice the longest wait for a broker.
  Others that begin later don't change that. From then on the order is raised over what the slot holds, as above.
- **A confirmation counts for one connection of the pool.** The store or its keys may come back from a backup between two of
  them. The gateway sends each order that the store hasn't confirmed at the pool's present connection, about every minute, to a
  store that has caught up; any other store hears the orders before it is used. A confirmation that arrives after the pool
  connected again doesn't count. When nobody has ever confirmed an order for an hour, the gateway's log says so. It isn't
  part of the readiness check: a pool that is away must not take the gateway out of service for everybody else.
- The gateway signs an order also for a workspace that is stopped or being deleted, since it gives nobody access.
- **The numbers can be used up,** by about two million orders in more than two days. That is accepted: whoever can send so many
  can destroy every credential anyway. Such a store takes no new sign-in, and the way out is
  [the workspace's next store](#pool-and-gateway).
- **Repeating an order is always allowed,** also when it was confirmed before. After a [restore](#after-a-restore) that is
  how a product makes sure. An order changes the store key also when the broker finds nothing to delete, because a newer
  file may hold the credential under the same key. Only if this file had the order recorded, and changed its key after
  that, a repeat confirms and changes nothing. For names it doesn't know the store keeps no record, so such an order always
  changes the key. The broker's change log has one entry, with the number, for what went. Each order has its
  receipt.
- Copies in the operator's backups last as long as those backups do. The operator states how long that is, in days, and
  the API passes it on as `backup_days` (`kelso-gateway serve --backup-days`, `KELSO_BACKUP_DAYS`). It covers backups of the stores, of their keys and of the gateway's database, whichever last longest. It
  stands with a connection that is `destroyed`, counted from `destroyed_at`, and with a workspace in deletion once all
  its credentials are destroyed, counted from `credentials_destroyed_at`. It is absent when the operator states
  nothing, and 0 when none is kept. Until when a backup may still hold a deleted workspace's rows is another fact,
  `backups_until`.
- **A deleted workspace's store goes as a whole.** That is ordered once nothing begins in the workspace any more, its drafts are done
  with, and no browser run is open. The time that is then given as `credentials_destroyed_at` means one thing: the keys in the
  pool's present and former stores are gone. The pool has said so at its present connection. After another one it isn't known until the pool has
  said it again. If the pool's operator keeps backups that hold keys, those have to age out, and only the operator can say for how
  long they are kept. The order's entry in the audit log says how many connections were ended at their service, and how many were not
  or aren't known to be: none is yet, as the next point says. Connections that were removed in kelso before count too.
  A store that the workspace had before its present one counts as destroyed by its pool's word alone, and no longer once the pool names it
  again, for instance after a backup, until the pool has said anew that it removed it.
  On replacement, a confirmation counts only if it belongs to the pool's current connection.
  The seal rechecks present and former stores under their row and pool-epoch locks. A reported return before it takes back the
  outside result and any earlier settlement; removal is ordered again, and the final outcome follows the new confirmation or
  settlement. After the seal the record stays historical. Earlier former-store records that kept no epoch or settlement need a
  new confirmation, or the operator settles them again after revoking their pool.
  `credentials_destroyed_at` is given only when everybody who held a credential of the workspace has said that it is gone: its
  pools, and its browser hosts for the sign-ins in their profiles. It stays absent for good when the operator settled a store
  without its pool or revoked the pool, when people ran a broker themselves, or when a browser host is gone with its profiles.
  The app isn't left to guess: `credentials` says `destroyed`, `not_confirmed` or `none`. With `not_confirmed` the product
  should have the person end the access at the service.
- **At the service.** Whole-workspace deletion tries eligible service endings in the pool before removing its store,
  as [40](40-oauth-app-use.md#revoking-at-the-service) describes. Disconnecting an account or removing its user currently
  destroys kelso's own copy without attempting a service ending. The connection's `service_access` then says `not_attempted`,
  plus the connector's manual revocation page and instructions when known. Its `reason` is
  `individual_disconnect_not_supported`, `user_removed`, or `credential_out_of_reach` when the credential was in a store
  that the workspace has no more. A connection that only the workspace's deletion ended has none.
  The service may still list the access until the person removes it there. This replaces `provider_revocation`;
  there is no compatibility copy. The per-connection vocabulary also has `ending`, `ended`, `not_ended` and
  `not_known`, for a later implementation of individual service ending. Ending one connection must not end another
  connection's or product's access.
- Other connections and the shared OAuth app are untouched. A restored workspace has its connections as they were,
  but none that was destroyed by an order of its own.

### The account keeps its limit

The [account index](06-broker-protocol-and-grants.md#account-pin-and-the-account-index) stops a gateway from opening a
second, wider connection to an account. Destroying a connection must not free the account from that limit, or a
compromised gateway could destroy a narrow connection and silently connect the account again with more access.

So the limit belongs to the account, not to the credential:

1. For every account that was ever active, the pool keeps an **account limit**: ceiling and locks. It is written in the
   transaction that activates a credential or changes the connection's ceiling. Destroying a credential doesn't touch
   it, so nothing has to be copied or merged then. A connection whose credential is destroyed no longer holds the
   account: another may sign in to it, once the old credential's keys are gone, and from then on only that one's
   ceiling changes the limit.
2. **What an account may do** is always the intersection of the product's cap, the connection's ceiling, the account
   limit and a limit set on the pool host. The broker applies it at every execution, so a new host limit also binds
   connections that already work. A new connection to the account starts under it, and nobody has to confirm anything.
   Where the limits have no person in common, the connection does nothing, because a ceiling can't say "nobody".
3. A limit widens only as the connection's own would have: on the pool host, or through the tunnel once
   [ADR-0043](../adr/0043-remote-widening-up-to-the-cap.md) is built and only for what the tunnel had narrowed.
   `ceiling apply --allow-changes` names changes, uploads, raw requests and the service's own tools, so it widens only these
   and leaves the account's other limits as they are; a whole ceiling replaces them. A lock
   goes with the account too: the next connection gets it, no other connection to the account widens past it, and
   while everything is locked, a sign-in through the gateway is refused (`ceiling_locked`, which the gateway sees as
   `local_only`). [A lock ends only on the host's order](#when-an-accounts-lock-ends).
4. A limit set **on the pool host** holds for the account in every workspace of the pool, and outlives the workspace. A
   limit set through the gateway is removed with its workspace and doesn't apply in others.
5. An account is stored as a keyed hash of connector, instance and the service's own account id, with the workspace
   included except for host limits. The key belongs to the pool and is separate from every store key, so destroying
   credentials or a workspace doesn't lose host limits. After a rotation the pool looks up with the old key too, because
   a hash can't be computed again without the account. The key can change only when the pool starts.
6. **Limits that can't be read allow nothing.** That includes a lost key and a limits file that is missing or doesn't
   know the key a store's limits were written under, which would otherwise look like accounts without a limit.
   Destroying and disabling still work. The host limits and the names of the keys are in one file of the pool. It is
   made only when the pool is set up, on an explicit order; without it no pool opens. A setup that breaks off can
   leave a file that nothing opens. It says so, and the operator deletes the file and sets the pool up again. Only the
   host [gives up a limit that can't be read](#when-a-limit-cant-be-read).
7. **Save the limits file together with the stores.** A store restored from a backup has the limits of that time: what
   was narrowed since is wide again. The same holds for the limits file, and nothing notices it: host limits set since
   the backup are lost and must be set again. An app's [creation cap](#the-creation-cap-of-an-app) is in the register and comes
   back with that: look at `pool status` after a restore. A store's own cap is in the store and comes back with that one: run
   `settings show` in the folder of each store that was given one, and apply it again or `--follow-app`.
8. **A personal connection's binding to its owner isn't part of the limit** or its lock, or whoever signs in once to a
   shared mailbox would keep everybody else out of it. People the host chose for the account are. If they leave out
   the person who signs in, that is refused with `ceiling_locked`, not as an account that somebody else has connected.
   A personal connection whose ceiling the host limits to exactly its owner looks the same as the binding, so that isn't
   kept for the account. To keep an account for one person, the host limits a shared connection to it, or sets a limit
   on the pool host.
9. **An account that gets a better id keeps its limits and locks** ([06](06-broker-protocol-and-grants.md#identity-probe)).
   The first check or sign-in whose answer has both ids tells the broker that they are one account. In the transaction
   that stores this, the limits and locks of both become one, also when the connection they came from is gone. Both hold;
   if they have no person in common, the check or sign-in is refused with `ceiling_locked`, and nothing moves.
   - From then on a limit or lock holds at once for every connection of the account, whichever id it is still pinned to
     and whichever connection it was set through. Clearing it clears it for all of them, and no later sign-in brings it
     back. The broker keeps every id it knows of an account as long as a connection is pinned to any of them, also when
     the connection that proved the id is gone.
   - A connection whose pin moves counts as at a sign-in: if its own ceiling is narrower than the account's limit, the
     limit follows it, so a check can narrow the account for its other connections once.
   - A limit set on the pool host is for the whole pool, where another workspace may know only one of the ids. It stands
     under each id by itself: the account is held by all of them, and the host's order clears the ids it names.
   - **A limit or lock under an id that no answer names any more is lost for the account.** An example is a connection
     through an OAuth app that was replaced: once its credential is dead, nothing tells the broker whose bot it was. The
     person can then connect the account again with more access than before. The host has to set the restriction again.
     Checking each connection while its credential works avoids this. An address that changed before the connection moved
     is another example.
   - **An address can become somebody else's** ([06](06-broker-protocol-and-grants.md#identity-probe), Google), so a new
     sign-in that shows it doesn't make two ids one account; only a check with a connection's own credential does. The
     new account still takes over the limits and locks of the address, once, when its connection is first pinned: it can
     be the same person, who mustn't get more access by connecting again. While a connection is pinned to the address,
     the address keeps its own limit too, and from then on each changes alone: clearing one leaves the other.
10. **A sign-in must name its account.** A slot without an identity probe, such as the one for a service's own MCP
   server, takes a sign-in through the gateway only once the connection has an account. Then everything that holds for a
   sign-in to that account holds for it: the limits, a full lock, one connection per account, and the wait for the old
   credential's destruction.

What this doesn't protect: a compromised gateway can connect an account limited in one workspace again in another, up to
the product's cap, if it gets the person's browser through the provider's flow, which may be silent. An account index
over the whole pool would prevent that, but would let one workspace limit another's and show that the account
is connected there. Two more gaps:

- A sign-in in a slot that names no account may be for another one than the connection's. It then works within the
  limits of the connection's account, not within its own.
- A server with a second DNS name counts as another server, and an account whose id changed as another account. Neither
  has the old limit.

**For products:** put choices a person may change later into policy, which the product can loosen again within its
ceiling. Narrow the broker's ceiling only for limits meant to last: they stay with the account, so they also hold for
another person of the workspace who connects it later, and only the pool host widens them. A clipped connection says
so (`limited: true`) without giving a reason.

**Built at the broker:** points 1 to 9 in a pool's store, with both repairs, but without a command for host limits or
for a new key. Staged sign-in answers report partial clipping with `limited`. Ordinary state reports still show the
connection's own ceiling; a host limit there is seen only as a refusal.

#### When an account's lock ends

The gateway can take the credential of a locked connection. So what the host does with another connection of the account
mustn't end the lock by the way. The limit keeps what each connection's lock adds, by connection id, and the account's
lock is all of them together:

| On the host | The account's lock |
|---|---|
| lock a connection | gets that lock added, whether or not the connection has a credential. It never gets less, also when the connection had a stricter lock |
| `lock clear` on a connection without a lock | stays as it is |
| `lock clear` on a connection with a lock | loses only what that connection added. What the other connections of the account added stays, with or without a credential. A connection that signed in under the lock has a copy of it, and that counts too |
| delete a locked connection, or give it another account | keeps what it added, except a copy that the account doesn't need (below) |
| `lock clear <connection> --account` | ends, for all connections of the account that the connection has now, and for no other one. A connection without an account, such as a deleted one, stands for the account it locked. If it locked several, the command refuses and lists them |
| `lock clear <account> --account` | ends, for all connections of the account. `<account>` is an id from `manage show` |

`lock clear` says when the account stays locked, by which connections, and what ends it. It also names the accounts that
the connection locked before the host gave it another one: their locks stay. `manage show` lists every locked account
with the connections that locked it, the deleted ones too, and `connection list` shows the account's lock on each
connection. One account that can't be read doesn't hide the others.

A connection that signs in to a locked account gets a copy of the lock, so that it shows it. The copy goes when the
connection's last credential is destroyed or the connection is deleted, if the account stays locked as much without it.
Otherwise each sign-in to such an account would leave one more, until the account has as many locks as it can have and
no sign-in fits. If the copy is all that still locks the account so far, it stays: no order of the gateway ends a lock.
A lock the host sets on the connection is no copy, also when it had one before.

The account's id there (`lim_…`) comes from its keyed hash in the store, because the store doesn't know the account's
name at the service. It changes when the limit is stored under a new key, so take it from `manage show`.

#### When a limit can't be read

A damaged limit keeps its account from working, signing in and being unlocked. `manage show` lists it with its id and
the command that repairs it. That is an order of its own, because it can lose something:

- **`limit reset <account>`** replaces the limit of one account. The new one is what the ceilings and locks of the
  account's connections allow together, with or without a credential. If the account has none, it has no limit until
  the next sign-in. What only the old limit knew is lost: a narrower ceiling, and locks of connections that were
  deleted or got another account, or from before a `manage reset`, which leaves the locks of accounts. A limit that can
  be read is refused, because `ceiling apply` and `lock clear` change that one.
- **`limit reset --all`** gives a store another limits file, when its own is lost and no backup has it. It makes the
  limits of all accounts in the same way and names the connections whose locks are lost, as far as they can be read.
  While the file fits the store, it is refused. Until then no lock can be ended and every account is listed as
  unreadable: the names in the store fit no account, so each connection would look as if it had left. No connection can
  be locked either: with the right file back, that lock couldn't be told from a copy, which a gateway's order may end.
  In an emergency the host disables the connection (`connection set <id> --status disabled`): that is faster, works
  without the right file and loses nothing. Host limits were in the lost file, and must be set again.

If only the key backend is away, there is nothing to repair.

### Admission of servers for typed sign-in

Before a customer enters a secret for mail, Mattermost or self-run GitLab, a pool's host admits the servers.
The local-only `kelso-broker pool sign-in-servers apply [--file FILE]` sets `sign_in_servers` in the existing
host list; all its managed products go by it. It changes only admission, with the register's numbered
compare-and-swap, preserving concurrent product and app changes. `pool host-list show/apply` includes it too.
A separate broker takes no such setting; its ordinary sign-ins and credentials are unchanged.

Each service has one rule: `public` permits manifest-valid public servers without individual approval, plus
any exact trusted origins in `servers`; for mail only on [the usual ports](#the-form-for-a-mailbox). `list` permits only its nonempty `servers`. An absent rule closes the
service. An origin is `protocol://host:port` with an explicit port, a canonical lower-case hostname or IP,
and no path, userinfo, wildcard or query. Mail uses `imap` and `submission`; Mattermost and GitLab use `https`.
The listed origins may resolve to private addresses, including loopback under the existing network guard.
That exception belongs to the exact protocol, host and port, not to another service or port on that host.
Always-forbidden and host-added forbidden ranges remain forbidden, even for listed origins.
Public admission never inherits a private exception from another connection's dialer.

The settings parser bounds a rule at 1,000 origins and the encoded host list at 1 MiB, and names an exceeded
bound. Other broker-local objects keep their existing size bound. The existing settings change log and store
notifications cover admission; there is no second settings store or new tunnel message. `show` and `apply`
say which services admit any public address, which trusted origins are added or are the only ones, and which
are closed. `show --json` produces apply-shaped JSON; an empty array closes all three.

The per-server dialer reads present policy before preparation and every new connection, checks every DNS
answer, and resolves and checks again on dialing. After lookup and after connecting, it re-reads admission and
private-address permission: a changed decision refuses the result, closing an opened connection before any byte
is sent. No host-list lock is held across these waits. The staged service must also recheck before activation and
use, including a reused network connection. Admission cannot widen a manifest's fence or weaken TLS.
Mail uses this setting for staged password sign-in, activation, authentication and live use, including cached
IMAP sessions. Staged Mattermost and GitLab tokens also check activation, HTTP/socket use and streamed content;
ordinary credentials, OAuth and standalone brokers keep their existing local network policy.

## Broker pool

- The operator pairs the pool with the gateway once. For each managing app the pool host holds the
  [creation cap](#the-creation-cap-of-an-app) and the OAuth apps it may use. A label from the gateway changes neither.
- Each workspace gets its own broker identity, store and store key. **The managing app of a workspace is written into
  its store at enrolment and never changes to another app.** A later [take-over](#a-later-take-over) may only end it.
  Enrolment is keyed by the workspace id, so a retry finds the same store.
- A compromised gateway can enrol workspaces for an app the pool knows. It can't move an existing one to another app,
  read a stored credential or exceed the app's cap.
- **The workspace of a tunnel follows from the certificate chain:** the gateway finds the one registered broker CA that
  verified it, and takes the workspace from that registration. A CA can't be registered twice, and the broker must be
  active in that workspace. It never comes from a message, a header, the certificate's names or the broker id. Every
  session, lookup and renewal then uses the pair of workspace and broker. New and removed CAs take effect without a
  restart, and removal ends open sessions.
- Separate stores and keys limit mistakes and stolen files. They don't contain an attacker inside the process
  ([04](04-threat-model.md#compromised-broker)).

A pool has no pinned approvers, so it refuses connections that need an
[owner confirmation](26-owner-confirmed-connections.md): only services on fixed or well-known hosts can be connected.

A pool keeps its stores and keys in files on its host. It isn't the hosted pool of
[ADR-0008](../adr/0008-credential-store-modes.md), whose credentials lie sealed in the gateway's database; that stays
possible for later.

### Pool and gateway

The pool has one connection of its own to the gateway, the service `Pool` (`pool.proto`), beside the tunnel of each
store. It carries what no store's tunnel can, because that begins with an open store. The messages and their refusals
are fixed. [The pool](#the-pools-host) is built, and so is what follows here at the gateway: pairing, enrolling, and what comes
before a store is used, the numbers of the sign-ins, the orders to [destroy a credential](#destroying-a-credential), and a
workspace's next store. The gateway asks a pool for the store of each managed workspace. People [connect accounts](#connecting-an-account) there,
and disconnecting one, removing a user or deleting the workspace orders its credentials destroyed.

**Which pool.** The gateway asks the approved pool whose join token is the oldest. The workspace then waits for that pool, however long it is
away: no other one is asked unless the operator revokes it. `kelso-gateway admin managed-workspaces show` names the pool and what
the workspace waits for: the pool, a store whose broker was revoked, or then a [background job](#several-workspaces-what-must-hold-first). The gateway's log does too, when it asks and again after 10 minutes, and the home workspace's audit log names the pool once the
workspace is active. After both sides of enrolment commit, that gateway makes activation due and wakes its activation job.
The completion of a workspace's first healthy background rounds, and recovery of a failing round, also wake activation.
The activation job's wake delay is one second; periodic discovery remains the recovery path if a gateway
stops between a commit and its wake. No gateway activates a workspace before checking its store and background readiness.
Without a pool every workspace stays `creating`. Approving one lets those that wait go on at once.

**Pairing.** A pool will hold the accounts of many workspaces, so no workspace's admin lets one in. The gateway's operator does,
on its host: `kelso-gateway admin broker-pools token` prints a token of its own kind with the command for the pool's host
(with `--binding-only` where no public authority signed the gateway's certificate), and `approve` takes the pool's id and the
code that its host shows. The broker CA of the operator's workspace signs the pool's certificate. `revoke` ends a pool for good, and
the tunnels of all its stores with it. It also takes back a token that no pool has used, by the id that `list` shows.

**A pool can always come back.** Losing it would strand the credentials of every workspace in it. So what holds for a broker that
was off ([06](06-broker-protocol-and-grants.md#registration)) holds for a pool: its certificate, also one that has expired, gets it a
new one and nothing else, with no limit on how long it was off. If the answer to its first join was lost, a new token of the same
operator's workspace lets it in again with the same two keys, without a new approval (`kelso-broker pool setup --rejoin`). A pool that
still waits for its approval keeps the token that this is for. A revoked pool stays out, and is told so. Both ways back are in the
audit log. Whether a renewal is late follows from the certificate that was shown, so an old copy of the folder that renews beside
the pool is there too.

Its stores come back with it, and like every broker they [follow the changes of the grant key](06-broker-protocol-and-grants.md#gateway-keys)
that they missed. In one case they can't: a key was revoked while the store was away, or changed under a gateway from before that rule.
The store then connects but refuses every call. A broker would join again with `--rejoin`. A store has no join, so
[the pool's host decides it](#the-pools-host) for all of them (`pool repin --grant-keys`).

**One key, one role, within a workspace.** What a certificate is good for follows from the workspace whose CA signed it and from
what the key is there: a pool, a store or a broker, never two of them. A key that joins as a pool and as a broker at the same moment
is a pool: the gateway asks again whenever a broker connects or renews, and while its tunnel is open. Across workspaces
two things are refused: a store with the key of a pool or of another store, and an ordinary broker with a pool's. Otherwise kelso
doesn't compare: somebody can have the key of an ordinary broker let in elsewhere as a pool or a store later. Neither role lends the
other anything. Revoking the pool doesn't end the ordinary broker, which is revoked where it was paired. A pool and its stores make keys of their own, and the
pool's setup refuses a folder with a broker's key, also one whose join isn't finished.

- **The pool's certificate is good for `Pool` only,** and a store's for its tunnel only. The pool has no rights in the
  workspace it was paired from.
- **No message names a path, a key or an OAuth client.** The gateway names a workspace and its app. The pool's host
  decides which apps it serves, and whether ordinary workspaces.
- **Each connection of the pool has an epoch,** which the gateway counts up, and a nonce. A frame of another epoch
  changes nothing. A newer connection ends the older one.

**Enrolling.** The gateway asks for a workspace's store. The pool answers with an offer: a random enrolment id, the store's
public keys, and a signature by its identity key over all of that and the connection's nonce. The gateway keeps the first
offer. The same one again gets the same binding, so a lost answer costs nothing. Other keys, another app, another
enrolment or a replayed signature are refused. The store becomes a broker of its workspace, in the group `default`, or in one of its own
(`broker-pool`) where `default` requires an [assurance](06-broker-protocol-and-grants.md#attestation): nobody attested a store. A
broker's join token never takes the place of its enrolment. At each connection the pool offers again, unasked, every store that has no
binding yet, and names every store that is removed.

**Before a store is used,** at every connection of the pool:

| | Step | Stored before the next one |
|---|---|---|
| 1 | The pool opens the store held and reports its highest number and what it has retired | – |
| 2 | The gateway takes over what it didn't know | at the gateway |
| 3 | It sends its highest number and every order, confirmed or not, with a digest of all. Only an order that [waits for scheduled drafts](#destroying-a-credential) is left out | – |
| 4 | The store catches up, and the pool answers with the digest | in the store and its key backend |
| 5 | The gateway confirms these orders and makes a random permit for this epoch and store | at the gateway |
| 6 | The store's tunnel connects and names the permit | – |

- **No order falls between the word and the permit.** The gateway does step 5 in one transaction, which compares the digest
  with what it knows at that moment. If an order or a number came since, it sends a new word instead, and the store catches
  up again. An order after the permit goes over the store's tunnel.
- The pool answers the frames about one store in the order in which they came.
- Without the permit of the present epoch the gateway admits no tunnel, sign-in or new order for the store, and counts no
  confirmation. A crash at any step means a new connection and step 1 again.
- A tunnel that already runs may go on while the pool's connection is away. That is safe because a restore of the
  gateway stops all of them. No tunnel connects again on its own: the pool allows it only while its connection is up. But it ends when
  another process of the pool connects, which names another `run`: the older one may be a copy that wasn't stopped. An order to destroy
  goes over a tunnel only if its permit came from the process that is connected now.
- A store that is removed stays removed. The pool's word for it wins over any older order, and the gateway takes it over
  also when it has forgotten that it ordered it. If a backup brings the store back, the order to remove it comes again.
- **The pool says that a store is gone only of one that it removed:** the workspace's present one, or one from before it, whose keys it
  then destroys again if a backup brought them back. For any other it has an answer of its own: it doesn't have that store. That
  proves nothing, because the store may be in a newer copy of the pool's files, so the removal stays open, and the
  gateway asks again at each connection. If a folder without an enrolment lies there, the pool doesn't say so either: its host first
  takes the store in (`pool store adopt`).
- **What no pool can confirm, the operator settles,** for a workspace's stores: `kelso-gateway admin broker-pools stores` lists what
  waits, including earlier stores, and `settle` takes a store for gone that its pool doesn't have, or whose pool is revoked.
  A former store without current confirmation can be settled only after its pool is revoked. The command also settles those
  former stores of the named workspace during its final deletion; it refuses if any of them still needs its pool's word. In the first case
  the pool must have said so at its present connection, and nothing else of the store since. The settlement is in the workspace's audit
  log with the reason. If a pool names the store later, the order to remove it comes again.
- **A workspace gets another store only once the old one is gone.** Its admin may revoke the store like any broker, and the
  operator may revoke the pool. Each is final for that store. A store's file can also be lost. The gateway doesn't know that: the store
  has to be revoked first. When a store is asked for again:

  | The old store | What the gateway does |
  |---|---|
  | works | nothing: it stays the workspace's store |
  | was revoked, and its pool is there | it orders the old one removed, and asks for the next one when the pool has said that nothing is left of it |
  | is removed | it asks for the next one at once |
  | is in a pool that was revoked | it asks another pool at once; nobody can say what became of the old one |

  At the same pool the request names the old enrolment, and the pool makes a next store only if exactly that one is removed there.
  So a gateway from an older backup can't make a pool give up a store that is in use. The next store has an identity, keys and an
  enrolment of its own, and its numbers and orders begin anew: the old ones were for the old store, which stays out for good at both
  sides, also when a backup of the pool brings it back. An order that the old store never confirmed stays unknown; only the removal
  of the whole store ends that. **The accounts are connected again,** as new connections, because a connection belongs to one
  broker for good. A workspace that is being deleted gets no other store.
- An ordinary workspace's store hears the highest number but no order, and refuses one. The gateway doesn't order it removed
  either.

**At the gateway** the records of the pools, their epochs and whose stores they hold are on the identity side of the database
([29](29-workspaces-and-teams.md#the-identity-schema)), since a pool belongs to no workspace. The numbers, the orders and the
permit are among the workspace's own tables ([11](11-data-model-and-keys.md)). No transaction spans both, so everything that
decides on a permit is on the workspace's side, and the permit counts only while its epoch is the pool's present one. A step that
fails between the two sides is done again, by the running gateway or when the pool offers the store at its next connection.

**Everything has a limit** (`pkg/poolwire`). Both sides refuse a frame over 512 KiB before they decode it, compressed or
not. One list, in however many parts, has at most 4 MiB, and that is also the most either side keeps for one store. Only
one list at a time is put together on a connection. When something is full, it is refused or waits: a list that is too large
isn't carried out in part, the store stays held, and an order to destroy is never forgotten. The gateway keeps a place for
the order of each slot when a sign-in in it begins. A store that has no place left takes no new connection, but every
credential in it can still be destroyed.

`conformance/pool` has the refusals as cases for each side: one suite tests a gateway, and one a pool, against a gateway
that is confused, lies or comes from an old copy. A fake of each side passes its own suite. Gateway and pool must pass
theirs before the gateway enrols, orders or removes anything.

### The pool's host

`kelso-broker pool` sets a pool up, runs it and shows it. A pool has a folder of its own, which a broker's can't become, and
the other way round. With Docker Compose `KELSO_COMPOSE=true` in the pool's container has its messages name what runs in the install
folder ([Build a product on kelso](../setup/product.md#5-put-a-broker-pool-beside-the-gateway)):

| In the pool's folder | What it is |
|---|---|
| `broker.json`, `identity.json`, `certificate.der`, `trust-bundle` | the pool's registration at the gateway |
| `pool.db` | the register: the apps, [their creation caps](#the-creation-cap-of-an-app) and the limits the host set, [its list of products](40-oauth-app-use.md#the-hosts-list), its [OAuth apps](#oauth-apps), and every enrolment |
| `keyring` | the keys of all stores, and one for each secret of an OAuth app |
| `limits.db` | the [limits of accounts](#the-account-keeps-its-limit) |
| `stores/<workspace>/` | a store with its own identity, certificate and settings |

- **A new pool takes nobody.** The host names each managing app (`pool managing-app allow`), or allows ordinary workspaces
  (`pool ordinary allow`). A running pool then takes up the workspaces that it refused before in the same connection: the gateway
  asks again for those only when the pool connects. Refusing one later ends no store. Whether the app's customers' accounts may be changed is
  [a flag of the same command](#the-creation-cap-of-an-app).
- **A place in the register comes before anything else of a store:** before its folder, its identity and its keys. A crash at any
  step goes on there and makes nothing twice. A store that is bound is never made anew. A removed one keeps its row, so an
  old copy of its folder is removed again and not used.
- **The host's limits** (`pool limits set`) bound the stores, the enrolments under way, and the disk space that stays free.
  Beyond them an enrolment is refused (`CODE_POOL_FULL`) before anything is stored.
- **Every store has a lane of its own.** One whose disk doesn't answer holds up itself and no other. How much may wait, for one
  store and for all, is bounded; an order that finds no place is refused, and the gateway sends it again. What waits for a
  connection that has ended is taken back, so a store that hangs doesn't use up the places of all while the pool reconnects.
- **A few stores at a time work on a list.** After the pool connected, every store has one of up to 4 MiB to send and one to
  carry out. All of them at once would need gigabytes. A store that hangs meanwhile gives its turn back after 10 seconds.
- **The key file and the register are shared.** If a write to one of them doesn't end within 30 seconds, no store can work, so
  the pool ends its tunnels and the process. A pool that is asked to stop waits no longer than that either, whatever hangs. It
  keeps its lock until the process is gone, so that no second pool begins beside a write that may still happen. Whatever runs
  the pool must start it again.
- **What keeps a store closed is said in `pool status`.** The host can then put the right file back, go on without what the
  missing keys opened (`pool store accept`), remove one damaged credential (`pool store remove-credential`), or take in a
  store that an older register doesn't know, or takes for a new one (`pool store adopt`). None of these is offered to the gateway.
- **A store that such a register takes for a new one can itself be lost,** with only its keys left, or its file can be half
  written. Then it isn't taken in. The host puts the right file back, or gives up what it held (`pool store reset`): the same
  enrolment gets an empty store, and the old keys are destroyed when that store makes its own. If the identity in the store's folder
  is missing too, nothing can go on as that enrolment: it is dropped, and the keys are destroyed at once. No file goes without this
  command.
- **A damaged file is one store's trouble.** The pool looks at a store's file before it opens it, because a missing page would
  end the process and with it every store.
- **An enrolment that the gateway doesn't want is dropped only if its store was never used.** The register alone can't tell, because
  it may be older than the store. So the pool looks at the store's file and its keys first. A store that was used, or that can't be
  read, stays closed with everything it has until the host decides.
- **A store's folder takes a broker's commands** while the pool runs (`kelso-broker --state-dir … connection list`). What
  belongs to all stores, such as the gateway's identity, is changed at the pool (`pool repin`).
- **A store trusts new grant keys only if a key signed them that it trusts, or if its host says so.** When a key was revoked while the
  pool was off, its stores connect but refuse every call. A store can't join again, so `pool repin --grant-keys` has every store take
  the keys that the gateway's next binding brings. The gateway proves its identity to the pool for that, as at the first binding; if
  the identity may be stolen too, it is replaced first. Credentials, consents and keys that the host revoked stay as they are.
- Whoever reads the pool's folder has every credential in it. Its key file must not be in the same backup as the stores
  ([After a restore](#after-a-restore)).

### The creation cap of an app

`kelso-broker pool managing-app allow APP --allow-changes` lets the accounts that the app's customers connect from now on be
changed, not only read. The words and their meaning are those of
[`join --allow-changes`](06-broker-protocol-and-grants.md#account-pin-and-the-account-index): changes, raw requests, the service's
own tools and uploads. Only the size of a file differs: each connector's own maximum stays, as in a store that is read only. Without the
flag new accounts are read only, and the command says so and names the flag.

| | |
|---|---|
| Whom it protects | the product's customers, from a product or gateway in wrong hands: no account can be connected with more than the host allowed |
| Who lifts it | the pool's host, with this command. No message of the gateway and no route of the product does, and neither can move a workspace to another app's cap: the app is the one in the store's [enrolment](#broker-pool) |
| What else applies | what the person granted at the service, the app's [ceiling](#the-ceiling-and-the-stop) at the gateway, the workspace's policy and the [account's limit](#the-account-keeps-its-limit) |

- **One setting holds for all stores of the app,** present and new ones. It is in the pool's register, and each store reads it there
  whenever it needs it. So a store that was closed, or comes from a backup, can't have an older one of the app's. Each store only writes
  into its change log that it changed.
- **Only a flag changes it.** `allow` again without one leaves it as it is, `refuse` too. `--allow-changes=false` makes new accounts read
  only again. `pool status` shows each app with its cap.
- **The host can give one store a cap of its own,** wider or narrower, which then counts whatever the app's becomes. `settings apply` in the
  store's folder does that when it changes the cap. It takes the settings as a whole, so a cap that is the same as before may only have
  been passed on: then it stays as it was whose cap counts, and `settings apply --own-cap` keeps the present one for this store.
  `settings apply --follow-app` goes back to the app's. Each of them says which one counts now. Settings that
  were saved while the app was open and are applied after it was closed differ from what counts, so they give the store its own wide
  cap. The store keeps its own cap in its own
  file, so an [older store brings back an older one](#after-a-restore).
- **What the gateway narrows in a store's settings counts beside the app's cap,** so it can't keep open what the host closes. It can hold
  more back than was meant: narrowed while the app was read only, the store stays read only. `--follow-app` ends that too.
- **The command names the stores that don't go by the app's cap alone,** with what to do: those with their own, and those where the
  gateway's narrowing allows less. `pool status` shows a `problem` for an app whose cap can't be read. New accounts are read only there
  until the host sets it again, and refusing the app works all the same.
- **Accounts connected before keep their ceiling,** in both directions, and the command says so. Nobody who connected an account to be read
  finds it writable because of a setting made later. Opening the cap doesn't help such an account when it is disconnected and connected
  again either: its [limit](#the-account-keeps-its-limit) stays. The host opens one with `ceiling apply --connection … --allow-changes` in
  the store's folder, while it is connected. A connection whose credential expired or was refused is still connected, and keeps its
  ceiling when the person signs in again. One whose credential was destroyed is not: what is connected there next is within the present
  cap, unless the host named the account itself (`connection set --account`). Naming an account again that kelso already knows by its
  stable id doesn't count as that.
- **Closing it counts at once for new accounts,** also for a connection that waits for its sign-in and for a sign-in that is under way: it
  goes through and ends with a connection within the present cap.
  An account that is connected goes on as it is until it is disconnected, or until the host narrows it.
- **The product sees it.** What a product can ask for isn't refused but cut, and the connection says `limited: true`, when it is connected and
  in the list. A size of files that the connector wouldn't exceed anyway is no such cut.
  Before anybody connects, `new_accounts` in [the list of connectors and in a new session](#choosing-how-a-person-signs-in) says whether
  new accounts are read only, and the connect page tells the person. The broker reports it with its offers, by the cap that counts for
  the store. Nothing is decided by that report.
- A pool from before this setting has none, so its apps are read only, as they were. A store whose cap was changed there keeps it.

### After a restore

A backup brings old data back. For managed workspaces that is a question of security: an old database forgets stops,
removed users, retired keys, used assertions and that an approved call already ran; an old store of the pool still holds
credentials that were destroyed since.

- **The database has a `history`,** which the command changes after a restore. Clients [compare it](#when-the-history-changes)
  before they conclude that something has ended. It tells them about a restore; it doesn't prevent one. A product also
  names a [starting taint](#what-the-product-must-do) for the conversations it already had.
- **A database restore ends with a host command** (`kelso-gateway admin restored`), while every gateway is stopped.
  The schema owner gives both sides one new `history`, revokes managed token families and ends open managed approvals
  and approved calls that have not run, and **stops every managing app**. An execution that may have left is unknown,
  never replayed. Home and ordinary-workspace tokens and approvals are unchanged. The reset and both histories commit
  together. Open connect sessions are ended first, with their cleanup orders committed before this reset and no broker
  contact. An interrupted command is safely run again; already ended sessions and their cleanup are unchanged. The command
  needs the workspace and identity runtime logins as well as the schema owner and prints the number of sessions ended.
  The operator checks each app's keys, ceiling and stops before
  starting it. The product then repeats its own removals under the new history **before serving customers again**.
- **Earlier signatures stay refused after an app starts.** Management tokens, managed client authentication and user
  assertions must be issued after the command's time plus the existing 5-second clock allowance. The allowance is added
  to the cutoff, never subtracted. There is no new claim. For client authentication without `iat`, an expiry beyond the
  longest assertion that could still have been valid proves freshness conservatively; a new short-lived one may wait
  up to five minutes and five seconds. Products should generate fresh signatures with `iat`. The operator checks clocks
  first. Inside the reset transaction, the command refuses a time before either stored cutoff and names both times;
  correct the clock or wait. Only the schema owner can override a wrongly recorded time with
  `--earlier-time-was-wrong`, accepting that previously refused signatures between those times may work after app restart.
- **Later: independent rollback evidence at managed admission.** Surviving signed audit pins can expose an older database
  or a fork and should then hold managed work for operator recovery. A pool reports sign-in and retirement maxima, not
  a database history or all forgotten intentions. Neither can replace the command: restoring the matching old witnesses
  too is unobservable. This additional admission check is not built in this step.
- **A pool opens no store before the gateway told it what was destroyed.** This happens at every connection, so nobody
  has to notice a restore. The gateway keeps the newest destroyed generation of each connection and the removal of each
  workspace for as long as the operator keeps backups. The pool carries out what it missed and then opens the store. A
  store the gateway doesn't know stays closed and is reported, never deleted.
- **Until then the store is held:** it opens without changing a key, says which sign-ins it has retired, and refuses
  everything else. An old copy that is only looked at therefore destroys nothing the newer file needs.
- **Catching up** counts as a whole or not at all: no number up to the gateway's highest is given again, every order is
  carried out, and only the store's present key stays in the key backend, also when no order was new. An order that the
  file didn't have yet changes the key, and so does any order when the gateway knows a newer sign-in than the file. Orders
  for names that the store doesn't know count as had when all of them are the same as the last time. After a failure the
  store stays held, and the pool tries again. A store that is in use already carries the orders out even if a damaged row
  stops the key change, and confirms none of them.
- **A key is destroyed only when the file explains it.** The store stays held if the key backend doesn't have its key, or
  has one that the file can't account for: then the store or the backend is older than the other, and going on would make
  the newer file unreadable for good. The file accounts for its own key, older versions of it, and the one it wrote down
  before it asked for it. Only the host can decide to go on. A credential whose key the backend doesn't have is lost then,
  and its account must be connected again. Another key with the same name is noticed too, and so is a credential that needs another key
  than the store's. A store in use that finds this out is held again.
- **A missing or empty file isn't made anew.** Creating a store is a step of its own, at its enrolment. A new file whose
  key space already has a key waits for the host.
- **A damaged file stays held.** A new file writes down that it has no key and that its numbers are zero, so nothing
  counts as new or as zero because it is missing. Before the store says what it retired, and before any key changes,
  its numbers, key reference, open key change, slots, withdrawn consents and credentials must be there, have their
  form and agree. The host reads the reason. A store in use looks at the same things before every key change, and at
  the checksum over its numbers, keys, slots and withdrawn consents before every write, so that no write makes damage
  look right. If something doesn't fit, it is held, unless that is only a credential's row: then no key changes until
  an order covers it or the host has removed it. The error names its connection and slot. If the row's own name is
  damaged, only the store as a whole can be removed.
- **After an older file went on, the newer one is lost at the next key change.** An older file whose key the newer one still
  has is explained, so it goes on by itself, and every destruction, replaced sign-in or deletion there ends the newer file.
  So a newer file that was set aside is never put back once the older one was in use.
- One case can't be told apart: a copy made in the middle of a key change, and the file itself after a crash there. If the
  gateway knows a newer sign-in than the file, the store waits for the host. If not, it goes on with the key that change
  made, and the newer file opens with it too, until something else is destroyed.
- The gateway in turn takes over what the pool has retired since, so an old database makes no destroyed credential look
  alive.

**If database and pool are restored to the same old state, nothing notices by itself.** The operator must run the
command before the gateway serves anyone; the instructions for restoring must say so first. A compromised gateway can
also hide a destruction from a restored pool. So today a pool's key backend must not be part of the same backup as its
stores: a store key destroyed there stays destroyed. An encrypted backup of both together can be added later without a
new format, because every store catches up before it is used. It would still have the gap named here.

**Built:** the held store, catching up, enrolment and the offline managed-authority reset. The pool commands and protocol
use catch-up before admission. Under the restore lock the owner inventories managed workspaces surviving on either side,
then releases the table locks before `managed.EndConnectSessionsForRestore` uses the workspace runtime login. Session
endings and cleanup commit before the owner resets authority and publishes the new history.

## OAuth apps

For each connector a managing app offers, kelso uses the first that exists:

1. the managing app's own OAuth app;
2. the host's app, if the operator allows it for this managing app;
3. none: the connector isn't offered, and `GET …/connectors` says why.

Before people can connect, the operator says which product the managing app is (`kelso-broker pool host-list apply`, with
`{"products": [{"id": "…", "managing_app": "app_…"}]}`), enters an app (`pool oauth-app set`; the host's also needs `allow`)
and sets the return addresses, connectors and [branding](#branding). Without the first, every connector is reported as
`no_oauth_app`. In all, for a product whose customers' accounts it should change:

```
kelso-broker pool managing-app allow app_… --allow-changes     # without the flag: read only
kelso-broker pool host-list apply                              # the JSON above, on standard input
kelso-broker pool oauth-app set github --client-id …           # the secret, on standard input
kelso-broker pool oauth-app allow github --client-id … --managing-app app_…
kelso-gateway admin managing-apps connect-settings --app app_… --file settings.json
```

What the product may do is also limited by its [ceiling](#the-ceiling-and-the-stop) at the gateway.

The pool reports these offers through the existing `StateReport.consents`, also before a store has any connection.
Its optional `sign_ins` message contains `SignInOffers.offers`: one `SignInOffer` per installed connector OAuth
authorization with an identity probe, with `connector`, `major`, `authorization` (the manifest variant id), `app` and
`reason`. An offered row has `app: product` or `shared` and no reason; otherwise `app` is empty and `reason` is
`no_oauth_app`. When the selected app was entered before the connector gained another token server, the entire app
is unavailable with `app_needs_servers`: the host re-enters it for the present servers. Offers and sign-in use the same
metadata-only destination check over the complete resolved OAuth fence, not only the selected authorization's endpoint.
There is no client id, product name or secret. App choice is the same as sign-in; the selected app must
be allowed for the immutable enrolment's managing app, which the host's list must name as a product, and entered for
the listed token server. Slack is offered with the pool's shared app/workspace limiter; independent stores do
not acquire independent service budgets.

Slack offers bot, read-only person, full person and person without search authorizations. Only the selected
token is retained when one install returns both bot and person tokens. Identity is `auth.test`'s team and user:
for the bot this is the bot user, not its installer. Another person's connection to that bot in the same managed
workspace returns `already_connected` without account metadata, which the session calls `bot_already_connected`. The page says: "This Slack bot is already connected by somebody
else in this workspace." Separate stores can retain the same installation;
ending one destroys only its local copies, reports `not_ended`, and does not revoke or uninstall it at Slack.
The service may still list the app. A pool does not infer exclusive ownership from an installation.

Slack can add previously granted user rights to a read-only sign-in. A staged `oauth_user_read` selection with
a durable read-only connection ceiling may accept these, retaining actual granted `account.scopes`; the broker
still refuses writes. The session page compares the selected authorization with the actual scopes and says:
"Slack gave more than you chose; kelso uses only reading." With a writable ceiling the existing extra-scope
refusal remains. Ordinary sign-in behavior is unchanged. Rotation-enabled apps use the general serialized
refresh and durable rotated-pair commit; refresh is used whenever Slack returns one, including nested user
tokens. A definitive renewal refusal keeps the existing sign-in-again classification rather than retrying the
spent token. Slack API authentication refusals retain their connector classification and plain reason.

Products get the chosen token's operations within the ceiling and polling watches, with no customer Events
socket provisioned. Bulk history remains closed through a shared cloud app; the host's existing switch for a
product's own app is unchanged.

Google offers its three authorizations: calendar with sending, mail with files, and all of them together. The account is
Google's `sub`, never the mail address: the same address with another `sub` is another account, and a reconnection to it
is refused. A person can untick single rights at Google. The account then shows the rights that were really granted and
works for those; Google refuses the rest, and kelso doesn't ask again by itself. If Google gives no refresh token, the
access would end within the hour, so the sign-in ends with `refresh_required`, and a connection that is being signed in again
keeps its credential. kelso drops the short token without revoking it, since revoking could end the other one too, and
Google still lists the app. The person has to sign in again. When Google refuses a renewal for good (the access was revoked, or the
app is in testing, where it lasts seven days), the connection asks for a new sign-in and isn't reported as an outage.
Ending an account destroys kelso's copy only. Revoking at Google could end everything the person allowed the app, in other
stores too, so kelso doesn't do it and names [Google's page](https://myaccount.google.com/connections) instead: until the
person removes the app there, Google still lists it.

Google's MCP servers: the account's operations use Google's API, and its sign-in is never sent to the MCP servers by itself.
They don't work for an account connected this way: a pool has no app or sign-in of their own for them, and a connect
session doesn't state that the one app is marked for AI agents (`one_app`).

Absent `sign_ins` means unknown (an older broker or an unreadable host registry); a present empty message is a known
snapshot with no authorizations. The existing `ConsentReport.number` and `Hello.run` order it. The initial state
report includes it; host app commands notify every open store, and the health-driven report digest includes offers
so later changes are reported too. Host-list changes use their existing notification. These rows describe sign-in
availability; the slot consents and [abilities](40-oauth-app-use.md#permitted-use) still decide permitted use.
`listManagedConnectors` reads them.

Beside the offers, `SignInOffers.new_accounts` says what the [creation cap](#the-creation-cap-of-an-app) that counts for the store lets a new
account do: `read_only` or `changes_allowed`. An empty one, as from a broker before this field, or a word that the gateway doesn't know
means not known. A change of the cap is reported like a change of the offers. The gateway only passes it on.

Which app may be used for whom, and what a shared app is closed to, is in [40](40-oauth-app-use.md#permitted-use): for some
services the host's app isn't available to outside products unless the operator permits it.

The same list says for each way to sign in, in words for people, what the service will ask the person for, and whether that
includes writing, so that a product can explain it before and [let the person choose](#choosing-how-a-person-signs-in). GitHub has
one way: its OAuth apps have no narrower form for private repositories.

- The secret is set on the pool host and stays in the pool. Setting it through the API, sealed to the pool, comes later.
  The commands are `kelso-broker pool oauth-app set`, `allow`, `refuse`, `forget-previous`, `remove` and `list`. An app set
  with `--owner` is that managing app's own. Any other is the host's, and nobody may use it until `allow` names them.
  `list` says whose each app is.
- **A managed store has no slot for an app.** It asks the pool for the app at each sign-in and each renewal, so a change on the
  host holds for every store at once. A put into a slot for an app is refused there (`app_secret_local_only`).
- **An app is its provider, client id and owner, and these never change.** A connection records the app and keeps it.
  Another client id is another app, and connections move to it by reconnecting.
- **The secret belongs to the app, not to the connection.** Every exchange and refresh uses the app's current secret, so
  a rotation changes one place. During a rotation the pool keeps the previous secret too, and tries it once when the
  provider refuses the current one as a client. The operator ends the overlap; entering the current secret again doesn't. If the
  provider refuses both, the connection reports `oauth_client_rejected` and keeps its credential until the secret is corrected.
- **A use opens the secrets of exactly the app that it was allowed to use.** An app that is removed and entered again
  for another owner serves nobody else, also where the client id is the same: neither a sign-in that is open nor an old
  connection. A previous secret whose key is gone, [after a restore](16-operations.md#backup-and-restore), is left out.
- **The gateway can't name an app at all.** The pool takes the one it allows for the workspace's managing app, which the store's
  enrolment names.
- **An app that is taken away ends at the next renewal.** A connection made with it isn't moved to another app. The access
  token it has works until it expires, and where a service's tokens don't expire, until the connection is
  destroyed or its access is taken back at the service.
- An app's secret goes only to the servers that the connector names for its sign-ins. An answer that holds the secret is
  kept back, as with the connection's own.
- A connector whose MCP servers want an app of their own (slot `mcp_app`) has no sign-in for them in a managed workspace yet.
- The provider's own page shows the name of the OAuth app. Only the product's own app makes that page show the product.
- **Limits a service sets per app** (`rate_share.by=app`) hold for all stores that use the same OAuth app in
  the same service workspace, separately for each method group. A connection whose app kelso cannot learn
  takes no part in this shared count. One coordinator in the pool process counts ordinary calls, polls and
  background reads against that published budget, as well as each connection's own ceiling. A narrower
  connection ceiling never narrows the provider's bucket for other stores. Waiting stores take turns within
  each class: one pending turn per store, method group and class, with no request or content queued. An
  abandoned turn expires; closing a store removes its turns, but keeps shared bucket state. Poll reserves and
  the background half still hold ([39](39-long-reads.md)). While both classes wait in a pool, three served calls give the next turn to a poll,
  urgent before ordinary; an abandoned turn expires and reserves nothing when no poll waits.
  For ready requests costing at most k tokens, with prompt retries, rate r and N waiting stores in the
  same priority, a call waits at most 4kN/r seconds and a poll at most 4kN/r seconds, plus retry delays and
  expired heads' grace periods; provider cooldowns and each connection's own ceiling are additional. Watches that miss their caps report
  the existing late/gap state. Background reads can starve under sustained calls or polls. Ordinary brokers
  keep their existing urgent-poll behaviour. A service's `429` pauses all stores on that budget for its
  `Retry-After`, capped at ten minutes for seconds and dates alike. After the cap a request may try again;
  another refusal starts another wait. Without a usable `Retry-After`, kelso backs off for one second. A spent
  provider bucket stays through cache eviction and store reopening, so those don't restart its allowance. The
  counts are in memory, as on a standalone broker: a process restart starts them afresh. **Two pool processes
  using the same app count independently**; the operator must divide the service's allowance between them.
- **Socket Mode content events aren't available in a pool yet.** Calls and polling watches work; polling retains
  the missing edits, deletions, reactions and old-thread replies named in the watch's coverage. Stream-only watches
  say `socket_mode_unavailable_in_pool`. Connection abilities, the API, page and CLI explain this before a watch is
  tried; no connection setting enables it. A single broker keeps its Socket Mode behaviour. Sharing app sockets,
  routing content and signed lifecycle events across stores come later.
- Providers have rules for apps used by many people, such as reviews and distribution approval. A connector is
  offered on a gateway only when its operator turned it on.

## Approvals in the product

[Client approvals](35-client-approvals.md) work without a kelso account. A token from an assertion is the app's own
token for a person, which is what they require. The first assertion grant creates the app's local record. The operator
allows signed decisions through `approvals:decide` in the app's ceiling, without a separate workspace setting. The
ordinary statement and decision routes use the caller's workspace. `approvals:read_all` is not offered here.

- Each approval is a request of its own: the app fetches kelso's statement with the user's token and sends the signed
  decision. The log names the user as the decider and the app it came through
  ([35 Audit](35-client-approvals.md#audit)).
- A personal connection's approvals go to its user. A completed connect session adds the connection to what the app
  may use for them.
- A policy whose approvals nobody could decide (owners, a quorum above one, `kelso_page_only`) is refused when
  the product sets it, not at the first call.
- Turning off an approval scope for the app, stopping it, or removing the user also voids decisions that haven't run yet
  ([35](35-client-approvals.md#what-may-end-an-approval)).
- The rules of 35 stay: fresh statement, one use, no self-approval, a reported step-up for floor actions. The step-up a
  product reports is its own word. It never proves who someone is and never gives powers the app doesn't have.

**Replay across workspaces** is the managed exception in [35](35-client-approvals.md#in-a-managed-workspace). After
signature and eligibility checks kelso spends the `jti` on the identity side, then keeps the workspace's replay check
and consumes the statement with the decision in the workspace transaction. This preserves the separation of database
roles: neither transaction opens the other. A failed last step leaves the global signature spent and approves
nothing. After a lost answer or failed last step, the product reads the approval and, if it is still pending, signs
anew with a fresh `jti` (and obtains a new statement if needed). A repeated spent signature is
`client_decision_invalid` / `replayed`; it never records another decision.

## A later take-over

Not built, and it needs an ADR of its own. This section fixes only what the data model must allow and what that ADR must
keep.

**What moves.** The whole workspace goes to somebody with a kelso account, who becomes its first owner, for themself or
for a team. It stays the same workspace: its id and the ids of its users, connections, policy, approvals and log don't
change. The record "managed by" ends, and with it the product's management routes and its open connect sessions.

**What the product can do.** Before a take-over it manages the workspace and may delete it. After it, the product has no
access unless the new owner grants it, like any other app. It can then only **detach**, which ends that access. It can't
delete, suspend or restore the workspace, or destroy a credential in it.

**How it must happen,** after the [conditions below](#what-a-take-over-needs) are met:

1. One transaction moves the workspace from `active` or `suspended` to a state of its own and raises its **epoch**, a
   number kept with the workspace and in its store at the broker. A workspace that is `deleting` can't be taken over,
   and one being taken over can't be deleted. This transaction decides which came first, not the request or a queued
   job. Destructions already ordered finish before it.
2. That ends everything the product had there: tokens, agents, approvals, watches, subscriptions, connect sessions and
   queued work. None of it resumes later.
3. The broker turns off all credentials and sources, ends the product's enrolment and stores the new epoch, all in one
   transaction. From then on it refuses every order of an older epoch.
4. Only after the broker confirmed does the new owner get rights. A lost answer or a restart repeats step 3.

<a id="what-a-take-over-needs"></a>**What it needs.** It starts only for somebody the product names as entitled, in a
request made for this purpose. An `external_id`, an assertion or a reported step-up names nobody. The product's word is
necessary but never enough, so a stolen product key alone can't give a workspace away:

1. **A key of its own.** Neither the manage nor the act key can name anybody. Take-overs are off until the operator
   turns them on for the app and registers a third key for them.
2. **The person accepts** with their own kelso account and a step-up.
3. **A waiting period.** The operator and the product are told at contacts that no product key can change, and either
   can stop it after signing in there. Naming somebody else or changing a contact starts the period again. The operator
   can also require its own confirmation.
4. **Credentials don't come along ready to use.** Each connection keeps its id and its limit, but stays off until
   somebody signs in to the same account at the service, which the broker compares with the account it recorded. Even a
   take-over by the wrong person therefore opens no connected account. It would show them the workspace's policy and
   log.

**What remains.** Whoever holds all keys of a product and has a kelso account of their own gets the workspace's policy
and log, if nobody stops it during the waiting period. A new sign-in at the service proves control of that account, not
that somebody is the user of that `usr_…` id. The ADR must say how a kelso account is linked to an existing user before
anybody's personal connection works again.

**What the first version keeps for this:**

- "Managed by" is a record next to the workspace, not a kind of workspace, and it can end.
- No id, key or audit entry has the managing app as part of its identity. The enrolment record at the broker names the
  app. The pool must be able to check its end without trusting the gateway alone.
- Nothing that kelso stores claims to have checked who a user or a customer is.

**Several people in one workspace.** A take-over can't be split: it moves everything. A connection that somebody else
made stays off until that user joins the workspace and signs in again; the new owner can remove it, but not use it
([14](14-team-mode.md#personal-connection-privacy)). Nobody can take only their own part along. So the layout decides
what is possible later:

| Layout | For | Later take-over |
|---|---|---|
| **One workspace per person** (recommended for personal connections) | what one person connected and should be able to take along | that person takes everything |
| **One workspace per team** (once shared connections exist) | the team's own bot and service accounts, which should stay together | one entitled person takes it for the team |

A product can use both. To kelso, the same person in two workspaces is two unrelated users.

**OAuth apps.** A connection made with the product's own OAuth app depends on that app. After a take-over the new
sign-in therefore uses another app, unless the new owner allows the same product again
([40](40-oauth-app-use.md#a-later-take-over)). With another app a Slack bot is another account, so it becomes a new
connection.

## Lifecycle

| State | Next | When |
|---|---|---|
| `creating` | `active`, `deleting` | it becomes `active` when its broker is enrolled and its background jobs run |
| `active` | `suspended`, `deleting` | the app or the operator suspends or deletes it |
| `suspended` | `active`, `deleting` | nobody's suspension stands any more: the app and the operator each lift their own |
| `deleting` | `creating`, `active`, `suspended`, `deleted` | restored within the grace period, it returns to the state it had before; else its rows are removed |
| `deleted` | — | final; only the proof is left |

A request for the state a workspace is already in changes nothing and answers with the workspace. One its state doesn't
allow is refused with that state's code:

| Request | Allowed in |
|---|---|
| read or list workspaces; delete | every state |
| change the policy, add a user | `creating`, `active`, `suspended` |
| start a connect session | `creating`, `active` |
| suspend, resume | `active`, `suspended` |
| restore | all but `deleted` |
| look up an outcome | `active`, `suspended`, `deleting` |
| read or cancel a connect session, repeat `complete`; read or remove a user; read connections, disconnect | all but `deleted` |

- **Creating** answers `202`. `external_id` is unique among the app's workspaces that aren't `deleted`, and decides
  alone: a repeat returns the workspace as it is (`200`) and changes nothing, also when it asks for another policy.
  After `deleted` the id is free, and a new workspace gets a new kelso id. Users and connect
  sessions can be made at once. The answer comes as soon as the creation is recorded; a job finishes what the request
  couldn't. A workspace that isn't ready within 10 minutes says so (`creation_delayed`) and kelso
  goes on trying.
- **What is under way** when a workspace is suspended or its deletion begins:

  | | Suspended | In deletion |
  |---|---|---|
  | a call whose grant is signed | runs to its end, at most as long as after [a stop](#the-ceiling-and-the-stop), and its outcome is recorded | the same |
  | a call that needs a further grant | ends with `workspace_suspended`, and says so if a part of it was sent | the same with `workspace_deleting` |
  | an approval that waits | can't be decided any more, and is cancelled within about a minute | the same, cancelled at once |
  | an approved call that hasn't begun | never runs, also not after resuming | never runs, also not after a restore |
  | tokens and sign-ins | rest, and work again after resuming | end for good |

- **The operator** lists, suspends, resumes, deletes and restores every app's workspaces, and sets how many users one may hold, on the
  gateway's host with
  `kelso-gateway admin managed-workspaces`, also those of a stopped app. No route does that. What the operator ordered
  only the operator takes back; they can also take back the app's own deletion during its grace period. An operator's
  deletion doesn't count for the app's hourly limit. `list --state deleting` shows whether each can still be restored;
  `no more` means its grace period has ended or was skipped. The gateway names expired pending deletions on startup before
  continuing them, including those held by a previous build.
- **Suspending** applies from the next [live check](#the-ceiling-and-the-stop). It releases watches, cancels open
  approvals and connect sessions, and keeps credentials.
- **Deleting** is the product's right as long as it manages the workspace. This is when what goes:

  | When | What |
  |---|---|
  | at once | every use: each call, token and connect session is refused, waiting approvals are cancelled, watches pause |
  | for 7 days, the grace period | nothing more. The credentials stay at the broker, unused, and a restore gives the connections and scheduled drafts back as they were |
  | after it | connections are stopped for good, scheduled drafts deleted at their services (tried for 24 hours), eligible independent GitHub tokens ended there (tried for the pool host's time, 7 days by default), then all credentials destroyed. With the default this is about 15 days after the deletion began |
  | after that | rows, keys and stores |

  `credentials_destroyed_at` says when the credentials were gone. Until then the workspace is, for whoever holds the broker or
  the gateway, like a suspended one ([04](04-threat-model.md#an-app-that-runs-managed-workspaces)). **Who wants a credential gone sooner**
  disconnects that connection, before the deletion or while it runs: that destroys it at once, and no restore brings it
  back. If the operator allows it, the product can skip the grace period for everything (`grace=none`), for one that already
  gave its customer time to reconsider. A repeated delete never starts a new grace period; with `grace=none` it ends a
  running one, unless the operator ordered the deletion too, and after the grace period it carries the destruction out again. Only a new deletion and an ended grace
  period count for the hourly limit: a repeat that changes nothing, or asks for the proof, is never refused because of it.
  Whether the app, its key and `grace=none` still stand is asked again in the transaction that records a deletion or a restore.
- **The proof.** A record remains, together with limits set on the pool host, and the app can read it: `deleted`, when
  the credentials were destroyed, when the rows were removed, and until when the operator's backups may still hold data
  (`backups_until`). That is counted from the removal of the rows, or from the end of the audit log if that is later: the log
  stays for 7 days after the deletion began, also without a grace period.
  Deletions are also logged for the operator outside the workspace, because its own log goes with it. The product's
  `external_id` may say something about a person, so kelso keeps nothing of it then, not even a hash: a deleted workspace
  is known by kelso's id only, and a search by its `external_id` finds nothing. Entries outside the workspace name it by
  kelso's id from the start. Only the operator's backups may still hold the `external_id`, as long as they hold the rows.
- **Access not ended at services.** `service_access` in the workspace answer and permanent deletion record groups known
  connections by service: `service`, `ended`, `not_ended`, `not_known`, `page` and `instructions`. An access is ended only
  when every eligible token was confirmed ended by the service; refusal or ineligibility is not ended, and lost answers,
  missing results or unconfirmed stores are not known. So is a connection for which another sign-in was begun, dropped or
  replaced the earlier one, because that may have left a second token at the service. A sign-in that never became a
  connection isn't counted. These counts say nothing of which accounts they were; no account
  or connection identity is retained in the permanent record. Only independent GitHub tokens obtained by this broker
  without a refresh pair are attempted; other accesses name their manual page. The page and sentence come from the release manifest and are the same regardless of other uses.
  An empty array means no known accesses; absent on an older record means there is no inventory, not that access ended.
- **What services still do by themselves.** A scheduled draft that couldn't be deleted goes out at its time, when nobody can look into
  the workspace any more. So the same record says how many there are, and of the first 100 the connection and the time
  (`scheduled_left`), for the product to tell its user. It says nothing of what they are. The record is kept for good, and these
  ids and times with it.
- **What the product keeps** is kelso's id, with every deletion it ordered, and it deletes and repeats a deletion by that id
  only. The answer is the proof, and a newer workspace with the same `external_id` isn't touched. A deletion that searches
  by `external_id` each time would delete the workspace of a customer who has come back. After a
  [restore](#when-the-history-changes) from an older backup, a repeat deletes the workspace again if it is back, and is
  refused as `workspace_unknown` if the backup is older than the workspace.
- **A search that finds nothing doesn't prove that there is nothing to delete.** A create that is still on its way, or a
  late repeat of one, makes a workspace afterwards. A product that got no answer to a create repeats it until it has
  kelso's id, deletes by that id, and creates nothing more for that customer. If a copy of the create arrives even later,
  the workspace it makes is in the list of all the app's workspaces, with an id the product doesn't know. A customer who
  comes back best gets a new `external_id`: then no late request for the old one can be taken for theirs. An empty search
  ends no person's access either: that takes `workspace_deleted`.
- **The log's retention** will be the operator's setting per managing app (planned). Until then the log of every deleted
  workspace stays 7 days from the beginning of the deletion ([11](11-data-model-and-keys.md#deletion-and-crypto-shredding)).
  The product can't shorten it, because a thief with
  its key could then remove the traces.
- **What the operator suspended or deleted, only the operator brings back.** The app resumes and restores only what it
  suspended or deleted itself, and can't end the grace period of a deletion that the operator ordered too.
- **Adding a user** makes a member without an account and with the role `member`. Who added or removed them, the app and its
  key, is in the workspace's log. An app can add users while the workspace is being created.
  A workspace has at most 1000 users who weren't removed, its setting `users_per_workspace`; one more is refused with
  `limit_exceeded`. Only the operator changes that number, with `kelso-gateway admin managed-workspaces limit`, because the
  app's key must not lift a limit. A lower one removes nobody.
- **Removing a user** runs the [leave procedure](14-team-mode.md#members-leaving), which stops their personal connections, and
  destroys the credentials of those. The order is recorded in the step that ends their access. Removing them
  again orders it once more and answers the one removed last. The same `external_id` later makes a new
  user, with a new `usr_…` id and without the old one's connections, approvals or tokens. So a removal whose answer was lost is
  repeated before the name is added again.
- **The product's names stay in the workspace.** kelso's logs outside it, the gateway's own and the home workspace's, name a request to
  these routes by the route, with kelso's own ids and never with an `external_id`, whatever became of the request. Of a
  request that fits no route they don't keep the path, since it may be one of these misspelled.

## API

Under `/v1/managed-workspaces`, with a token of the app's **manage** key (scope `workspaces:manage`). Another app's
workspace is `workspace_unknown`. A workspace has no name: the operator sees the app and the `external_id`. An
`external_id`, of a workspace or a user, has 1 to 128 characters of `A-Z a-z 0-9 . _ ~ : | -` and doesn't start with one
of `. ~ : |`; there is no `@`, so an e-mail address isn't taken.

| Route | Purpose |
|---|---|
| `POST /`, `GET /`, `GET /{ws}`, `PATCH /{ws}` | create (`external_id`, policy), find by `external_id`, read, change |
| `POST /{ws}/suspend`, `/{ws}/resume`, `/{ws}/restore`, `DELETE /{ws}` | lifecycle |
| `PUT`, `GET`, `DELETE /{ws}/users/{external_id}` | users; no display name |
| `GET /{ws}/outcome?user=usr_…` with `Idempotency-Key` | [what became of a request](#the-ceiling-and-the-stop) |
| `POST /{ws}/connect-sessions`, `GET`, `DELETE /{ws}/connect-sessions/{id}` | start, read, cancel |
| `POST /{ws}/connect-sessions/{id}/complete` | activate |
| `GET /{ws}/connections`, `DELETE /{ws}/connections/{id}` | read, with their health and the [state of a destruction](#destroying-a-credential) (`active` before one); disconnect with destruction |
| `GET /connectors` | what can be offered, with whose OAuth app, in which [ways to sign in](#choosing-how-a-person-signs-in), and what new accounts may do |
| `GET /v1/managing-app/keys`, `DELETE /v1/managing-app/keys/{kid}` | the app's own keys; retire one |

Operations, watches and events are the existing API, with the user's token. Counts of use per workspace are added
later: calls, events, active connections and active users, never content.

A product with many workspaces will need to learn in one call where something waits or has changed, without contents,
instead of asking in each. The route and its form stay open until a load test shows that asking has become the larger
cost.

This API may still change until it is built and released. `features` in `/.well-known/kelso` lists the parts a gateway
serves in full: `managed_workspaces`, `connect_sessions` and `user_assertion_v1`. Clients ignore unknown fields and
treat an unknown state as "not usable".

### Session engine implementation

Links and completion codes
are kept only as hashes. Product return state and the accepted account are sealed separately from disposable callback
inputs and unaccepted account metadata, all under workspace data keys and covered by key rotation. Every final decision,
including a bulk ending, erases the disposable envelope immediately, without broker contact. Completed sessions keep
their accepted account. A row keeps the original secret-free begin bindings while its broker action can be repeated.
The gateway records deadlines and pending cleanup in its transactions and contacts no broker while a transaction is
held. Unchanged reads write nothing; changes to leases or retry fields do not re-encrypt unchanged private data.

Each round first enforces local deadlines and access for all sessions, then dispatches due broker actions, with at
most eight calls in flight. Work waiting longest is dispatched first. Claiming an action moves its retry time forward,
so an interrupted or failing prefix cannot continually overtake unstarted work in later rounds. A round has at most
one minute, and each call at most twenty seconds, both shortened by its caller's deadline. A failed action is retried
and stays visible as a round failure while it is backing off. Terminal sessions are readable for seven days; cleanup
continues even once their public record can no longer be read.

A normal browser load makes a completion code only once. If that answer is lost, the same browser may deliberately
ask for another by a same-origin POST with its cookie. This replaces the unaccepted code hash; the last code wins,
without renewing the staged credential or its five-minute deadline. Once a completion is accepted, the code and
person cannot be replaced. Product reads and a consumed link without the cookie have no recovery authority.

User removal and the first disconnect record session endings and drops with the end of access. Restore calls
`managed.EndConnectSessionsForRestore(ctx, st, workspaces)` to end every open session without broker contact. A late activation
answer cannot change such a final cancellation: destruction through its generation is recorded, leaving newer
credentials alone. An ordinary cancellation racing activation still lets the broker decide which committed first.
The runtime round and real pool port are wired. The round schedules deadlines, retry leases and result retention.
The port checks the live managed actor before signing begin, stage or activate; a recorded drop uses only its immutable
binding and may settle after access ends. Proposed connections stay pending and absent from management reads until
accepted completion publishes the account in its transaction. A late activation records a fixed destruction boundary,
without making a standing order that would grow over a newer sign-in.

An accepted activation may fetch the broker's durable decision after its completion deadline; it retains the original
binding, positive generation and accepted person, and every live manager and user check. The broker still enforces the
original deadline when it first commits. The gateway writes a pending target's own policy entry and connector default locks
after live activation chooses it, before publishing the account, even if a different attempt proposed that canonical
target. A failed policy write leaves it pending and is retried against the durable broker outcome. Reconnecting to
an already published account keeps its settings and adds no proposal entry.

Once an attempt settles, its original still-pending proposal becomes an abandoned, removed row with its label freed
and gateway account metadata cleared. Reports cannot restore that display metadata. A begin never claimed needs no
broker call; otherwise the ordinary keeper records and repeats the disabling, independently of the session's seven-day
retention. The keeper also reconciles that never-published row's policy entry and default locks, and a failed
policy cleanup leaves the sweep unfinished. The row marker and the active entry remain its retry evidence after
session pruning or broker confirmation. A round that finds no such entry takes no policy lock. Initialization locks
the connection again inside its policy write transaction; an ended row adds no entry. Reconciliation derives its change from the latest locked policy,
preserves other settings and the owner's separate permission entry, and never selects a published account.
An accepted canonical connection is never abandoned. As with ordinary removal, a disabled broker record
keeps its immutable account pin if activation had committed; late activation also retains fixed-generation retirement.

The public OAuth callback locates a pool workspace by its unique broker id, then verifies state inside that workspace.
An attempt belonging to a connect session cannot fall through to ordinary OAuth completion. Sign-in offers are kept
with their ordered consent report and become unknown at a new broker run until it reports again.

### The page and its routes

The link is `/connect/{workspace}/{session}/{link}` at the gateway's own address. The workspace only says where to look;
the link's last part is the secret. The click sends the browser on, and from then on the page is `/connect/{workspace}/{session}`
without it, so the secret stays in no address bar or history of a page that matters.

- **Opening changes nothing.** A browser without one gets a random cookie, `__Host-kelso-connect` (`Secure`, `HttpOnly`,
  `SameSite=Lax`, no domain, gone with the browser's session), of which kelso stores nothing. "Start" is a form on the
  page. It counts only from the page's own origin (`Sec-Fetch-Site`, or `Origin` where a browser sends no such header),
  uses the link up and ties the session to this browser, by a hash made of the cookie and the session. So two sessions in
  one browser don't disturb each other, and no session tells that another has the same browser.
- **The same browser can press "Start" again** when the answer was lost. A used link in another browser shows only that it
  can't be used any more and that the product can give a new one. A browser that keeps no cookies is told so, and the
  link stays unused.
- **The provider's callback** is the gateway's one `/oauth/callback`. The `state` leads to the session; the cookie and the
  broker's own check of `state` decide. Without the cookie nothing changes, and the page says to start again in the product.
- **The first return carries the code.** Only the callback's own navigation makes one by itself. Loading the page again
  makes none and shows a button, which makes a new code and ends the earlier one.
- **While something takes longer**, such as a workspace still `creating`, the page says so and loads itself again. Only
  [the page for a token or password](#the-form-for-a-token) has a script.
- **Every answer at these addresses** and at `/oauth/callback`, errors included, has a content policy that allows the page's own style and the logo
  as data and nothing else, can't be framed, and sends `no-store`, `nosniff` and the referrer policy `same-origin`. Under
  it no other site learns the address, and the page's own form still names its origin; under `no-referrer` a browser sends
  `Origin: null` with it. Forms may lead to any https address, because browsers apply that rule to where a form's answer
  leads too, which is the service or the product.
- **A product redirects the browser to the link.** In a pop-up it doesn't work as products expect:
  `Cross-Origin-Opener-Policy: same-origin` cuts the page off from the window that opened it. The product's page can't
  close the pop-up or hear from it, and may take it for closed while the person is still signing in.

A product reads `failed` with `refresh_required` when a service gave access that can't be renewed. Such a session has
changed nothing, and the page asks the person to connect again and agree to lasting access. Where a person chose to read
only and the service granted more, the connection is created with a reading ceiling and the page says that kelso uses only
reading. An account already connected by somebody else is refused on the page without a name.

`GET /v1/managed-workspaces/connectors?workspace=wsp_…` says what can be connected in that workspace. The OAuth apps are
known only to its pool: without the parameter, and until the pool has reported, `offered` is absent instead of guessed.
A session can be created before that report too; its page waits, and the link isn't used up until the pool offers the service.
Somebody else's workspace is answered like an unknown one. The page signs in to what the pool offers, in
[the way the product chose](#choosing-how-a-person-signs-in).

#### The form for a token

The page keeps its address and cookie rules. Its form sends one of these with `do`, each only from the page's own origin and with the
session's cookie, and each body is bounded like every other:

| `do` | With | What it does |
|---|---|---|
| `server` | `host` | a new try: the broker judges the address and gives a number |
| `prepare` | `try` | answers the script, as JSON, with what to seal for, and a fresh number if the last one ran out. `409`: the session has gone on, and the page reads itself again and says that the token wasn't used. `503`: the broker doesn't answer now; the field keeps the token |
| `submit` | `try`, `sealed` | takes the ciphertext of this try, once. Another try's is not used, and the page says so |
| `back`, `return` | | as with OAuth |

**The token is encrypted in the browser.** The page has one script, kelso's own and built from `web/apps/admin/src/connect-page`, which
uses the admin app's code for sealing. When the person presses "Connect" it asks for the target, checks that the broker's id belongs to
its key and that this key signed the sealing key, and compares the servers with those on the page. Then it seals the token with
`SealEntry`, empties the field and sends the form. The field has no name and no value, so a form can't send it and no answer can hold
it, and it stays off until the script runs. The ciphertext is bound to the workspace, broker, connection, server and the number of this
try: in another session, for another server or a second time the broker refuses it. The gateway keeps it only until the broker has answered.

**What this doesn't protect from** is a gateway that serves another script: it would see what is typed. It protects what an honest
gateway stores, logs and passes on, and what somebody finds who later reads its database or memory.

**Without JavaScript** this way doesn't work. The first page and the form say so and offer the way back. OAuth needs none. A browser
without X25519 or Ed25519 in its Web Crypto is told that too, and the field stays off.

**The content policy** of this one page also has the hash of the script and `connect-src 'self'`. There is no other inline code and no
third party. All other pages keep the policy without scripts.

**What a stranger learns:** nothing. Every `do` needs the cookie of the browser that used the link. What the person reads after a
failure is made from the broker's fixed codes; the service's own text never gets to the gateway. A server that doesn't exist and one at
a private address read the same. What isn't an address, or ends like a GitLab token, is not repeated or kept, since it can be the token in the
wrong field. Only such a slip brings a token to the gateway in clear, and the page warns of it there.

| Limit | Value | Protects | Who can change it |
|---|---|---|---|
| tokens or passwords that reach the service | 5 a session | accounts from guessing, within that session only | nobody; it is the broker's |
| questions to the broker about a server or a number | 40 a session, then `tries_exhausted` | kelso's host, from being used to search for other servers | nobody yet |
| time | 30 minutes from the click | the staged attempt | nobody; the broker counts its own |
| length of a token or password | 4 KiB | kelso's host, from storing more for a session | nobody yet |

These hold beside the page's limit for strangers and the host's admission of servers. The two marked "yet" protect only whoever
runs kelso, so each is one constant that a host's setting can replace later.

**Open:** nothing limits how many sessions one person starts, so the 40 questions and the 5 tries hold for a session, not for a
person. Nobody guesses a token, but a mail password can be guessed, and the person types any address: with many sessions somebody
can try known passwords on the mailboxes of others. Until kelso limits that across sessions, only the mail provider does, and it would block the
pool's host. What else could be found out so is [in the threat model](04-threat-model.md#an-app-that-runs-managed-workspaces).

#### The form for a mailbox

It is the same form with the same script, limits and rules. What differs:

- **`do=server` has `login` alone, or also** `imap_host`, `imap_port`, `imap_tls`, `smtp_host`, `smtp_port`, `smtp_tls` and `from`. With the login
  alone the gateway looks for its domain among the providers that the pool reported. No other server is asked, and none learns the
  address: there is no lookup of autoconfiguration, MX records or the like, and kelso doesn't guess names from the domain.
- **What the gateway checks itself:** a mail address where there are no servers, else any login of one line that doesn't look like a password; a server's name; a port
  from 1 to 65535, where empty means the usual one; and `starttls` or TLS from the start, never without. A field that isn't valid
  is not kept or shown again. Whether a server may be used is for the broker, which looks at its name, port and protocol.
  A login looks like a password if it is no address and has blanks, or is four groups of four letters with hyphens. Sixteen letters in
  one piece pass, since they can be a name. **Another password in the wrong field gets through:** typed as the login it is kept for the session and
  shown, and one with a dot, such as `hunter.two`, can pass as a server, whose name the pool's host then looks up in DNS, in clear. The page warns at both fields.
- **Who sends:** the login, if it is an address. If it isn't and there is a server for sending, `from` is needed: the page asks for it, shows it
  before and after the password, and the broker writes it into the connection. Whether the mailbox may send from it is for its provider.
- **Microsoft's addresses and servers** are refused here, before the broker is asked: `outlook`, `hotmail` and `live` directly under a public suffix, such
  as `hotmail.de` and `live.co.uk` but not `live.example.org`, and `msn.com`, `office.com`, `office365.com` and `onmicrosoft.com`, each with what
  is below it. An organisation's own address doesn't show that its mail is there, but its server for reading does ([Microsoft's announcement](https://learn.microsoft.com/en-us/exchange/clients-and-mobile-in-exchange-online/deprecation-of-basic-authentication-exchange-online)).
- **The password is taken as it was typed:** blanks at either end and letters of every language belong to it. Only a line break, a
  zero byte and more than 4 KiB of UTF-8 are refused. It is tried for reading first and then for sending, and the page says which of the two failed.
- **The page shows the login, and each server with its port**, before the password can be typed, as the broker named them. The script
  seals for exactly these.
- **Signing in again** keeps the login and the servers and asks only for the password. A mail server can't say whether it is the
  mailbox of before, and the page says that.

**Only the usual ports.** `mode: public` admits a mail server on 993 or 143 for reading and 465 or 587 for sending.
Any other port is refused with `destination_not_admitted` before anything is looked up or connected, whatever the server.

- **Whom it protects:** outsiders, whose open ports a stranger could otherwise find through the pool, and the pool's host, which would be blamed.
- **What kind it is:** the host's default. The broker holds it, for every use of such a connection.
- **Who can change it:** the pool's host, for one server at a time, by listing it with its port in `servers`, such as `imap://mail.example.com:1993`.
- **Why these:** 993, 465 and 587 are those of [RFC 8314](https://www.rfc-editor.org/rfc/rfc8314), 143 is IMAP with STARTTLS, and the
  providers that kelso knows use only 993, 465 and 587. Port 25 is for mail between servers, and 2525 belongs to services that
  only send and have no mailbox to read.

## Branding

Per managing app, set by the operator: name, logo, one accent colour, links to privacy and support. No custom HTML, CSS
or scripts, and the logo is an image kelso re-encodes and serves itself. The page always shows a small "Secured by
kelso" and runs on the gateway's own address. The host sets this with
`kelso-gateway admin managing-apps connect-settings --app <app> --file <settings.json>`; without `--file` it reads
current settings. The JSON fields are `name`, `return_urls`, `connectors`, optional `accent` (`#rrggbb`), `privacy`,
`support` and `logo` (base64 PNG or JPEG). Empty return-address or connector lists allow none. These settings contain
no OAuth secret and give no permission to use a host's OAuth app; the pool's host list still decides that. No custom
page markup is accepted. Logo input is at most 1 MiB and 1024 by 1024 pixels before it is re-encoded as PNG, bounding
image decoding rather than customer or workspace counts.

**Against abuse** the gateway counts, for each network address, the requests to the page that find no session: 120 at
once, then two a second. Beyond that the page asks everybody at that address to wait, before it looks anything up. Requests
with a valid link or from the browser that started a session count for nothing, however many people share an address. The
counts are in memory only; the page stores no person's address, and nothing about their browser but the hash of its cookie.

## Several workspaces: what must hold first

- **Closed by default.** Today one check refuses every token of another workspace, and handlers behind it use the
  configured one. Every operation therefore gets a class in the OpenAPI document: *any workspace*, *home only*, or
  *finds its workspace from a credential*. An operation without a class stops the gateway from starting. Routes outside
  the document, such as `/mcp` and downloads, are listed the same way. The old check goes only when this is in place.
- **Background work** covers every active workspace. A new workspace becomes `active` only once every job with rounds of the
  workspace's own has done one for it and none is failing there, which the runner is asked for. With several gateways one
  where that holds is enough. The jobs that serve all workspaces in one round of the home workspace (deletions, creations,
  accounts nobody can reach, access to browsers) don't count: they do nothing for the new one alone, and a failure there would hold back every
  creation. `kelso-gateway admin managed-workspaces show` names the job that is waited for, since when, and how often it has failed.
- **Token keys.** The keys of managed workspaces aren't in the public key set. Only kelso verifies these tokens.

## Not in the first version

Take-over; shared connections; services on a private host; a separate login for sending mail; OAuth apps
through the API; a broker run by someone else; counts of use; a stream of notices for the managing app; export.
