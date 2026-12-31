# 38. Browser sessions

> **State:** proposed ([ADR-0062](../adr/0062-browser-sessions.md), [#279](https://github.com/viakelso/kelso/issues/279)).
> The gateway's part of [opening](#opening), the queue and the rules for ending exist. Nothing uses them yet, and no
> provider is connected. **The first provider is kelso's own worker** ([annex](38-browser-host.md)); a cloud provider follows.
> What has to change in the code is in [What exists](#what-exists).

An agent works in a real browser that is already signed in, for the services that have no usable API. The browser runs at a
**provider**: kelso's own worker on a machine of your own, a cloud service, or browser software you already run. kelso makes the signed-in profile something
that agents and apps on any machine can ask for, and decides who gets it, when and for how long. The agent drives the
browser with the tools it already has (Playwright, Puppeteer, Playwright MCP).

## Words

| Word | Meaning | Where it is kept |
|---|---|---|
| **Provider** | kelso's own worker, an account at a browser service, or a browser server of your own | for a service: a connection whose credential the broker holds, like any other. For kelso's worker: the worker itself. No agent gets access to either |
| **Worker** | a machine with Docker and kelso's worker on it, enrolled in one workspace. Optional: a cloud provider has none | a browser host in the database and the code ([annex](38-browser-host.md)) |
| **Profile** | one saved browser with its cookies and sign-ins. It may hold as many sites as you like | a connection of the connector `browser` that names its provider and the provider's id for it |
| **Browser session** | one use of a profile, from start to end. Not the same as a [work session](05-identity-and-tokens.md#work-sessions) | a row of its own, with the provider's id for the session |
| **Access** | who may open which profile, and whether that asks | the rules and grants every connection has |
| **Lease** | until when the present holder may go on | an end time with the profile. At a cloud provider in its first version the session's end, later moved by a sign of life; kelso's own worker renews it with the gateway ([annex](38-browser-host.md#leases)) |
| **CDP** | Chrome DevTools Protocol, the language browser tools speak | |

## Providers and what they can do

What a provider can do is said ability by ability. The resource and the way to ask for it are the same everywhere; the
abilities aren't, and kelso doesn't pretend they are. A profile can't move between providers.

| Ability | kelso's own worker | Somebody's own Neko (later) | Cloud provider |
|---|---|---|---|
| Start and end a browser | yes | no: it runs anyway | yes |
| Sole use of a profile | yes, once the worker confirms the end | no: others may use that Neko directly | yes, once the provider confirms the end |
| Automation (CDP) | yes, through the gateway | only if its operator offers CDP | yes, direct or relayed |
| View and control | yes, through the gateway, one person types | yes, the same code as for the worker | the provider's own, where it has one |
| Lasting sign-ins | yes, on the worker's disk | yes, in that Neko | the provider's own |

What a provider can't do isn't offered, and a person who would need it is told so.

## What kelso guarantees, and what it doesn't

**Whoever may open a profile may do everything its signed-in accounts can do.** Playwright and CDP give full control over a
browser. The rules, categories and previews of [07](07-policy-model.md) and [30](30-agent-permissions.md) don't apply inside
it, even for a service that is also connected the normal way. The page where a profile is shared and the approval request
both say this sentence.

How much kelso can enforce depends on [how the agent connects](#two-ways-to-connect):

| | Direct | Relayed |
|---|---|---|
| Who opens a profile, with or without asking | yes | yes |
| One browser at a time in a profile | yes, with [one exception](#when-an-unclear-start-frees-the-profile): a start without a clear answer that is carried out after the profile was freed, by itself or by a person. Also not if somebody uses the provider past kelso, or says wrongly that a session has [ended](#ending) | the same |
| When access, time or a person ends it | nothing more is handed out, at once. **The agent keeps the browser until the provider has ended it** | kelso's connection is cut at once, the browser ends at the provider |
| Certainty that it has ended | when the provider confirms it | the same for the browser |
| Time without use | only signs of life, not what the browser does. Too long without one asks the provider for the end | yes |
| A person in control and the agent out | only by ending the agent's session first | yes |
| Only certain sites | as far as the provider enforces it | the same. A filter on CDP is no wall |
| A record of who opened what, why and for how long | yes | yes |
| A record of what was done inside | no | that commands ran, not what they meant |
| Single clicks, messages or purchases | **no** | **no** |
| That the agent doesn't read cookies or page data | **no** | **no** |
| That it runs no scripts | **no** | **no**, the usual tools need them |
| Uploads | **no** | only those by file path |

- **Scripts.** A script in a page can send forms and call the service as the signed-in person. CDP reads cookies that are
  hidden from scripts. Blocking single commands prevents accidents, not intent.
- **Uploads.** A file is bytes, and a script can make them inside the page. Playwright does so itself when it is connected
  from another machine. So kelso doesn't claim to control uploads.
- **An end doesn't call anything back.** A cookie the agent copied works until the service ends it. After misuse, sign out
  everywhere at the service.
- **The provider sees everything:** pages, cookies and what people type. Its own dashboard and API key open every profile
  past all rules of kelso.

So kelso prefers a connector wherever one exists, and a browser is for the rest.

## Parts

```mermaid
flowchart LR
  A["Agent's browser tool"] -- "open, sign of life, close" --> GW["kelso-gateway"]
  P["Person"] -- "approve, sign in, end" --> GW
  WK["kelso's own worker"] -- "dials out: wanted state, leases, streams" --> GW
  GW -- "grants for single requests" --> B["kelso-broker, holds the provider's key"]
  B -- "start, status, end" --> PR["Provider"]
  A -- "direct: CDP" --> PR
  A -. "relayed: CDP" .-> GW
  B -. "relayed: CDP" .-> PR
```

- The **gateway** decides and remembers: access, approval, queue, sessions, leases, audit log. An **adapter** for each
  provider turns "start", "end" and the like into requests and reads the answers. It is part of the gateway, as a connector
  is.
- The **broker** holds the provider's key and sends those requests under the usual grants. It needs no new kind of grant and
  runs no code of the adapter.
- The **provider** runs the browser and keeps the profile.

**kelso's own worker** has no broker in between, and the broker holds no provider key for it; the worker has only the
key of its own certificate. It dials out to the gateway itself, and the gateway talks to it over that connection
([annex](38-browser-host.md#between-the-gateway-and-the-browser-host)).

A workspace brings its **own account** at a provider. An account shared by several workspaces is not supported: its key
would reach the profiles of all of them.

### A profile is a connection

What a connection has applies unchanged: which agents see it, personal or shared, the owner's approval, audit filters. Three
things differ:

- It names a provider's connection instead of a credential of its own. Whatever picks a broker for a call must refuse a
  profile. Only the adapter goes from a profile to its provider.
- It has no operations in the catalog, so an ordinary call or raw request on it finds nothing.
- A **personal** provider connection has only personal profiles of the same owner. Otherwise somebody else would use a key
  that its owner didn't share.

A profile can't move to another provider. That takes a new sign-in.

### Workspaces and doubles

- **The first version serves one workspace of a gateway,** the one the browser service is set up for, as the code does
  today. It refuses every other one. Serving several needs that service for each workspace and tests across them, and is a
  step of its own.
- **Every lookup** of a provider, profile or session names the workspace and the provider connection it belongs to. An id
  from another one is answered as if it didn't exist.
- **One external profile, one connection.** The lock that keeps sessions apart belongs to a connection, so two connections
  for the same external profile would allow two browsers. The pair of the provider's own project or account id and its
  profile id is unique in the database, also when two provider connections use the same project. kelso reads the project
  id with the key and doesn't take a typed one. What another kelso or a person does with the same account, it can't see.

### The adapter

| Call | What it does | First version |
|---|---|---|
| start | a session for a profile, with a mark and the hardest time limit the provider has | yes |
| find | the running sessions with this kelso's [namespace](#finding-forgotten-browsers), or with one attempt's mark | yes |
| status | of one session: runs, has ended, **has ended and its profile can be used again**, or unknown | yes |
| end | exactly one session | yes |
| address | for the agent's tool | yes |
| create and delete a profile, live view, list of sites | at the provider, where it has them | later |

**What a provider can't do is not offered.** It is never accepted and then ignored. In the first version that is written
down with the adapter; a general description of abilities comes when a second provider needs one.

**An adapter is used only after a trial with a real account** has shown that the address is good for this one session and
that an end cuts connections that are already open. If either isn't so, the provider needs the relay.

- **The provider's operations belong to the gateway alone.** Its manifest marks them so. They are in nobody's catalog, no
  principal can call them, no setting allows them, and raw requests on such a connection are refused. Otherwise an
  agent could end other sessions or fetch an address past the queue. The mark doesn't exist yet.
- **Answers are cut down.** Providers send the address along with a status too. The adapter takes the fields it needs, and
  nothing else of the answer reaches a log, an audit entry or an error.

## Two ways to connect

With **kelso's own worker** the agent always connects to the gateway with a token of kelso, and its CDP messages travel to
the worker as a stream in the worker's connection ([annex](38-browser-host.md#streams)). That is the relayed way without a
broker: kelso can cut it at once, and the worker needs no open port. The rest of this section is about other providers.

### Direct

The agent gets the provider's address for this one session and connects to it.

**The address is a secret.** Whoever has it is the agent, until the session ends at the provider. kelso can't take it back
alone. So:

- it goes only to the one that opened the session, over its own authenticated request, when it asks for it;
- the same holder can fetch it again while the session runs, because an answer can get lost on the way. It is the same
  address, not one for a single use;
- it is never stored: not with the session, not in a stored result or a cache for repeated requests. Each request reads it
  from the provider;
- it is in no log, trace, audit entry, error or approval. The CLI hands it to the tool without printing it, unless asked
  to print it.

**The address passes through the gateway.** The rule that the gateway can't obtain a service credential
([02](02-architecture.md#design-rules-that-hold-everywhere)) goes on holding for the provider's key. It doesn't hold
for this short-lived address, and a compromised gateway can use one. This is the price of the direct way.

Direct is only for a provider whose address is good for one session. A fixed password for a whole server, or none at all,
would outlive the session, so such a provider needs the relay.

### Relayed

The agent connects to the gateway with a token of kelso for this session. The bytes go through the tunnel to the broker, and
the broker connects to the provider. The provider's address and password never leave the broker.

- **kelso can cut the connection itself,** at once and also when the provider doesn't answer.
- **The token** is random, only its hash is stored, and a new one replaces the old one. It is a bearer token, since browser
  tools can't prove possession of a key.
- **Pages pass through the gateway,** as answers of other connectors do. They are not stored or screened.
- **The filter and relay** of [kelso's own worker](38-browser-host.md#the-cdp-relay) can be used again. They move to the
  broker's side.
- **To be settled with it:** a kind of grant for a connection that lasts longer than a grant's 60 seconds, its limits at
  the broker, and how a person's live view goes the same way.

Which way a provider uses follows from what it can do. It isn't a setting that somebody could get wrong.

| | Direct possible | Needs the relay |
|---|---|---|
| Cloud, for example Browserbase or Kernel | yes | no |
| Own machine, for example Steel Browser, which has no sign-in of its own | no | yes |

**The order:** kelso's own worker first, then a cloud provider with the direct way. Everything in this document outside
[Relayed](#relayed) is the same for both.

## Opening

Opening is `kelso.browser.open@1`, an **operation the gateway runs itself**, like the release of a withheld value
([08](08-approvals.md#withheld-content-release-and-detokenisation)). It names the profile, a purpose, a start page and
a length. It goes through the same policy, approval, check before running, and audit log as any held call. What runs
after the approval is one database transaction that puts the session in the profile's queue and raises the taint. The
provider is asked afterwards.

- **The session exists from the request on,** as `asked`: its approval names it, and what runs is only what was approved. It
  ends when its approval is denied, expires, is cancelled or fails.
- **The queue:** at most 20 sessions wait for one profile, at most 5 of them one person's, with all their agents together,
  and each for at most an hour.
- **It needs a work session.** The browser shows the agent pages that kelso never sees, and the work session is where that
  taint is kept. Opening raises it to `base`. With the
  [protection against steering](30-agent-permissions.md#protection-against-steering) on, later writes through connectors
  then ask. For a session that is open already, `base` no longer counts, or the rule would end what it has just let in;
  `high` still ends it.
- **The start page** may hold what only the agent and the approver should see. It can't have a user name or password. No log
  or error has it, and the audit log has its origin only.
- **Whether it asks** is a [setting](#settings), and with "Full access" it doesn't. It is marked `explicit` and falls in
  `high_risk`: a single category set to "allow" doesn't open a profile. Where it asks, a person decides, never a reviewer
  agent.

Reading the state of a session, fetching its address, a sign of life and closing it are plain requests of the one that
opened it. "The one" is its token family and work session, not only its agent: two tokens of one agent can have different
limits.

## A session from start to end

```mermaid
stateDiagram-v2
  [*] --> waiting: may open
  waiting --> ready: its turn, and the provider has started it
  ready --> active: the address was fetched
  waiting --> ending
  ready --> ending
  active --> ending
  ending --> ended: the provider has confirmed it
```

1. **Waiting.** First come, first served. When its turn comes, the gateway checks access and policy again. Then it asks the
   provider to start.
2. **Ready** lasts 10 minutes. An unused session ends.
3. **Active** starts, and the agent's time starts, when the address is fetched.
4. It **ends** when the agent closes it, its time or the longest session is over, there was no sign of life for too long, a
   person ends it, or access ends. The sign of life comes [later](#while-it-runs).

### Starting without an answer

A request that got no clear answer may still be carried out later. **That a search finds nothing doesn't prove that
nothing will start.** A second start could then give one profile two browsers. So:

1. **The attempt is stored before anything is sent:** workspace, provider connection, the provider's id of the profile, the
   session and the profile's number, which rises with each attempt. The provider gets two marks with it: the
   [namespace](#finding-forgotten-browsers) of this kelso, and an id of the attempt.
2. **Each attempt is sent once, at every provider.** A gateway that finds a stored attempt without a result, after a crash
   or beside another gateway, never sends it again. It only looks.
3. **Not started for certain** is only what the broker refused before sending, or what the provider clearly refused. Then
   a new attempt may follow at once.
4. **Everything else is unclear.** The profile stays taken, and the gateway looks for the attempt, often at first and later
   every 5 minutes. A session that turns up is used if it is still wanted, and otherwise ended.

**A name that is unique among running sessions doesn't make a second try safe.** Kernel has such names. But if the first try
was carried out, its session used and ended, the name is free again. A second try that arrives only then starts another
browser, beside the one that has the profile by now.

#### When an unclear start frees the profile

| Setting, for a profile or the whole workspace | What happens |
|---|---|
| **By itself** (default) | the profile is free again when the time limit that the start asked for and one hour more have passed, and a search after that was complete and empty. A search that shows this browser with another profile or without a usable id has failed |
| **Wait until I free it** | the profile stays taken until a person frees it |

With both, a person can free it at once in kelso: the profile's owner, or an admin for a shared one. An owner or admin of the
workspace can also free a profile that was removed or whose owner has left the workspace; that gives them no access to its
sign-ins. When a personal profile was removed, only its former owner can connect the same profile of the provider again;
anybody else makes a new one there. That holds in kelso alone: whoever holds the provider's key can open every profile there
anyway. The page says one sentence about freeing: "If the lost browser still starts, two run in this profile, and the one
that saves last can replace newer sign-ins."

**This is the one exception to "one browser at a time in a profile"** that kelso makes by itself. It is the same when a
person frees the profile early, or when a restore from a backup has lost the attempt. No provider promises how late a
request can still be carried out, so the hour is an assumption. If the lost start is carried out after the profile is
free:

- two browsers can run in one profile until the late one is found and has ended. The search runs every hour, and longer
  passes if kelso or the provider is down;
- **each saves the whole profile when it ends.** The one that saves last wins. So sign-ins and settings that are newer can
  be replaced by older ones, and ending the late browser doesn't bring them back;
- the late browser is ended, whoever has the profile goes on, and the audit log and the profile's owner are told that this
  happened and that sign-ins may be older than expected.

The default is so because an agent that works alone would otherwise stay locked out for a lost answer until somebody
comes, and a start that is carried out hours later is much rarer than one that never arrived. If the provider has no hard
time limit, nothing can be counted from, and the profile waits for a person.

**After a restore from a backup** nobody knows which attempts were lost, when they were sent or what time limit they asked
for. An empty search doesn't tell either. So every profile counts as one with an unclear start:

- **By itself:** it is free when the longest time limit that the provider allows and one hour more have passed. The time counts
  from the moment the restore is announced to the gateway. Every older gateway is stopped before that, so nothing was sent
  later.
- **Wait until I free it:** every such profile waits for a person, also one that the backup shows as free.
- **Without a hard time limit** at the provider it waits for a person with both.
- A person can free each one at once, as above.

A gateway doesn't notice a restore by itself. The command that announces one is planned
([37](37-managed-workspaces.md#after-a-restore)). Until it exists, only the search below protects after a restore, and the
instructions for restoring have to say so.

#### Finding forgotten browsers

A gateway restored from a backup has forgotten sessions that still run, and an unclear start may be carried out late. So
the gateway asks each connected provider for **every running session of its own namespace**: when it starts, before it
starts any browser there, and every hour. Each one that isn't in its records, or that nobody waits for, is ended.

- **The namespace** is a hash of a fixed label and the workspace's id. It is computed and not stored. The workspace's id is
  random, is made before everything else in the workspace, and never changes. So every backup has it, also one from
  before the provider was connected, and a restore that lost all ids of sessions and attempts still finds them.
- **After such an older backup** the provider has to be connected again first. The search then runs before any profile of it
  can be opened.
- **An answer that isn't complete counts as none,** for example when a page of the list is missing. Whether the provider
  cuts long lists without saying so, the trial with a real account has to show.
- **A copy of a kelso,** for example for testing, has the same namespace. It must not reach the same account or project at
  the provider. Another key isn't enough: if it opens the same project, the copy ends the sessions of the real one. Give it
  a project of its own, or set it up as a new workspace.

### While it runs

- **Access is checked every 30 seconds by the gateway itself:** the whole chain of access, the profile, the limits and the
  policy, under a lock on the profile. A policy that now says deny ends the session. One that now says ask doesn't, because
  it is about opening. If the gateway can't tell, for example because its database is away, it changes nothing and asks
  again.
- **At a cloud provider, in its first version, there is no sign of life.** The lease runs until the session's end, and
  the agent closes the session when it is done. When the session starts, the provider gets a hard time limit: the
  session's length and the ten minutes in which it may lie ready. An agent that dies keeps the profile until its time is
  up, 30 minutes if it named no length.
- **Later a sign of life moves the lease.** `kelso browser open` sends one for as long as it runs, and any request of the
  agent about its session is one. It says that the agent is there, not that it does something in the browser.

### Ending

Revoking a token family, pausing or removing the profile, and a person pressing End mark the session `ending` in their own
transaction. Everything else is found by the check, at most 30 seconds later. **From then on kelso hands out nothing more
for this session, and asks the provider to end it.** With the direct way that is all kelso can do: an agent that has the
address keeps the browser until the provider has ended it.

**It has ended only when the provider says so.** Until then every page shows "ending", never "ended" or "access removed",
and the next session waits.

- **A lease that has run out ends nothing by itself.** It only starts the ending. The browser at the provider may still run
  and its address may still work, so the profile isn't free.
- **No answer, or a refusal:** the gateway tries again, first after seconds, later every 5 minutes, and tells the profile's
  owner.
- **What else counts as an end:** the provider's absolute time limit that was set at the start, plus 5 minutes, for a
  session whose start is known. That trusts the provider to keep its own limit, as its confirmation does. A lost answer or
  a time limit of kelso never counts.
- **A person can say that it has ended,** after looking at the provider's own page: the profile's owner, or an admin for a
  shared one, with a step-up, after a warning. The audit log has it as that person's word.
- **kelso's own worker** confirms the end itself, in the same connection that carries everything else. Its lease ends
  access when it runs out, and isn't counted as an end: the profile is shown as uncertain until the worker confirms,
  also much later. No time frees it, and the rules on time in this section don't apply to it. A profile there lives on
  that worker's disk, so nobody else could start it anyway; while the worker is away the page says so instead of
  offering to release it ([annex](38-browser-host.md#ending)).
- **Ended isn't saved.** A provider writes the profile back after the browser is gone. A session that starts too early
  gets old sign-ins, or loses new ones. So the next one waits until `status` says that the profile can be used again.
  Where the provider reports that, the adapter asks. Where it only documents a time, as Browserbase does with "a few
  seconds", the adapter waits 30 seconds. That is a wait and no proof: if saving took longer or failed, kelso doesn't
  notice, and the page says so.

**The work is done after the transaction, outside every lock,** by a job that is stored with the session and goes on after
a restart. Each request has a time limit. So a provider that hangs holds up neither the database nor other profiles. Two
gateways may both ask for the same end, which does no harm.

If kelso itself is down, only the provider's own limit ends a session. So the adapter always sets the hardest limit there
is, and the page of the provider's connection says when there is none.

### The grants that end and find sessions

A session must be able to end when its agent is gone, its token revoked, or its approval used up. **This needs no new kind
of grant.** The gateway signs an ordinary one ([06](06-broker-protocol-and-grants.md#grant-format)): one use, at most 60
seconds, for exactly one request. What is new is on whose authority.

- **The authority is the session's own record,** in the state `ending`. No token, policy or approval is asked. So nobody
  whose access has ended, and no rule that says deny, can keep a session alive. The gateway does the same today when it
  looks something up [for a watch](10-content-pipeline.md).
- **The usual checks for a call don't apply:** a paused profile, a removed member or a used-up approval doesn't stop it.
- **The chain** has one entry: the owner of a personal provider connection, or the person on whose authority the session
  was opened for a shared one. If that isn't known any more, it is whoever connected the provider. The broker checks it
  against `root_principals`, as always.
- **The audit entry** says `actor: system`, `authorized_by: browser_session`, the session and the reason.

**It can only end.** Four things see to that:

| Where | What holds |
|---|---|
| The gateway's function | takes a kelso session id and nothing else. It refuses unless that session is `ending`. Workspace, provider connection, profile, number and the provider's session id all come from the stored record, and must belong together |
| The operation | its own, `<provider>.session.end`, with fixed method, path and body. The provider's session id is the only thing that varies, and has a fixed form |
| The grant | has the hash of that one request. The broker refuses any other method, address or body |
| What is never used | a provider's call that ends all sessions, or all with a certain mark |

The same authority covers one read, `status` of that session, because an end has to be confirmed. It covers no search, and
never starting, an address, a live view, or deleting a profile. Those need the opener's access at that moment, or a
signed-in person's.

**Looking for forgotten browsers has an authority of its own,** because the record that an end needs may be just what was
lost. It is an ordinary grant too, for one read, and narrower than ending:

| | What holds |
|---|---|
| Where it comes from | a stored attempt without a clear answer, or the workspace's stored provider connection together with the workspace's own namespace. Nothing else |
| Its arguments | the gateway computes them. No caller, agent or person gives any, and the function takes none but the attempt or the connection |
| What it can find | sessions with this namespace, in this provider connection |
| What comes back | id, marks, profile, state and times. Everything else, addresses too, is dropped at once. A session counts only if its namespace is exactly this one and its ids have the right form, whatever the provider was asked |
| What follows | the session is stored first: with its attempt if that is known, otherwise with the provider connection alone. Only then may it be used for its attempt or marked `ending`, and only the authority above ends it |
| What it can never do | start, end, hand out an address, or make or delete a profile |

The chain and the audit entry are as for ending, with `authorized_by: browser_search`. If no person is known for it, the
chain names whoever connected the provider.

**What this doesn't protect against** is a compromised gateway: it signs every grant and could sign one that starts a
session. There only the broker's ceiling helps. An operator can leave starting out of it and keep ending.

**A ceiling can also stand in the way.** Ending is a write, so a ceiling with `access: read`, without this operation or
without that person refuses it. Therefore the gateway starts no session on a connection whose reported ceiling doesn't admit
ending, reading the status and the search. If it is narrowed later, the session stays `ending`, as above.

**Pausing or removing a provider's connection** takes its key away from the gateway too, and with it the way to end
anything. So it goes in this order: nothing new starts, all its sessions end, and once that is confirmed the connection is
disabled. Its key and its broker stay until then, also when it is being removed. A person who doesn't want to wait can
disable it at once. The page then names the sessions that may still run.

## Signing in, watching and taking over

**With kelso's own worker, from the first version on:** the profile's owner signs in through kelso's live view, and can watch
and take over ([annex](38-browser-host.md#a-person-takes-over)). **At a cloud provider, not in its first version:** there a
person signs in on the provider's own page and connects the finished profile to kelso.

Later, at a cloud provider too, the profile's owner, and for a shared profile the workspace's owners and admins, can do it from kelso, with the
provider's live view. Its address is a secret like the agent's, is given to one person, and is as short-lived as the
provider allows.

- **Signing in** happens in a session of the person's own that no agent has an address for.
- **Beside the agent:** the person watches, and at most providers can type too. The agent stays connected and can go on.
  The page says both.
- **Instead of the agent:** the agent's session ends first, and the person gets a new one after that is confirmed. With
  the direct way there is no other way to have the browser alone. With the relay the agent can be cut off and come back.
- **Never type a password beside an agent,** or in a browser that one has just used. A script left in the page can read it.
- **A person's access is checked too.** If it ends and the provider can't withdraw a live view, the session ends.

### When a sign-in has expired

| | What happens | What it costs |
|---|---|---|
| **A clean profile** (default, recommended) | the person signs in to an empty browser that no agent has used. It replaces the old profile once they are done | every other site in the profile is signed out too |
| **The same profile** | the person signs in where the agents have worked | a page or setting that an agent or a site left there can read what they type |

The choice is shown at that moment, with these words, and its default is a setting of the profile.

### Who signs in

- **A person,** by default.
- **An agent,** if the profile's setting allows it. It uses what it was given and so knows it. kelso can't see or stop an
  agent that signs in anyway: the setting is what the agent is told and what the approval says, not a wall.
- **Later:** a sign-in that fills in credentials without showing them to the agent. Nothing here rules it out. The signed-in
  session can still be used and copied by whoever has the browser.

## Settings

Everything that protects only the owner from themselves can be changed.

| Setting | Default | Choices | What is lost |
|---|---|---|---|
| Opening asks | as the workspace: not with "Full access", otherwise yes | ask, don't ask, never. Also for one agent alone | nobody looks before an agent acts with these accounts |
| Longest session | 4 hours | another time, or none | a forgotten session runs on, costs money and keeps others waiting |
| Without a sign of life ([later](#while-it-runs)) | 10 minutes | another time, or none | the same |
| Sites | every public one | a list, where the provider enforces it | with "every", a page can send what it sees anywhere |
| After an unclear start | the profile is free again [by itself](#when-an-unclear-start-frees-the-profile) | wait until a person frees it. Also for the whole workspace | by itself: in a rare case a late browser replaces newer sign-ins. Waiting: an agent that works alone can stay locked out |
| After an expired sign-in | a clean profile | the same profile | [above](#when-a-sign-in-has-expired) |
| Who may sign in | a person | also agents | the agent knows what it types |
| The provider's recording | off, where it can be switched off | on | the provider keeps what was on the screen |

- **Who and where.** On the profile's page or with `kelso browser`. For a personal profile only its owner, for a shared one
  the workspace's owners and admins. Loosening needs a touch, tightening doesn't ([30](30-agent-permissions.md#rules)). An
  agent can prepare such a change and never make it.
- **"Full access" includes browsers, from the first version on.** Its explanation names them. A profile's own choice comes
  first, and so does a rule that says ask or deny. A single permission set to "Allowed" by hand still doesn't open a
  profile. Nobody has to confirm "Full access" again: whoever connects a profile under it reads there that agents will
  open it without asking, and can choose otherwise.
- **"None" still has an end:** the agent, a person or access that ends. The provider's own limit holds too, and the page
  names it.
- **When it counts.** Times and access at the next check. Sites from the next session on, unless the provider can change
  them in a running one.

**These have no switch,** because they protect others or the system:

| Limit | Kind | Protects |
|---|---|---|
| One browser at a time in a profile, but for the [one exception](#when-an-unclear-start-frees-the-profile) | system | the profile's data. The one that saves last replaces what the other saved |
| The next session waits for a confirmed end of the one before, if that one is known to have started | system | whoever is next |
| When access ends, nothing more is handed out and the provider is asked for the end | system | the decision of whoever took it away. What the provider does with it is [its own](#ending) |
| No agent gets the provider's key or its operations | system | all other profiles of that account |
| One provider profile is connected only once | system | the same: two connections would have two queues |
| A workspace sees only its own provider connections, profiles and sessions | system | the workspaces from each other |
| How many wait in the queue | system | the others who wait |
| Sessions at once, regions, the hardest time limit | the provider's | its own limits |

## The first version

As small as it can be and still useful to one person, with kelso's own worker:

- Linux with Docker, one worker, one or a few profiles; `kelso browser setup` sets it up, asks which sites a profile may
  open, and enrols it;
- open, close, and deleting a profile, by the CLI, with queue, approval where it is on, and "Full access";
- a person signs in through the live view, JPEG over HTTPS; an agent drives the browser over CDP through the gateway;
- sign-ins survive a restart of the browser, the worker and the machine;
- a test with real containers from the first pull request of the worker on, and one from end to end;
- one workspace.

Nothing in it works only on one machine: the worker always dials out, also on the gateway's machine. After it, each on its
own: the admin pages, MCP, files, a worker for somebody's own Neko, a better picture over WebRTC, the first cloud provider
with what [the adapter](#the-adapter) lists, the sign of life and the other settings of the table.

## Threats

| Threat | What limits it | What remains |
|---|---|---|
| A page tells the agent what to do | approval where it is on, accounts with few rights, a person watching, taint for later connector calls | the agent can do anything the signed-in accounts can. kelso doesn't screen pages |
| A stolen address of a session | given only to the opener, never stored or logged, one session, a time limit | until the provider has ended it the thief is the agent |
| Access ends and the agent goes on | the provider is asked at once and again, its hard time limit | the agent acts until the provider has ended the browser |
| A start is carried out late | attempts are stored first and sent once, the search for forgotten browsers, the choice to wait for a person | if the profile was freed before: two browsers in it until the late one has ended, and newer sign-ins can be replaced |
| A stolen live view address | one session, as short-lived as the provider allows | the thief sees the picture, and at some providers can type |
| The agent copies cookies | accounts with few rights, a list of sites where there is one | they work elsewhere until the service ends them |
| A page or agent waits for a person to type | sign-in in a session of its own, a clean profile as the default | whoever types a secret into a used browser may lose it |
| The provider can't be reached | the profile stays blocked, its absolute time limit | without such a limit, a browser runs on until the provider answers |
| kelso is down | the provider's absolute time limit | the same |
| A compromised gateway | the broker's ceiling; for kelso's own worker, the worker's own limits | it can open every profile the ceiling allows, and use session addresses. With kelso's own worker it can also read and change what passes through it, including what people type ([annex](38-browser-host.md#threats)) |
| A compromised broker, or a stolen provider key | the provider's own limits on a key | every profile of that account |
| A compromised provider | nothing of kelso | everything in its profiles, and what people type there |

## What exists

The gateway's part was written for an own browser host, which is now kelso's worker. This changes:

| Part | Change |
|---|---|
| Request, approval, queue, closing, audit events | stays. Only the source of the agent's address changes |
| Whose turn it is, checking access again, ending | stays, but talks to an adapter instead of a host |
| **A lease that has run out frees the profile** | must go. It was right for a host that stops its browsers by itself. Here it only starts the ending |
| **A profile must name a browser host and can't name a broker** | gone. It has a host or a provider's connection |
| `browser_sessions` | stays. The stored attempts, the provider's id for the session, on whose authority it ends and the ending are in a table of their own, `browser_runs`. Nothing calls the code that writes it yet |
| `browser_profiles` | has the provider's project and profile id, unique together, and "every public site". No provider has an adapter yet, so nobody can connect one |
| Making a profile writes "ask" for it | gone. Without a choice of its own a profile follows the workspace: opening asks, unless all four permissions and "Send as you" are allowed. The explanation of "Full access" names browsers once a profile can be connected |
| One workspace for the whole service | stays in the first version |
| `browser_hosts`, the contract `kelso.browserhost.v1` and everything in `browser/` | **the first provider** ([annex](38-browser-host.md)). The contract gets streams and loses `Token` and `View`; the program `kelso-browserd`, enrolment and the ways in for agents and people are still to come |
| The profile is free when the host's lease has run out | goes for the worker too: only the worker's confirmation frees it |

**Tests** use a pretend provider, and every adapter passes the same list. No test reaches a real one. The cases:

- a start that is carried out after the search found nothing, both before and after the profile was freed: the late
  browser is ended, and the log and the owner are told. With "wait until I free it" the profile is never freed by itself;
- **A's first request is delayed. A person frees the profile, B starts, and only then A's request arrives.** The same
  after A was carried out, used and ended: nothing was ever sent twice, so nothing of A is still on its way, also at a
  provider with unique names;
- the same answer twice; a cancelled request that starts anyway;
- a crash between the start and storing its id; two gateways at once; a gateway restored from a backup that lacks the
  sessions, the attempts or even the
  provider connection, each with both choices and with a provider without a hard time limit;
- the search finds only its own namespace, also when the provider returns more; an incomplete list frees nothing; its right
  can't start, end, fetch an address or delete;
- an end without an answer, repeated, refused, and a status that never comes;
- an ended session whose profile isn't saved yet;
- ending while the agent, the token, the approval and the profile are gone, and that this right can do nothing else;
- ids of another workspace, provider connection or profile, and one external profile connected twice;
- a provider that hangs while other profiles go on;
- "Full access" opens without asking, "ask" and "never" on the profile win, and a strict workspace stays strict.

What only a real account can show is tried by hand before an adapter is used, and written down with its date: does an end
cut open connections, is the address for one session only, when is the profile saved, is a session found by its marks, and
are long lists complete.

## Not in the first version

Beyond what [the section above](#the-first-version) leaves for later: sign-in without showing credentials to the agent,
checked uploads and downloads, several agents in one profile, sharing a profile between workspaces, an account of kelso's
operator for its customers, [screening](10-content-pipeline.md) of pages, rules for single clicks, a warning when a site
also has a connector, and a worker on macOS, which needs its own trial first.
