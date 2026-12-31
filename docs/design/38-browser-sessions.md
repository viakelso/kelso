# 38. Browser sessions

> **State:** proposed ([ADR-0062](../adr/0062-browser-sessions.md)). The gateway's part of [opening](#opening), the queue
> and the rules for ending exist, written for [an own browser host](38-browser-host.md). Nothing uses them yet, and no
> provider is connected. What has to change in them is in [What exists](#what-exists).

An agent works in a real browser that is already signed in, for the services that have no usable API. The browser runs at a
**provider**: a cloud service, or browser software on a machine of your own. kelso makes the signed-in profile something
that agents and apps on any machine can ask for, and decides who gets it, when and for how long. The agent drives the
browser with the tools it already has (Playwright, Puppeteer, Playwright MCP).

## Words

| Word | Meaning | Where it is kept |
|---|---|---|
| **Provider** | an account at a browser service, or a browser server of your own | a connection whose credential the broker holds, like any other. No agent gets access to it |
| **Profile** | one saved browser with its cookies and sign-ins. It may hold as many sites as you like | a connection of the connector `browser` that names its provider and the provider's id for it |
| **Browser session** | one use of a profile, from start to end. Not the same as a [work session](05-identity-and-tokens.md#work-sessions) | a row of its own, with the provider's id for the session |
| **Access** | who may open which profile, and whether that asks | the rules and grants every connection has |
| **Lease** | until when the present holder may go on | an end time with the profile. A sign of life moves it, never past the session's end |
| **CDP** | Chrome DevTools Protocol, the language browser tools speak | |

## What kelso guarantees, and what it doesn't

**Whoever may open a profile may do everything its signed-in accounts can do.** Playwright and CDP give full control over a
browser. The rules, categories and previews of [07](07-policy-model.md) and [30](30-agent-permissions.md) don't apply inside
it, even for a service that is also connected the normal way. The page where a profile is shared and the approval request
both say this sentence.

How much kelso can enforce depends on [how the agent connects](#two-ways-to-connect):

| | Direct | Relayed |
|---|---|---|
| Who opens a profile, with or without asking | yes | yes |
| One session at a time | yes, unless somebody uses the provider past kelso | the same |
| An end when access, time or a person ends it | by ending it at the provider | kelso's connection at once, the browser at the provider |
| Certainty that it has ended | when the provider confirms it | the same for the browser |
| Time without use | only signs of life, not what the browser does | yes |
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

A workspace brings its **own account** at a provider. An account shared by several workspaces is not supported: its key would
reach the profiles of all of them.

### A profile is a connection

What a connection has applies unchanged: which agents see it, personal or shared, the owner's approval, audit filters. Three
things differ:

- It names a provider's connection instead of a credential of its own. Whatever picks a broker for a call must refuse a
  profile. Only the adapter goes from a profile to its provider.
- It has no operations in the catalog, so an ordinary call or raw request on it finds nothing.
- A **personal** provider connection has only personal profiles of the same owner. Otherwise somebody else would use a key that
  its owner didn't share.

A profile can't move to another provider. That takes a new sign-in.

### The adapter

| Call | What it does |
|---|---|
| create and delete a profile | at the provider. Where the provider has no call to delete one, the page says so and where to do it |
| start | a session for a profile, with kelso's session id as its mark and the hardest time limit the provider has |
| find | the session with a certain mark, or none |
| status | runs, has ended, or unknown |
| end | exactly one session |
| address | for the agent's tool |
| live view | an address for a person, where the provider has one |

An adapter also states **what its provider can do**: an absolute time limit and its range, whether an end cuts open
connections, a list of sites and what it covers, watching without control, recording. **What the provider can't do is not
offered.** It is never accepted and then ignored.

- **The provider's operations belong to the gateway alone.** Its manifest marks them so. They are in nobody's catalog, no
  principal can call them, no setting allows them, and raw requests on such a connection are refused. Otherwise an
  agent could end other sessions or fetch an address past the queue. The mark doesn't exist yet.
- **Answers are cut down.** Providers send the address along with a status too. The adapter takes the fields it needs, and
  nothing else of the answer reaches a log, an audit entry or an error.

## Two ways to connect

### Direct

The agent gets the provider's address for this one session and connects to it.

**The address is a secret.** Whoever has it is the agent, until the session ends at the provider. kelso can't take it back
alone. So:

- it goes only to the one that opened the session, over its own authenticated request, when it asks for it;
- it is never stored. A second request reads it from the provider again;
- it is in no log, audit entry, error or approval. The CLI hands it to the tool without printing it, unless asked to print it.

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
- **The filter and relay** of the [own browser host](38-browser-host.md#the-cdp-relay) can be used again. They move to the
  broker's side.
- **To be settled with it:** a kind of grant for a connection that lasts longer than a grant's 60 seconds, its limits at
  the broker, and how a person's live view goes the same way.

Which way a provider uses follows from what it can do. It isn't a setting that somebody could get wrong.

| | Direct possible | Needs the relay |
|---|---|---|
| Cloud, for example Browserbase or Kernel | yes | no |
| Own machine, for example Steel Browser, which has no sign-in of its own | no | yes |

**The order is open.** Everything in this document outside [Relayed](#relayed) is the same for both and comes first.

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
- **Whether it asks** is a [setting](#settings). It is marked `explicit` and falls in `high_risk`: a category set to "allow"
  doesn't open a profile. Where it asks, a person decides, never a reviewer agent.

Reading the state of a session, fetching its address, a sign of life and closing it are plain requests of the one that
opened it. "The one" is its token family and work session, not only its agent: two tokens of one agent can have different
limits.

## A session from start to end

```mermaid
stateDiagram-v2
  [*] --> waiting: may open
  waiting --> ready: its turn, and the provider has started it
  ready --> active: the address was fetched
  active --> person: a person takes over
  person --> active: hands back
  waiting --> ending
  ready --> ending
  active --> ending
  person --> ending
  ending --> ended: the provider has confirmed it
```

1. **Waiting.** First come, first served. When its turn comes, the gateway checks access and policy again. Then it asks the
   provider to start.
2. **Ready** lasts 10 minutes. An unused session ends.
3. **Active** starts, and the agent's time starts, when the address is fetched.
4. It **ends** when the agent closes it, its time or the longest session is over, there was no sign of life for too long, a
   person ends it, or access ends.

**A start without an answer** is unknown, not failed. The gateway waits until the request can't run any more and then looks
for the session by its mark. Only if there is none, it starts once more. If a session turns up that nobody waits for any
longer, it is ended.

### While it runs

- **Access is checked every 30 seconds by the gateway itself:** the whole chain of access, the profile, the limits and the
  policy, under a lock on the profile. A policy that now says deny ends the session. One that now says ask doesn't, because
  it is about opening. If the gateway can't tell, for example because its database is away, it changes nothing and asks
  again.
- **The lease is moved by a sign of life.** `kelso browser open` sends one for as long as it runs, and any request of the
  agent about its session is one. It says that the agent is there, not that it does something in the browser.

### Ending

Revoking a token family, pausing or removing the profile, and a person pressing End mark the session `ending` in their own
transaction. Everything else is found by the check, at most 30 seconds later. From then on kelso refuses everything for this
session, and the gateway ends it at the provider.

**It has ended only when the provider says so.** Until then every page shows "ending", and the next session waits.

- **A lease that has run out ends nothing by itself.** It only starts the ending. The browser at the provider may still run
  and its address may still work, so the profile isn't free.
- **No answer, or a refusal:** the gateway tries again, first after seconds, later every 5 minutes, and tells the profile's
  owner.
- **What else counts as an end:** the provider's absolute time limit that was set at the start, plus 5 minutes. Without such
  a limit nothing does.
- **A person can say that it has ended,** after looking at the provider's own page: the profile's owner, or an admin for a
  shared one, with a step-up. The audit log has it as that person's word.
- **Then a pause,** as long as the provider needs to save the profile, before the next session starts.

If kelso itself is down, only the provider's own limit ends a session. So the adapter always sets the hardest limit there
is, and the page of the provider's connection says when there is none.

### The grant that ends a session

A session must be able to end when its agent is gone, its token revoked, or its approval used up. **This needs no new kind of
grant.** The gateway signs an ordinary one ([06](06-broker-protocol-and-grants.md#grant-format)): one use, at most 60
seconds, for exactly one request. What is new is on whose authority.

- **The authority is the session's own record,** in the state `ending`. No token, policy or approval is asked. So nobody
  whose access has ended, and no rule that says deny, can keep a session alive. The gateway does the same today when it looks
  something up [for a watch](10-content-pipeline.md).
- **The chain** has one entry: the owner of a personal provider connection, or the person on whose authority the session was
  opened for a shared one. The broker checks it against `root_principals`, as always.
- **The audit entry** says `actor: system`, `authorized_by: browser_session`, the session and the reason.

**It can only end.** Four things see to that:

| Where | What holds |
|---|---|
| The gateway's function | takes a kelso session id and nothing else. It refuses unless that session is `ending`, and reads the provider's id from the record |
| The operation | its own, `<provider>.session.end`, with fixed method, path and body. The provider's session id is the only thing that varies, and has a fixed form |
| The grant | has the hash of that one request. The broker refuses any other method, address or body |
| What is never used | a provider's call that ends all sessions |

The same authority covers two reads, `status` and `find`, because an end has to be confirmed. It never covers starting, an
address or a live view. Those need the opener's access at that moment, or a signed-in person's.

**What this doesn't protect against** is a compromised gateway: it signs every grant and could sign one that starts a session.
There only the broker's ceiling helps. An operator can leave starting out of it and keep ending.

**A ceiling can also stand in the way.** Ending is a write, so a ceiling with `access: read`, without this operation or
without that person refuses it. Therefore the gateway starts no session on a connection whose reported ceiling doesn't admit
the end. If it is narrowed later, the session stays `ending`, as above.

**Pausing or removing a provider's connection** takes its key away from the gateway too, and with it the way to end anything.
So it goes in this order: nothing new starts, all its sessions end, and once that is confirmed the connection is disabled. A
person who doesn't want to wait can disable it at once. The page then names the sessions that may still run.

## Signing in, watching and taking over

The profile's owner, and for a shared profile the workspace's owners and admins, may do this. It uses the provider's live
view. Its address is a secret like the agent's, is given to one person once, and is as short-lived as the provider allows.

- **Signing in** happens in a session of the person's own that no agent has an address for. That is how a profile starts.
- **Watching without control** is offered only where the provider enforces it. Elsewhere the page says that whoever watches
  can also type.
- **Taking over is an agreement, not a lock, with the direct way.** The session is `person`, the agent is told to wait, and
  its time stands still. But its connection stays, and it could go on. The page says so. With the relay the agent is cut
  off first and gets a new token afterwards.
- **Never type a password after taking over.** A script the agent left in the page can read it. End the session and sign in
  in a new one.
- **A person's access is checked too.** If it ends and the provider can't withdraw a live view, the session ends.

### When a sign-in has expired

| | What happens | What it costs |
|---|---|---|
| **A clean profile** (default) | the person signs in to an empty browser that no agent has used. It replaces the old profile once they are done | every other site in the profile is signed out too |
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
| Without a sign of life | 10 minutes | another time, or none | the same |
| Sites | every public one | a list, where the provider enforces it | with "every", a page can send what it sees anywhere |
| After an expired sign-in | a clean profile | the same profile | [above](#when-a-sign-in-has-expired) |
| Who may sign in | a person | also agents | the agent knows what it types |
| The provider's recording | off, where it can be switched off | on | the provider keeps what was on the screen |

- **Who and where.** On the profile's page or with `kelso browser`. For a personal profile only its owner, for a shared one
  the workspace's owners and admins. Loosening needs a touch, tightening doesn't ([30](30-agent-permissions.md#rules)). An
  agent can prepare such a change and never make it.
- **"Full access" includes browsers.** Its explanation names them. A profile's own choice comes first, and so does a rule that
  says ask or deny. A permission set to "Allowed" by hand still doesn't open a profile. Whoever has "Full access" already
  when this is built keeps being asked until they confirm it once.
- **"None" still has an end:** the agent, a person or access that ends. The provider's own limit holds too, and the page
  names it.
- **When it counts.** Times and access at the next check. Sites from the next session on, unless the provider can change them
  in a running one.

**These have no switch,** because they protect others or the system:

| Limit | Kind | Protects |
|---|---|---|
| One session at a time in a profile | system | the profile's data. Two browsers that save the same one damage it |
| The next session waits for a confirmed end | system | whoever is next |
| Access that ends, ends the session | system | the decision of whoever took it away |
| No agent gets the provider's key or its operations | system | all other profiles of that account |
| A workspace sees only its own provider connections, profiles and sessions | system | the workspaces from each other |
| How many wait in the queue | system | the others who wait |
| Sessions at once, regions, the hardest time limit | the provider's | its own limits |

## Threats

| Threat | What limits it | What remains |
|---|---|---|
| A page tells the agent what to do | approval where it is on, accounts with few rights, a person watching, taint for later connector calls | the agent can do anything the signed-in accounts can. kelso doesn't screen pages |
| A stolen address of a session | given only to the opener, never stored or logged, one session, a time limit | until the end the thief is the agent |
| A stolen live view address | one session, as short-lived as the provider allows | the thief sees the picture, and at some providers can type |
| The agent copies cookies | accounts with few rights, a list of sites where there is one | they work elsewhere until the service ends them |
| A page or agent waits for a person to type | sign-in in a session of its own, a clean profile as the default | whoever types a secret into a used browser may lose it |
| The provider can't be reached | the profile stays blocked, its absolute time limit | without such a limit, a browser runs on until the provider answers |
| kelso is down | the provider's absolute time limit | the same |
| A compromised gateway | the broker's ceiling | it can open every profile the ceiling allows, and use session addresses |
| A compromised broker, or a stolen provider key | the provider's own limits on a key | every profile of that account |
| A compromised provider | nothing of kelso | everything in its profiles, and what people type there |

## What exists

The gateway's part was written for an own browser host. This changes when the first provider is connected:

| Part | Change |
|---|---|
| Request, approval, queue, closing, audit events | stays. Only the source of the agent's address changes |
| Whose turn it is, checking access again, ending | stays, but talks to an adapter instead of a host |
| **A lease that has run out frees the profile** | must go. It was right for a host that stops its browsers by itself. Here it only starts the ending |
| **A profile must name a browser host and can't name a broker** | must go, with a new migration. It names a provider's connection |
| `browser_sessions` | gets the provider's id for the session and the opener's chain |
| `browser_profiles` | gets the provider's id for the profile, and "every public site" |
| `browser_hosts`, the contract `kelso.browserhost.v1` and everything in `browser/` | stays and [rests](38-browser-host.md) |

**Tests** use a pretend provider that loses answers, repeats them, answers late and refuses to end. Every adapter passes the
same list. No test reaches a real provider. What only a real account can show is tried by hand before a provider counts as
supported, and written down with its date: does an end cut open connections, is the profile saved, is a session found by its
mark.

## Not in the first version

Sign-in without showing credentials to the agent, checked uploads and downloads, several agents in one profile, sharing a
profile between workspaces, an account of kelso's operator for its customers, [screening](10-content-pipeline.md) of pages,
rules for single clicks, a warning when a site also has a connector, and [an own browser host](38-browser-host.md).
