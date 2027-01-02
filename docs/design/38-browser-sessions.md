# 38. Browser sessions

> **State:** proposed ([ADR-0062](../adr/0062-browser-sessions.md), [#279](https://github.com/viakelso/kelso/issues/279)).
> The gateway, agent socket, CLI wrapper, profile management, person sign-in and live viewer exist for
> **kelso's own worker** ([annex](38-browser-host.md)). Setup joins the Website account flow. Other providers remain planned.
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

## Setting up a worker now

`kelso browser setup` runs on Linux with Docker 28 or later. It does not run on a Mac yet.
Setup builds the images locally and asks before changing the worker. Before accepting, mounting or resetting its state
or sockets volume, it checks that the volume's worker label matches the chosen name. Remove checks that label before
any volume deletion too; an absent or different label stops the command and suggests `--name`.

A newly created state volume records the gateway's public identity and address, workspace and user as labels. No token
or key material is a label. An unfinished setup in the same context resumes. For a different or unknown context the
plan names what is there and says that the unfinished state is replaced after confirmation, including with `--yes`.
After confirmation and the builds, setup stops the enrolment helper and waits for it to end, then reads enrolment
again before any reset. If it finished in another context, setup refuses and keeps the completed state. Only unfinished
state is recreated; profile volumes remain. A completed enrolment for
another gateway, workspace or person is refused by setup. Remove is local maintenance: it names the recorded gateway
and context in its plan, but does not check the person signed in to that gateway.

A running process alone is not success. Setup waits at most three minutes for the gateway's `last_connection` report
to advance beyond the value read before this start. That report advances only when a worker connection is accepted,
not on a pause or withdrawal. Failure shows the worker's last messages and names the recovery command. With
`--enrol-again`, an owned active worker receives a fresh certificate after confirmation and passkey step-up, keeping
its key, memory and profile volumes. This also repairs a certificate refused after replacement of the worker CA.
A worker already known to be paused is refused at once with advice to resume it. Setup opens the Website accounts page after worker enrolment, carrying the worker selection in the page address.
Create a profile there and sign in through its live view. The account list and new-account page each offer Website as
one line; requirements and the setup command appear only after choosing it. The installer names the same command as an
optional step. Enter the website address in the live browser, rather than asking for it twice. `--no-browser` prints the page instead. The address holds no
viewer secret. An installation or account page can carry the public `--gateway` and `--gateway-identity` details into
setup; it uses the ordinary CLI sign-in and remembers its profile. `--tls-binding-only` has the same meaning as at login.

Updating warns before confirmation that active browsers end. Immediately before stopping a running worker, setup waits
for its `person_sign_ins` count to reach zero, including sessions whose save is still unconfirmed. Ctrl-C during this wait
leaves the running worker alone. `--yes` does not bypass the wait; `--interrupt-sign-in` explicitly does. The count names
neither a person nor a profile, including when a shared worker holds another person's personal profile. It is a current
observation, not a maintenance reservation against a new session starting after that observation. Setup looks again
directly before the ordinary graceful stop, which lets open profiles write before the worker exits. The command warns
that a page opened during the update may need to be opened again.

Setup treats an absent worker sign-in count as unknown: it leaves the worker running and names updating the gateway or
explicitly choosing `--interrupt-sign-in`. After Docker stop it checks the worker's exit status; an unclean or unknown
exit prints that some profiles may not have been saved and points to their profile pages. A clean process exit is not
proof of every profile's saved state.

The account list sends browser profiles to their profile page. Their sign-ins live on the worker, so an active profile
is not presented as missing a broker credential. Readiness does not assert that a particular website is signed in; only
the worker's explicit save confirmation marks the person session as saved.

## Managing profiles now

The Browser profiles page and `kelso browser profiles` have the same lifecycle: create, list, show, rename, pause,
resume, change sites, delete and review an uncertain end. Creation needs a name and a worker. If only one eligible
worker exists, it is selected automatically. A personal worker is available only to its owner; a shared worker is
available to workspace members. Shared profiles need a shared worker and an owner or admin. A profile stays on that
worker; moving its saved sign-ins is not a setting.

The default is a personal profile and **all public sites**. No second choice of agent access is made: the person's
existing connection permissions apply, including Full access without approval. Creating an empty profile starts no
browser. An agent can use it for public browsing immediately. The profile page offers person sign-in through its live view.
The page names the recorded worker owner, or the approver of a shared worker. That record identifies who enrolled or
approved it, not who physically operates the machine today.

A profile's owner manages it; owners and admins manage shared profiles. Agents can open sessions but cannot use these
management operations. Listing metadata and eligible workers asks nobody for approval and needs no passkey touch.
Personal profiles stay hidden from other members after removal too, including other admins. The ordinary list and
detail never become an exceptional-release view. `GET /v1/browser-profiles/{profile}/uncertain` and
`kelso browser profiles uncertain PROFILE` return only the run, since when, why, and any earlier release. An admin may
use that separate review for an orphaned or removed provider run under the existing uncertain-end rules; no personal
name, sites, owner or worker settings come with it. Manual release returns the same minimal review. The page uses that
review when its normal profile view is unavailable.

Like ordinary connection creation ([CreateConnection](../../gateway/internal/httpapi/admin.go)), creating even an empty
profile needs a passkey touch: it creates a connection and its policy entry. Delete and manual release also need a touch.
The one passkey review contains the destructive warning or the release risk; the page and CLI ask for no separate yes
before it. Renaming, pausing and removing allowed sites need no touch. Resuming and newly allowed sites do: they restore
or extend what agents can reach. The profile's manager can change these settings. Manual release holds the acting member
and re-reads current status and roles before locking the profile, while keeping the exception for a removed profile or
one whose owner has left.
Sites take effect **on the next session**; pause ends current, waiting and approval-pending sessions immediately. A
running session keeps its original site and file limits through changes of control. Approval withdrawal happens after
the profile transaction, respecting the approval-before-profile lock order. If withdrawal fails after the profile was
committed, repeating pause or deletion retries it, including after worker data-deletion confirmation.

All public sites excludes private addresses. An explicitly named host may also resolve privately when whoever runs
the worker has named that very host too: `kelso browser setup --name WORKER --private-hosts nas.home.example`
([Setting up](38-browser-host.md#setting-up)). Therefore changing from all public sites to a newly named host still needs a touch.
Named sites accept a host or address, optional port, or a subdomain pattern such as `*.example.com`; without a port they
allow 80 and 443. Ports are 1–65535, the network protocol's range. The existing limit of 100 patterns bounds gateway and
worker rule processing; the profile manager chooses the patterns, while changing that implementation bound requires a
code change. No extra browser permission ceiling or session limit is introduced by this management flow.

Delete removes access and ends pending and running sessions at once. For an own worker it sends a numbered wanted
state that stops the old browser, then deletes only that profile's cookies and site storage without starting another
browser. The worker keeps the numbered deletion marker so an older running state cannot resurrect it. Only an explicit
successful data-deleted answer for the current number records confirmation; a stopped browser alone proves no deletion.
Until then the page and CLI say **unconfirmed**, offer retry, and retain the record. An unavailable or withdrawn worker
cannot confirm deletion through the gateway; its operator can remove the data on the machine. Copies, snapshots and
backups may remain even after confirmation. A provider profile loses gateway access but its data stays at the provider;
remove it there. As for other connections ([ConnectionEnd](../../gateway/internal/store/queries/connections.sql) and
[labelTaken](../../gateway/internal/admin/connections.go)), labels remain reserved: policy entries and agent configurations
name them, so a different profile must not inherit that access. Audit and deletion records remain.
Confirmed deletions disappear from the list automatically. A manager can put a removed, unconfirmed profile away from
the list without a touch; its dismissal time stays separate from its data-deletion confirmation, and the record stays
available by id. A later worker confirmation can still record destruction without putting it back in the list.

An uncertain provider run can be released only after the person reviews the warning about two browsers overwriting or
mixing saved state and explicitly accepts that risk in the single passkey review. A CLI script additionally supplies `--accept-risk`. The selected run is bound into the touched request. With an own
worker there is no replacement worker: reconnect it, request deletion, or use the existing permanent worker-withdrawal
procedure. Its profile is not offered a misleading manual release.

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
| One browser at a time in a profile | yes, with [one exception](#when-an-unclear-start-frees-the-profile): a person can [free](#when-an-unclear-start-frees-the-profile) a profile although nobody knows whether its last browser still runs. Also not if a provider breaks its own guarantee, if somebody uses the provider past kelso, or says wrongly that a session has [ended](#ending) | the same |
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

- **The provider's operations belong to the gateway alone.** Its manifest says so with `browsers: true`
  ([09](09-connectors.md#manifest)). They are in nobody's catalog, no principal can call them, no setting allows them, and
  raw requests on such a connection are refused. Otherwise an agent could end other sessions or fetch an address past the
  queue.
- **A start counts as not made** only if its request certainly never left, or the provider said a clear no. A conflict isn't
  one: something runs there, and it may be the browser that was asked for.
- **A start is signed for the first 30 seconds after its attempt was stored,** and not at all later. A machine that was
  suspended in between can't send it when it wakes, when somebody else may have the profile.
- **Answers are cut down.** Providers send the address along with a status too. The adapter takes the fields it needs, and
  nothing else of the answer reaches a log, an audit entry or an error. The gateway alone reads it, so it isn't screened.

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
  to print it. `kelso browser open` without a command to run is asking for that: the address is then its result.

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
- **The same request finds its session again** until that has ended: the same access and work session, profile, purpose, start
  page and length. An agent's command that waits for a person is often broken off and started again. Without this rule the
  second session would wait behind the first, which nobody uses.
- **Without a profile** the only one that the caller can see is meant. If there are several, the refusal names them.
- **The length** is 30 minutes if none is named, and 4 hours at most. The session says when it ends at the latest.

`kelso browser open [profile] --purpose "..." -- command` waits for approval and the browser, then passes its address
in `KELSO_BROWSER_URL` and `PLAYWRIGHT_MCP_CDP_ENDPOINT`. It closes the session when the command ends or is interrupted;
interrupting the wait withdraws the request. A wait that reaches `--timeout` leaves the request for an identical retry,
and says so. Without a command the address is the requested result, and `kelso browser close` ends its session; direct
file output on POSIX is refused unless only the file's owner can read it. Windows mode bits cannot establish file
privacy, so it allows the output and warns that anyone who can read the file can use the browser. The CLI keeps the
address out of command arguments and masks complete endpoints in child diagnostics across writes. At EOF, only a
partial scheme or host stays public; a partial path or query is masked too.

<a id="relay-in-the-cli"></a>**A certificate that a tool doesn't know.** A tool checks certificates against a list of its own, so it refuses a gateway with
a self-signed certificate or one from a private authority. Then the command gets the address of a relay in the CLI instead
(`ws://127.0.0.1:…/cdp?token=…`). The CLI checks the gateway for each connection as it does for its own, by the certificate
or by the pinned identity and its TLS binding, and passes the bytes on. The command trusts nothing more than before, needs no
setting, and never sees the gateway's token. A public certificate, or a browser at a provider, needs no relay. The CLI takes
a certificate for public if it has verified it and the certificate carries proof of the public logs, which a private
authority has no part in.

- **Who can use the relay.** It listens on loopback only, where every user of the computer and, by guessing, a web page can
  connect. So its address has a random secret. Whoever doesn't show it is refused before anything goes to the gateway,
  and can't keep the connection open for more than a few seconds.
- **The secret opens this one browser,** from this computer, while the command runs. Programs of the same user, and root, can
  read it in the command's environment, as they can read the CLI's login; the relay doesn't protect against them.
- **The end.** When the command ends, the relay takes no new connection, and the open ones have a second to pass on what a tool
  said last. Then it cuts them, also one of a program that the command left behind, and the session is closed. When the session
  ends first, the gateway cuts the connection and refuses new ones.
- **Who can pose as the browser.** While the CLI runs, it keeps the port, so nobody else on the computer can take it. Once the
  CLI has ended, anybody there can. A program that still knows the address and connects again then shows them the secret,
  which opens nothing any more, and believes what they answer. That concerns a program that the command left behind, and the
  command itself if the CLI was killed at once (SIGKILL, or a second Ctrl-C). Closing the terminal (SIGHUP) or SIGTERM ends
  the command and the relay in order.
- **When the gateway is away,** an open connection is cut, and a new one is answered with status 502 and a sentence that says
  why. The address stays, so a tool that tries again goes on once the gateway is back. If somebody else answers in the
  gateway's place, they get neither the gateway's token nor anything the tool says.
- **Proxies.** The CLI goes to the gateway through `HTTPS_PROXY` as always. The command gets 127.0.0.1 added to `NO_PROXY`, or
  a tool could send the relay's address to a proxy.
- **Without a command** nothing stays that could relay. The address is the gateway's, and a note says that a tool may refuse it.

One live wrapper owns an identical local request: an operating-system file lock in the login's private state folder,
keyed by login, profile and purpose, stays held while it waits or runs. A second wrapper refuses before opening anything;
a session-id lock also covers an omitted profile or another spelling of its name. Process death releases these locks,
and an ordinary wait timeout releases them while retaining the gateway request for a retry.

On POSIX a command without a controlling terminal has its own process group. Cancellation sends that group SIGTERM,
then waits for the group to end for up to ten seconds before SIGKILL. With a controlling terminal, even with piped input,
it stays in the foreground group so Ctrl-C and Ctrl-Z reach both processes. Ending only the wrapper from outside stops
its direct command, not the command's descendants. A normal command exit leaves deliberate descendants alone. On Windows
processes that the command started are not stopped; their access to the browser ends with the session. Automatic cleanup
asks the gateway to close only without person control, checked under the profile lock; a person's manual close remains unconditional.

Stdout is the command's own descriptor, so terminal detection and normal pipe backpressure still work. One goroutine
copies diagnostics through the endpoint mask while the command runs, with the pipe's normal backpressure and no
collection or spool file. Browser cleanup precedes the final diagnostic drain. A slow reader can take as long as it
needs on normal completion; an idle timeout counts only while reading from a silent pipe inherited by a descendant,
never during a write to the reader. Closing that silent pipe loses no read output and preserves the command's exit code.
Cancellation bounds the drain too. Only read diagnostics that could not be delivered give an incomplete-output notice
where it can be written and a nonzero result.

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
| **By itself** (default) | the profile is free again when no browser of that start can run any more, **by what the provider itself guarantees**, whether it answers or not. Without that guarantee it stays taken |
| **Wait until I free it** | the profile stays taken until its browser is found and has ended, or a person frees it |

**No time of kelso's own ever frees a profile.** Two browsers that write to one can damage it. kelso frees it by itself only when

- **the end is confirmed:** the provider says so, or kelso ended the browser and got the confirmation; or
- **the provider's own limit has passed:** the provider ends every browser after a maximum time, its adapter declares that as
  reliable, and the start asked for it. It counts from the latest moment at which the lost start can still have begun, so the
  adapter also has to declare how long after it was sent a start may still begin. 5 minutes for differing clocks come on top.
  If an adapter can't declare both, no time settles a start without an answer.

**In every other case the profile is uncertain.** That is also so when an end or the saving is never confirmed. After about three
minutes without a clear answer whoever may manage the profile sees it, with the reason, since when, and until when if the
provider's limit settles it, and the audit log has an entry. An agent that asks for the profile is refused with the same reason and
hears who can release it, and one that waits already sees it with its session. If nobody comes, the profile stays blocked.

**A person can release it** at once, also earlier: the profile's owner, or an admin for a shared one. An owner or admin of the
workspace can also release a profile that was removed or whose owner has left the workspace; that gives them no access to its
sign-ins. They read first: "The old browser may still be running. If it is, two browsers write to the profile, and the profile may
lose its state or mix it up." The audit log has the release with their name. kelso goes on asking for the end of a browser that it
knows. One that certainly runs isn't released but ended. When a personal profile was removed, only its former owner can connect the
same profile of the provider again; anybody else makes a new one there. That holds in kelso alone: whoever holds the provider's
key can open every profile there anyway.

**The release by a person is the one exception to "one browser at a time in a profile".** If the old browser runs after that, or
a provider breaks its own guarantee:

- two browsers can run in one profile until the late one is found and has ended. The search runs every hour, and longer
  passes if kelso or the provider is down;
- **each saves the whole profile when it ends.** The one that saves last wins. So sign-ins and settings that are newer can
  be replaced by older ones, and ending the late browser doesn't bring them back;
- the late browser is ended, whoever has the profile goes on, and the audit log says that this happened and that sign-ins may be
  older than expected. The next session waits until the late browser has ended too, unless a person released the profile from it.

Nothing new starts without a complete search. So while a provider can't list its browsers, a session waits its turn as for any
provider that is down.

**After a restore from a backup** nobody knows which attempts were lost, when they were sent or what time limit they asked
for. An empty search doesn't tell either. So every profile counts as one with an unclear start:

- **By itself:** it is free when the longest time that the provider guarantees has passed, as above. The time counts
  from the moment the restore is announced to the gateway. Every older gateway is stopped before that, so nothing was sent
  later.
- **A browser that the backup knows** is ended first and saved, and only then does the time begin for its profile.
- **Wait until I free it:** every such profile waits for a person, also one that the backup shows as free.
- **Without such a guarantee** every profile there is uncertain with both, and waits for a person.
- A person can release each one at once, as above.

A gateway doesn't notice a restore by itself. The command that announces one is planned
([37](37-managed-workspaces.md#after-a-restore)). Until it exists, only the search below protects after a restore, and the
instructions for restoring have to say so.

#### Finding forgotten browsers

A gateway restored from a backup has forgotten sessions that still run, and an unclear start may be carried out late. So
the gateway asks each connected provider for **every running session of its own namespace**: when it starts, before it
starts any browser there, and every hour. Each one of its own that isn't in its records, or that nobody waits for, is ended.

- **The namespace** is a hash of a fixed label and the workspace's id. It is computed and not stored. The workspace's id is
  random, is made before everything else in the workspace, and never changes. So every backup has it, also one from
  before the provider was connected, and a restore that lost all ids of sessions and attempts still finds them.
- **After such an older backup** the provider has to be connected again first. The search then runs before any profile of it
  can be opened.
- **Its own is only what kelso can tell that it started:** by the mark of the attempt, or by the provider's id if this very
  connection got it at a start. Anything else may belong to somebody else, or to another connection to the same account. It isn't
  ended and keeps nobody waiting. The audit log has it once for each connection, and again when there are more; the page of the
  connection shows how many. The same goes for one of its own whose id can't be used, because nothing can end that from here.
- **A browser of a start that is listed with another profile,** or with none, is ended and never used.
- **Some providers don't keep the mark.** An adapter says whether its provider does. Without it nothing is searched for, and the
  page of the connection says that a lost browser can only be ended at the provider.
- **A connection that is disabled or removed** is still searched while a browser runs there or a start may be carried out.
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

A person pressing End marks the session `ending` in their own transaction. Everything else, also a login that was revoked and
a profile that was paused or removed, is found by the check, at most 30 seconds later. With kelso's own worker it is at most 5
seconds while an agent is connected ([annex](38-browser-host.md#ending)). No new address is given out meanwhile, because that
checks access itself. **From then on kelso hands out nothing more for this session, and asks the provider to end it.** With the direct way that is all kelso can do: an agent that has the
address keeps the browser until the provider has ended it.

**It has ended only when the provider says so.** Until then every page shows "ending", never "ended" or "access removed",
and the next session waits.

- **A lease that has run out ends nothing by itself.** It only starts the ending. The browser at the provider may still run
  and its address may still work, so the profile isn't free.
- **No answer, or a refusal:** the gateway tries again, first after seconds, later every 5 minutes. After about three
  minutes the profile counts as uncertain.
- **What else counts as an end:** the provider's absolute time limit that was set at the start, plus 5 minutes, for a
  session whose start is known. That trusts the provider to keep its own limit, as its confirmation does. It counts only
  while the provider gives no clear answer: if it says that the browser runs, the browser runs. A lost answer or a time
  limit of kelso never counts. Until then the profile is [uncertain](#when-an-unclear-start-frees-the-profile).
- **A person can say that it has ended,** after looking at the provider's own page: the profile's owner, or an admin for a
  shared one, with a step-up, after a warning. The audit log has it as that person's word. If the browser runs on after
  that, it is ended again, and the log says so, since somebody else may have the profile by then. Their word, like a
  release, names the browser that they were shown. If it comes late or twice, it never counts for the browser of the next
  session. Whoever may manage the profile also sees every released browser that isn't settled, and every released start
  that may still come. A start whose provider guarantees nothing is shown until its browser turns up, or until they say,
  after a look at the provider's page, that nothing came of it. That names the start too and frees nothing. A deletion of
  the workspace doesn't wait for that start any more either, and if the browser turns up after all, it is ended.
- **kelso's own worker** confirms the end itself, in the same connection that carries everything else. Its lease ends
  access when it runs out, and isn't counted as an end: the profile is shown as uncertain until the worker confirms,
  also much later, or until somebody says that the worker [doesn't come back](38-browser-host.md#setting-up). No time frees
it, and the rules on time in this section don't apply to it. A profile there lives on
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

**When the workspace is deleted** ([11](11-data-model-and-keys.md#deletion-and-crypto-shredding)), closing it ends every
browser and starts none, also not for a session that was queued before. The workspace is sealed only when no browser runs
or may still run, because nothing could end one afterwards. An unclear start counts until the profile is freed by itself,
also when a person freed it earlier, and without the provider's guarantee until somebody says that its browser is gone. Nobody
of the workspace may be left to say more, so an operator can say of a certain browser, once, that it is gone; the audit log has
it as their word. On the gateway's host, `kelso-gateway admin browser-gone --workspace <workspace>` lists the browsers that a
deletion waits for, and `--run <run>` says that one is gone. **Without this command browsers may not be switched on:** a
provider that never answers would keep a workspace from ever being deleted. If the provider lists that browser later, it is ended after
all. The provider's connection and its key are removed after the browsers, not before.

A profile on kelso's own worker counts as well, from the moment a session gets it until the worker has said that no browser is
left. And every worker with profiles of the workspace has to [confirm that it deleted them](38-browser-host.md#setting-up), also an
idle one. So a worker that is away holds up the deletion, unless it is given up as one that [doesn't come
back](38-browser-host.md#setting-up). Nobody of the workspace may be left to say that either, so `browser-gone` lists these
workers too, with their profiles and those that may have a browser, and `--worker <worker>` gives one up as the operator's word. That is
as final as the statement on the page. The command takes either word only while the workspace is being deleted.

### The grants that end and find sessions

A session must be able to end when its agent is gone, its token revoked, or its approval used up. **This needs no new kind
of grant.** The gateway signs an ordinary one ([06](06-broker-protocol-and-grants.md#grant-format)): one use, at most 60
seconds, for exactly one request. What is new is on whose authority.

- **The authority is the session's own record,** in the state `ending`. No token, policy or approval is asked. So nobody
  whose access has ended, and no rule that says deny, can keep a session alive. The gateway does the same today when it
  looks something up [for a watch](10-content-pipeline.md).
- **The usual checks for a call don't apply:** a paused profile, a removed member or a used-up approval doesn't stop it.
- **The chain** has one entry: the owner of a personal provider connection, or the person on whose authority the session
  was opened for a shared one. If that isn't known any more, it is the first of these that there is: who adopted the
  provider connection, the person of the last browser there, an owner of the workspace. The broker checks it against
  `root_principals`, as always.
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

A start, an address and the question for a profile's account are made on the access of whoever asks, so their entries
say `authorized_by: browser_opener`. The chain and the audit entry of a search are as for ending, with `authorized_by:
browser_search`. Its person is found as for a session whose person isn't known.

**Right before a start or an address is signed,** the gateway asks once more whether the session may still have its
browser, as [before each order of a call](05-identity-and-tokens.md#the-live-check): its access, the policy, the
profile, and that nobody closed it. A start that is refused then was never sent. An end, a status and a search aren't
asked about, so that nothing can keep a browser from ending.

**What this doesn't protect against** is a compromised gateway: it signs every grant and could sign one that starts a
session. There only the broker's ceiling helps. An operator can leave starting out of it and keep ending.

**A ceiling can also stand in the way.** Ending is a write, so a ceiling with `access: read`, without this operation or
without that person refuses it. Therefore the gateway starts no session on a connection whose reported ceiling doesn't admit
ending, reading the status and the search, and none where the broker hasn't reported one. If it is narrowed later, the session stays `ending`, as above.

**Pausing or removing a provider's connection** takes its key away from the gateway too, and with it the way to end
anything. So it goes in this order: nothing new starts, all its sessions end, and once that is confirmed the connection is
disabled. Its key and its broker stay until then, also when it is being removed. A person who doesn't want to wait can
disable it at once. The page then names the sessions that may still run.

**Built so far:** removing a connection, or its owner leaving, never waits in kelso. The broker is told only when no browser runs
there or may still come, and every profile is saved. Until then the gateway uses the connection only to find and end browsers.
That goes on after a person released the profile, until the provider confirms it or a person says that the browser has ended. Only
a start whose browser nobody ever saw doesn't keep the key for good: after a release it counts as long as the provider's guarantee
says that it may still run, and not at all without one.
Disabling a connection tells the broker at once, so what still runs there can only be ended after it is enabled again, or at the
provider.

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

### A person signs in through kelso's worker

Signing in has a session of its own. Only the profile's owner, or an owner or admin for a shared profile, may start it.
It waits until the previous browser is confirmed gone; no agent receives its address or may join it. The profile page
offers sign-in immediately after creation and identifies the recorded operator when somebody else runs a shared worker.
It warns that the worker's operator can read the saved sign-ins. An unused profile starts clean without a question. Once a
browser has run on it, a person's or an agent's, nothing is preselected, on the page or in the CLI: starting clean ends the
saved sign-ins for all sites, and keeping them also keeps scripts that an agent may have left behind. Each choice says so,
and a start that names none is refused, unless it joins the person's running session as that is. The gateway can't see cookies, so it asks also where no sign-in is left. The choice
and requested length are immutable for that session: an equal repeat joins it, and a different start is refused with
instructions to finish the running sign-in first. The page offers Go on with it and Finish it after a racing refusal.

The signed-in profile page opens the live viewer by a click. A reload, sleep or lost line ends that viewer's connection,
not the person's browser session. Another click issues a fresh one-time secret and ends the previous viewer. The profile
page shows the session's end time and offers an explicit end. The same viewer address and lease model can later serve
watching and taking over an agent's browser; that does not grant those operations now.

The gateway serves the viewer on its own origin, with a response-header sandbox and an opaque origin. An installation
may gain separate viewer origins later, without changing the grants. Using the gateway origin removes the extra origin boundary if a browser bug breaks the viewer's opaque sandbox. The response-header sandbox and restrictive CSP otherwise isolate its bounded image viewer from gateway storage and APIs.

Every response on the viewer path, errors included, has a sandbox allowing scripts only, `default-src 'none'`, an allowed
script hash or separate script, the gateway's exact WebSocket address in `connect-src`, `frame-ancestors 'none'`, no
referrer and no storage. There is no `allow-same-origin`, form submission, popup or top navigation. The viewer calls no
API. Its WebSocket permits `Origin: null` on this route alone, as a consequence of that sandbox, and treats it as no
proof. Its first message must present the one-time secret; a connection that stays silent is ended after a few seconds.
The secret admits one viewer of one profile for a short time and is never placed in a query or a log. The gateway checks
control before opening its stream; hiding controls in the page is insufficient. Every viewer records its own issuing
web session or token family, granted scopes and constraints, and the token expiry. Admission, worker renewal and stream
rechecks validate both that login and the original session's login. Ending the viewer's login ends only that viewer;
another authorized login can reopen the person's browser. Token IP limits apply to the admitted socket's verified client
address, including later narrowing. No caller-supplied forwarding header is trusted outside configured proxies.

JPEG pictures go through `createImageBitmap` from a Blob, are drawn to a canvas and then released with `close()`. This
keeps decoding in the browser's image path and displays no site's HTML. Keyboard, pointer, wheel and touch input travel
on the bounded viewer stream. Paste on the picture or in Keyboard sends plain text only, releasing shortcut modifiers
before typing it. Up to 2,000 Unicode characters are accepted at once; longer input is refused entirely with a visible
message, protecting the worker's input queue. A person can paste it in smaller parts; this protocol bound is not a profile
permission. A character from a key on the picture is sent with the Shift that it needs on the worker's US keyboard, whatever the
person's own keyboard needed; modifiers that they hold are let go for it and pressed again for the next shortcut, named key,
click or wheel. A Shift that only the character needed goes before any of these, also while its key is still down. A modifier
held since before the picture had the focus counts too for a key or a click, which give the picture the focus and so the
modifier's key-up. It doesn't for a wheel: a wheel gives no focus, and a trackpad's pinch is a wheel with Ctrl that no key
made. The Ctrl and Alt that a system reports for AltGr aren't taken for held ones. A Mac reports no key-up for a letter pressed with Cmd, so letting Cmd
go lets those letters go. A key with Ctrl, Alt or Meta is a shortcut, except that AltGr, and Option on a Mac, write characters. Each
key-up releases what its key-down pressed.

Any other character, from paste, Keyboard or a key on the picture, goes as a key too, so it keeps its place among the keys
around it. Its keysym names the character, and the screen's keyboard gives it one of its about 16 spare keys. kelso's
change to Neko (`browser/image/neko-keys.patch`) takes back the key whose use is the longest ago, but only once the window
with the focus has answered that it has read every key before, and presses it only once that window has seen the change.
If the window doesn't answer within two seconds, as when Chromium's own process hangs, the character isn't pressed: another
one could come out. Neko tells the worker, the worker the gateway (`LeftOut`), and the page names it. The window manager is
told not to set up its shortcuts again for each change; otherwise clicks would wait for it.

Pages can see the keyboard, so a spare key must not tell one site what was typed on another. Three things see to that:

- `navigator.keyboard.getLayoutMap()` gives every secure page, also one in a hidden tab, what the writing keys write. Two
  spare keys are among them (IntlRo and IntlYen), and they are never used.
- Chromium names a pressed key (`KeyboardEvent.key`) from a copy of the keyboard that it takes when the X server changes to
  another keyboard, and not when a key gets another character. That happened with the first key that Neko pressed, and the
  copy kept that letter. Neko now presses Shift once when it starts, so the copy is taken while the spare keys are empty. A
  page gets the text, and a `keydown` whose `key` is the character U+0000 for each of these letters.
- Which key was pressed (`KeyboardEvent.code`) could tell that a letter still had its key from before. So all spare keys are
  emptied after a click, after a key that writes nothing such as Enter or Ctrl, and after a second without such a letter; the
  next letters get them in the same order as ever. One case is left: a page that changes to another site, or takes the
  focus from another site's frame or window, without a click or such a key and within a second of the last letter. It could
  learn which of the letters typed on it had been typed since the last click, such key or pause, and roughly how many
  different ones that were. A page that can take the focus gets the next letters themselves anyway.

The worker says in its `Hello` that its image takes any character. To one that doesn't say so the page sends only ASCII,
names the rest and says that the worker needs an update. Chromium's input method takes characters for the start of a
composition by their last 16 bits (07AE, FE50 to FE8C and FF20, in every plane; about 60 are in use); these, control
characters and broken halves of a pair are named and not sent. Text that is composed (input methods, dead keys, phone
keyboards) goes from Keyboard when the composition is finished. A key on the picture that writes two characters, as the
Arabic lam-alef does, counts as text.

Two other ways were tried against real pages and not taken. **Pasting** leaves the text, a password too, in the browser's
clipboard, in place of what was there; pages can refuse it, and a program of its own would have to tell when the browser has
read it. **DevTools' `Input.insertText`** leaves no trace, but it overtakes keys that were sent before
it, and text meant for the address bar lands in the page below it.

Pictures and keys are neither stored nor logged by the gateway or worker. The audit says
that a person signed in to the profile, without naming sites or recording input.

Ending asks the browser to write its profile before it is stopped. The page says the sign-ins are saved only after the
worker confirms that write and the browser's end. A lost worker or an unsuccessful write is reported honestly; a stopped
browser alone is not evidence that the last sign-in was saved.

Saved means cookies without an end date too: the image's Chromium policy keeps them, as many sites sign people in with
them. Such a sign-in then lasts past the browser's end, as the others do, until the site ends it or the profile is cleared.
Open tabs don't come back.

The person chooses the session length, initially fifteen minutes, up to the existing four-hour absolute session limit.
The limit bounds how long a browser can remain authorized and cannot be raised by a viewer. The one-minute first-use
grant protects a person if an unused address leaks; the profile page can replace it immediately, but cannot extend or
revive it. Five seconds for an anonymous socket's first message protects gateway connection slots; a silent socket is
closed and the person can click again. These admission bounds do not shorten an admitted person's session.

Viewer packets are bounded protocol messages: a four-KiB input frame contains a single key, pointer, wheel or picture
acknowledgement; the existing worker stream bounds JPEG bytes. The viewer accepts at most the worker's supported
4096-by-2160 picture area, with neither dimension above 4096, protecting gateway memory and browser image decoding.
One unacknowledged picture per viewer bounds memory under a slow display; it drops intermediate pictures instead of
collecting them. The page coalesces pointer movement to the newest position, at most once per drawn frame and no more
than twenty times a second. Every later key, wheel or button input first flushes the last position, even between frames. The gateway also
coalesces excess movement and preserves that input order.
Full login/profile checks run once a second rather than for every input; an ended or replaced session closes its streams,
and the worker checks control and wanted-state number on every input. The one-second recheck bounds revocation delay
without making typing or pointer movement contend with profile endings for database locks. These protocol invariants are not profile permissions. Worker owners keep their existing stream,
picture-rate, browser-memory and slot settings; profile managers keep their existing connection and site settings.

Ordinary checks run the complete sign-in, lost-viewer recovery, save and agent-reuse flow against the real worker core
and the fake browser endpoints, including the existing fake Neko. `make browser-sign-in` repeats the flow with the
shipped Chromium and Neko images against an isolated local page, under `kelso_container`. It must be run manually before
merging changes to the worker, image or viewer; it is not part of every pull request's stack job.

### When a sign-in has expired

| | What happens | What it costs |
|---|---|---|
| **A clean profile** (recommended) | the person signs in to an empty browser that no agent has used. It replaces the old profile once they are done | every other site in the profile is signed out too |
| **The same profile** | the person signs in where the agents have worked | a page or setting that an agent or a site left there can read what they type |

The choice is shown at that moment and has no default: each way costs something that only the person can weigh.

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
| After an unclear start | the profile is free again [by itself](#when-an-unclear-start-frees-the-profile) | wait until a person frees it. Also for the whole workspace | by itself: nothing, if the provider keeps what it guarantees. With both, an agent that works alone can stay locked out |
| After an expired sign-in | none: the person chooses | a clean profile, the same profile | [above](#when-a-sign-in-has-expired) |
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
| A start is carried out late | attempts are stored first and sent once, the search for forgotten browsers, the choice to wait for a person | if a person released the profile before: two browsers in it until the late one has ended, and newer sign-ins can be replaced |
| A stolen live view address | one session, as short-lived as the provider allows | the thief sees the picture, and at some providers can type |
| The agent copies cookies | accounts with few rights, a list of sites where there is one | they work elsewhere until the service ends them |
| A page or agent waits for a person to type | sign-in in a session of its own; before a used profile is kept, the page says what an agent may have left in it | whoever types a secret into a used browser may lose it |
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
| **A lease that has run out frees the profile** | gone. At a provider it only starts the ending, and at kelso's worker it ends access |
| **A profile must name a browser host and can't name a broker** | gone. It has a host or a provider's connection |
| `browser_sessions` | stays. The stored attempts, the provider's id for the session, on whose authority it ends and the ending are in a table of their own, `browser_runs`. Nothing calls the code that writes it yet |
| `browser_profiles` | has the provider's project and profile id, unique together, and "every public site". No provider has an adapter yet, so nobody can connect one |
| Making a profile writes "ask" for it | gone. Without a choice of its own a profile follows the workspace: opening asks, unless all four permissions and "Send as you" are allowed. The explanation of "Full access" names browsers once a profile can be connected |
| One workspace for the whole service | stays in the first version |
| `browser_hosts`, the contract `kelso.browserhost.v1` and everything in `browser/` | **the first provider** ([annex](38-browser-host.md)). The worker, enrolment and streams are built, including agent CDP through the gateway. Profile creation and lifecycle management have an API, a page and CLI commands. An agent opens a session with `kelso browser open`. A person signs in through the exclusive live viewer |
| The profile is free when the host's lease has run out | gone for the worker too: only its confirmation frees the profile. The statement that it doesn't come back ends its sessions and frees its profiles, but has no page or command yet |

**Tests** use a pretend provider, and every adapter passes the same list. No test reaches a real one. The cases:

- a start that is carried out after the search found nothing, both before and after the profile was freed: the late
  browser is ended, and the log says so. With "wait until I free it", or without the provider's guarantee, the profile is never
  freed by itself;
- an end or a saving that nobody ever confirms: the profile stays taken, everybody concerned is told why, and a person can
  release it;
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
