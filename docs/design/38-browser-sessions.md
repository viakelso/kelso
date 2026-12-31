# 38. Browser sessions

> **State:** proposed ([ADR-0062](../adr/0062-browser-sessions.md)). In progress: the relay, the egress proxy, the core of the browser host and the gateway's part of [opening](#opening), [leases](#leases) and [the wanted state](#wanted-state) exist, and nothing uses them yet: no browser host can enrol, nobody can watch, and access that ends reaches a session at its next renewal, not yet at once. Nothing runs the sweep yet, so a lease that runs out and a session that waits too long are noticed only when the host speaks, and an approval that ended when the agent asks. A second connection of a host replaces the first but isn't in the audit log yet.

An agent works in a real browser that is already signed in, for the services that have no usable API. The browser and
its profile live on a machine you run. The agent drives it with the tools it already has (Playwright, Puppeteer,
Playwright MCP). A person can watch, take over, solve a captcha, and hand back.

**First version: Linux and test accounts only.** The setup page and the page that makes a profile say so.

## Words

| Word | Meaning |
|---|---|
| **Profile** | a browser's saved state: cookies, sign-ins, storage. In kelso it is a [connection](#a-profile-is-a-connection) of the connector `browser` |
| **Browser host** | a machine that runs `kelso-browserd`, keeps profiles and runs browsers |
| **Browser session** | one use of a profile by one agent or one person, from start to end. Not the same as a [work session](05-identity-and-tokens.md#work-sessions) |
| **Control** | who may act in the browser now: nobody, one agent or one person |
| **Lease** | the gateway's word that a browser may go on running, or a viewer go on watching, for a short time |
| **CDP** | Chrome DevTools Protocol, the language browser tools speak |

## What kelso guarantees, and what it doesn't

Everywhere else kelso decides about single operations: this message, this merge. In a browser it can't. The agent sends
clicks, keys and scripts, and a click on "Delete" looks like any other click. **Whoever may open a profile may do
everything its signed-in accounts can do.** The rules, categories and previews of [07](07-policy-model.md) and
[30](30-agent-permissions.md) don't apply inside a browser, even for a service that is also connected the normal way.

These hold as long as the gateway and the browser host themselves aren't broken into ([Threats](#threats)):

| kelso guarantees | kelso doesn't guarantee |
|---|---|
| An agent opens a profile only if its access and the policy allow it, by default after a person approved it | that the agent does only what the approval request said it would |
| One in control at a time, and an earlier holder can't use what it was given | that a page forgets what an earlier holder [left in it](#a-person-takes-over) |
| After access ends, the browser is stopped: normally within moments, [at most two minutes later](#ending) if anything in between fails | that something already done is undone, or that a cookie the agent read stops working. For that, sign out everywhere at the service |
| The browser connects only to the names the profile allows | what answers behind a name, or that no data leaves through it |
| Every session, change of control and file sent through the [file transfer](#files) is in the audit log | a record of what a command meant, or of data moved [by script](#files) |

So kelso prefers a connector wherever one exists, and a browser is for the rest.

### Defaults that follow

- **Opening asks,** each time, unless the owner [switched that off](#switches) ([Opening](#opening)).
- **A profile reaches no host until somebody lists some** or allows every public site.
- **Opening a profile raises the agent's work session to taint `base`,** because it will read pages kelso never sees.
  With the [protection against steering](30-agent-permissions.md#protection-against-steering) on, later writes through
  connectors then ask. That setting is off by default, and this design doesn't change it.
  A rule against opening from a tainted work session keeps out agents that were tainted before. For a session
  that is open already, `base` no longer counts, or the rule would end what it has just let in; `high` still ends it.
- **One profile per purpose,** with accounts made for the agent and no more rights than the work needs.

## Parts

```mermaid
flowchart LR
  A["Agent's browser tool"] -- "CDP, files (session token)" --> D
  P["Person's web browser"] -- "live view" --> D
  A -- "open, wait, close" --> GW["kelso-gateway"]
  P -- "approve, take over, end" --> GW
  D["kelso-browserd"] -- "dials out, mTLS: wanted state, leases, events" --> GW
  D --> C["Browser container, one per running profile"]
  C -- "only way out" --> E["Egress proxy"]
  E --> W["Allowed hosts"]
```

- The **gateway** decides: who may open what, approvals, turns, control, leases, audit log. It never sees pages,
  commands, files or the picture, so its rule never to open a connection to a service
  ([02](02-architecture.md#design-rules-that-hold-everywhere)) holds.
- **`kelso-browserd`** carries it out: it starts browsers, relays CDP, serves the live view and files, and keeps the
  journal. It decides nothing about people or agents. It is a module and a process of its own. It isn't part of the
  broker, which runs no foreign code and listens on no port ([06](06-broker-protocol-and-grants.md#invariants)), and
  the two should not share a machine.

Unlike a broker, a browser host **listens on the network**, because agents and people connect to it directly. It
serves TLS only (plain HTTP on loopback), and the setup page recommends a private network such as a VPN.

### A profile is a connection

That way what a connection has applies unchanged: which agents see it, personal or shared, the owner's approval, audit
filters. Three things differ:

- A connection names either a broker group or a browser host, exactly one of them. Today every connection has a broker
  group, so this needs a migration, and everything that picks a broker must refuse a profile.
- It has no operations in the catalog, so an ordinary call or raw request on it finds nothing. No grant is signed and
  no credential is stored.
- Making and removing one doesn't go through a broker, so both need steps of their own.

### Opening

Opening is `kelso.browser.open@1`, an **operation the gateway runs itself**, like the release of a withheld value
([08](08-approvals.md#withheld-content-release-and-detokenisation)). It names the profile, a purpose, a start page and
a length. It goes through the same policy, approval, check before running, and audit log as any held call. What runs
after the approval is one database transaction in the gateway that puts the session in the profile's queue and raises
the taint. The browser host learns of it afterwards. So there is no new way to run an operation.

The session exists from the request on, as `asked`: its approval names it, and what runs is only what was approved. It
isn't in the queue, and it ends when its approval is denied, expires, is cancelled or fails. At most 20 sessions wait for
one profile, and at most 5 of them are one person's, with all their agents together.

It needs a work session. The browser shows the agent pages that kelso never sees, and the work session is where that taint
is kept, so a token without one is refused.

The start page may hold what only the agent and the approver should see. It can't have a user name or password, and it
gets into no log, audit entry or error; the audit log has its origin.

It is marked `explicit` and falls in `high_risk`: a category's allow never opens a profile
([30](30-agent-permissions.md)), and a person decides, never a reviewer agent. The request repeats the sentence in
bold above.

Where a workspace allows high-risk actions in general, an explicit one without a rule of its own is refused. So making a
profile writes "ask" for this action on this profile. It writes nothing where high-risk actions are denied, for the
workspace or for this profile, or where something is written about this action already: opening then stays denied until
somebody changes that on purpose.

**Without asking** only if somebody allows it on purpose: for every agent, with the [switch](#switches) of the profile or
with "Full access", or for one agent on one profile. The last is written with the general rules, not with a new kind: this
action is allowed on this profile, and a rule asks for every agent but the one. The page for it writes both together, and a
test has to show that every other agent still asks.

Reading the state of a session, fetching a token for it and closing it are plain requests of the one that opened it.
"The one" is its token family and work session, not only its agent: two tokens of one agent can have different limits.
When an app's work session [goes on](05-identity-and-tokens.md#an-apps-session-goes-on) in another one, the app's browser
session ends: like every approval, its own belongs to the work session it was asked for in.

## A session from start to end

```mermaid
stateDiagram-v2
  [*] --> waiting: approved
  waiting --> ready: its turn
  ready --> active: the agent connects
  active --> person: a person takes over
  person --> active: hands back
  waiting --> ending
  ready --> ending
  active --> ending
  person --> ending
  ending --> ended: the browser is gone
```

1. The approved session **waits** for its turn, first come first served, for at most an hour. When its turn comes the
   gateway checks access and policy again.
2. **Ready** lasts 10 minutes. The agent fetches an address and a token. An unused session lapses.
3. **Active** starts, and the agent's time starts, when the agent connects. If its connection drops it may connect
   again until the time is up. A second connection closes the first.
4. The session **ends** when the agent closes it, its time or the longest session (4 hours) is over, nobody has used it
   for 10 minutes, a person ends it, or access ends. Both limits can be [changed or switched off](#switches).

Every end is the same: the browser is stopped, whatever the reason. The next session starts a new one.

### A person takes over

The profile's owner, and for a shared profile the workspace's owners and admins, may watch and take over. Somebody else
can take over from a person only if they are one of them. A person opens a profile the same way without an agent.

1. The gateway gives control to that person's viewer. The host cuts the agent's CDP connection and file transfers,
   drops what it had not passed on yet, and forgets the agent's token.
2. The person can type once the host has done that. Every other viewer stays a viewer.
3. On handing back, the same happens to the person, and the clipboard is emptied. The agent fetches a **new** token.

**The agent's time stands still while a person has control.** This is a setting, on by default. The longest session
goes on counting.

**Taking over isn't safe for typing a password.** The agent is cut off, but a script it started in the page, a service
worker or the page itself goes on and can read what is typed. The page for taking over says so. To sign in, use
**New sign-in**: it ends the session, deletes the profile's data and starts an empty browser with only that person in
control. That is also how a profile starts.

## Ending

Access ends through many doors: a revoked token family, a member who leaves, a removed profile, a changed policy, a
role taken away. Two mechanisms cover them:

- **At once:** revoking a token family, pausing or removing the profile or the host, and a person pressing End mark the
  session `ending` in their own transaction. The gateway then tells the host.
- **At the next renewal,** at most 30 seconds later: everything. Each renewal checks the whole chain of access, the
  profile, the limits and the policy again, under a lock on the profile, so that a revocation that came first is
  always seen. If the gateway can't tell, for example because its database is away, it gives no answer and the lease
  that is left runs on. A policy that now says deny ends the session. One that now says ask doesn't, because it is
  about opening.

From that moment the gateway refuses everything for this session. **The browser itself is cut off when the host
confirms it,** and until then every page shows "ending", not "ended". If the message is lost, or the host, the
gateway or the network fails, the lease runs out: at most 2 minutes after the last renewal the browser is gone without
anybody's help.

### Leases

A lease is the answer to a renewal: "go on for 2 minutes". It is a duration, so the clocks needn't agree. The host
counts from the moment it **asked**, on a clock that also runs while the machine sleeps, so that a late answer never
makes it longer. It asks every 30 seconds. There is no first lease without asking: a browser gets no way out before
the first answer. If none comes within 2 minutes, the session ends and the gateway hears that it didn't start. The host
keeps a question for at most 2 minutes, because after that no answer could give any time, so at most four per browser.

**The lease doesn't depend on `kelso-browserd` staying alive.** The deadline is handed to two processes that run without
it:

- the egress proxy, in a container of its own, cuts every connection and exits. Nothing in the browser container can
  reach or delay it;
- the first process in the browser container, under another user than the browser, exits and takes the container with
  it.

Neither container is ever restarted by itself. `kelso-browserd` can only move the deadline by passing on an answer of
the gateway, as a point in time on the machine's clock since boot, which containers share. So an answer that comes late,
twice or in the wrong order gives no more time than the gateway did, one that is longer than 2 minutes or no valid duration ends the
lease, and nothing revives a lease that is over. The answers go to the process's standard input, which nothing in the
browser container can reach. When that input ends, the lease does too. When it starts, it stops every browser it finds before it reports to the gateway, and doesn't continue any
session: after a restart of the host, agents open anew.

The gateway stores until when the last lease can run **before** it answers. It gives the profile to the next session
only once the host has confirmed that the browser is gone, or that time has passed, also after its own restart.

A lease isn't a signed document, because nobody but this host ever checks it, over a connection that already proves
who speaks.

### Viewers

Everybody who watches is a **viewer** with access and a lease of their own, checked like a session's: the person's
sign-in, their membership and role, and the profile. So a viewer can be ended alone, and an admin who loses the role
stops seeing the picture although the agent goes on. Ending a viewer closes the picture, sound and input channels, not
only the page around them. Taking over is given to one viewer, never to a link or a room.

What outlives all this is in the profile on disk: a service worker, or a setting the agent changed in an account. After
misuse, use New sign-in and sign out everywhere at the service.

## Between the gateway and the browser host

The contract is one protobuf service of its own, `kelso.browserhost.v1` (`api/proto/kelso/browserhost/v1/link.proto`,
a draft that may still change in any way), over the transport the broker tunnel uses
([06](06-broker-protocol-and-grants.md#transport)): the host dials out, HTTP/2, mutual TLS. It isn't added to the
broker's service. Browser hosts get **their own certificate authority and id prefix** (`brh_`). Each side refuses the
other kind, and tests try both ways.

### Wanted state

The gateway doesn't send commands like "take over" or "hand back", because a late or repeated one would act on the wrong
session. It sends the **wanted state** of a profile, with a number that only ever rises:

> profile, number, session, who has control (nobody, this agent session, this viewer), limits, allowed hosts

The host brings the profile there and answers with the number it has reached.

- **The number goes up with every change of what is wanted.** The gateway keeps it with the profile, the host too, both
  together with the content.
- The host ignores a lower number and answers the same number again with the same result. So a delayed answer or
  retry can't bring back an earlier holder or an ended session.
- The same number with another content is refused. The host stops the profile's browser at once, and the gateway ends the
  session. It must not happen, except after a restore from a backup.
- **Everything given out belongs to one number:** the agent's token, CDP connection and file transfers. When the
  number rises, they end. Nothing is carried over a hand-over. An answer to a renewal counts only for the number it was
  asked for. The deadline already set stays until the first answer for the new number, so that a hand-over doesn't cut
  the page's connections.
- **A session's browser starts once, ever.** The host remembers on disk every session it has started one for, not only
  the last one, and refuses to start another for any of them. Otherwise a hand-over that was on its way during a crash
  would start the session anew, or a gateway restored from a backup one that ended since. The gateway ends a
  session that had a browser when the host's `Hello` no longer names it. If the host is at the number that asks for the
  browser and names none, that counts as well: it lost the browser before it could say that it ran, and the same `Want`
  would only repeat the old answer.
- If the session changes, the host stops the old browser and confirms that before it starts the new one.
- If the allowed hosts change, a running browser can't take them. The host ends it and answers with a failure, and the agent
  opens anew.
- The host answers with a failure only after the browser before is certainly gone, too: the gateway then gives the profile to
  the next session.
- What to send is the gateway's row for the profile. It is sent until confirmed, and again every time the host connects,
  so a lost message costs time and nothing else. That the host names the same number proves nothing about the content.
- **A gateway restored from a backup** has forgotten numbers, sessions and leases. If the host's number is higher than its
  own, it ends the profile's session and those that wait for it, because their approvals may be used up, and goes on above
  the host's number. If both have the same number for different things, the host refuses as above. In both cases the
  gateway counts on a lease of 2 minutes that it doesn't remember. Agents open anew.

| Direction | Message | Content |
|---|---|---|
| host → gateway | `Hello` | version, free slots, profiles with the numbers reached |
| gateway → host | `Want` | the wanted state of one profile |
| host → gateway | `Reached` | profile, number, or why not |
| host → gateway | `Renew` | profile and number, or viewer → a duration, or refused |
| gateway → host | `Token` | profile and number → a secret the **host** makes |
| gateway → host | `View`, `EndView` | viewer → a link the host makes |
| host → gateway | `Events` | file sent or received, agent connected or disconnected |

- Requests carry a rising number on each connection, and the host ignores a repeated one. Otherwise it would replace the
  token the agent was just given.
- Every answer names the request it belongs to. The gateway refuses an answer it didn't ask for, and an answer or event
  that names another host's profile or another profile's session.
- A new connection of a host replaces the older one, and answers from the older one no longer count.
- Each connection of a host gets a number in the database, higher than the one before. A gateway checks it in the
  transaction in which it acts on what the host says, so an older connection counts for nothing, also when the newer one is
  to another gateway on the same database.
- After every `Hello` the host sends its events that wait, also if there are none, and the gateway answers with the number of
  the last one it has. Before that a process of the host starts nothing ([What the host remembers](#what-the-host-remembers)).
- A network can drop a connection without a word. The host's client sends pings every 15 seconds, as the broker's does, and
  the host ends a connection on which no question about a lease got an answer for 90 seconds.
- After a write to its disk that failed, the host can change nothing until its process starts anew, so `kelso-browserd` ends
  then. Its browsers end with it or with their leases.
- A connection belongs to one run of `kelso-browserd`. Its `Hello` says what that run has, so the connection never outlives
  it, and whatever loses the host's state ends the connection.
- An event is on the host's disk before the host reports success to the agent. It is sent until the gateway confirms
  it. The gateway stores it together with its audit entry and drops duplicates. A gap in the numbers is accepted and
  noted in the entry: a gateway restored from a backup has confirmed events that it no longer has. It has lost the sessions
  opened since the backup too. The host repeats an event until it is confirmed, with every later one behind it, so an
  event about a session or profile that doesn't exist, or of a kind only a newer host knows, is stored with a note and
  changes nothing else. The note has every reason, and the number of an unknown kind. Nobody knows any more whether a lost
  profile was personal, so its entry has only the ids, the kind, the time and the number of the event. An id that exists
  and isn't a profile of this host, for example a connection of a broker, is refused.
- The host has limits of its own that the gateway can't raise: private addresses, sessions at once, memory, file size.

### What the host remembers

On its disk the host has the wanted state of every profile with its number and how it went, every session it has started a
browser for, and the events that the gateway hasn't confirmed. It is one bbolt file, as the broker's is, with the version
of its format in it. A new number, its content and the session that starts with it are one transaction, which is on the
disk before the browser starts. If that fails, nothing starts, and nothing changes any more until the host is started
again: only then it is certain what the disk has.

- **Only enrolment makes this memory.** A host that finds it missing, or anything in it missing or damaged, doesn't know
  which sessions have run. It starts nothing, says so, and never begins an empty memory by itself. The way out is a new
  enrolment with an empty folder. A sum over all records shows the damage, because bbolt has none for them. bbolt also goes
  back to the state before the last change when the page with the newest header is damaged; the host refuses such a file.
- **An old copy looks whole, and only the gateway can tell.** So after every start of the host nothing starts and no event is
  made until the gateway has said, to this process, up to which number it has the host's events. What is there can be read,
  and everything can be stopped. A host without its gateway starts nothing anyway.
  - **The gateway has more than this copy has ever made:** it is an old copy. The host writes that down first and then
    starts nothing more, also after a restart. If the disk refuses that too, the next process asks the gateway again.
  - **The gateway has fewer,** because it was itself restored from a backup: the host isn't behind. It goes on, still knows
    every session it has started, sends the events that wait and numbers on from its own last one. What the gateway had
    confirmed and lost since doesn't come back.
  - Don't restore the file from a backup. A copy that lacks sessions but no event isn't noticed yet; the gateway could, because
    the host's numbers are behind its own.
- **It has limits, and at a limit something new is refused and nothing old is deleted:** 1,000 profiles, 500,000 sessions,
  which are never forgotten, and 10,000 events; 64 KiB for a wanted state and 2 KiB for an event. What would make another
  event doesn't happen then, for example a file transfer. A browser that runs can always be stopped.
- **Which addresses it keeps:** the start address that a person approved is part of the wanted state and is kept whole, with
  its path and query. Of the page where a file moved only scheme, host and port are kept.
- **What is deleted can stay in the file.** bbolt frees a page without clearing it, so earlier wanted states and events can be
  there until the page is used again. Only the rights of the file protect them, as everything else in it.
- **One process has the memory open,** on a local disk, as with the [journal](#the-journal). The folder and the file belong
  to its user, are closed to everybody else and are no links; otherwise the host doesn't start.

### Enrolment

As for a broker ([06](06-broker-protocol-and-grants.md#registration)): an owner or admin makes a join token (one use,
10 minutes), the host registers with it and pins the gateway's identity, both sides show the same short code, and a
person confirms it with a step-up. They confirm the **address** agents and people will be sent to as well. The host
can't change it later on its own. The certificate lasts 24 hours and renews itself. A host belongs to one workspace.

### Testing both sides apart

One list of cases (`conformance/browserhost`), played by a fake host against the real gateway service and by a fake
gateway against the real `kelso-browserd`, over a link that holds messages back, repeats them, breaks and adds forged
ones: lost and repeated answers, a restart on either side, two opens at once, a hand-over that crosses an end, a
refused renewal, a second connection with the same certificate. Two fakes that agree prove nothing, so the contract
stays a draft until both the real gateway and the real `kelso-browserd` have passed every case. The gateway passes all but
those about viewers, which it doesn't have yet. So does the core of `kelso-browserd` (`browser/internal/host`), which has no
viewers and no program around it yet either.

## The browser host

### Session tokens

The host makes the token and stores only its hash. CDP tools can't prove possession of a key (DPoP), so this is a
**bearer token: whoever has it is the agent, for CDP and files, until control changes**. It opens nothing at the
gateway. Fetching a new one replaces the old one. It goes in the `Authorization` header. Tools that take only an address
may carry it in the query, and the host keeps it out of its logs. A request with a foreign `Origin` is refused.

### The CDP relay

One agent connection is one browser connection, so ids and events of others never mix. The debugging port is never
published. The relay parses each message, writes it anew from what it parsed, limits its size and refuses commands
that reach beyond the page: other debugging targets, port binding, a proxy of its own, a list of all cookies, crashing
or closing the browser, file paths outside the [transfer folder](#files), and addresses such as `file:`, `chrome:` and
`devtools:`. The browser's own policy blocks those pages too. The download folder is always the transfer folder,
whatever a tool asks for. Once control has changed, the relay passes nothing on any more, not even what it had already
read.

**This prevents accidents and easy ways out. It isn't a wall,** because scripts in the page can do most of the same.
The walls are the container and the egress proxy.

### The container

One container per running profile: no capability it doesn't need, no privilege gain, limits for memory, processes and CPU,
a root file system it can't write to, no published port, no container socket. Of the host it has only its profile, a
volume that no other container gets, the folder with the sockets below, and its transfer folder. The egress proxy runs in
a container of its own with the same limits, but smaller ones.

**Chromium's own sandbox** keeps a page that breaks into Chromium away from the rest of the browser: from its cookies, the
other tabs and the network. It is made of user namespaces, which Docker's default seccomp profile refuses. So kelso ships
a profile of its own for the browser's container, and only for that one, not for the egress proxy's:

- It is the default profile of Docker 29.9.3, unchanged, and three rules more: new user, process and network namespaces, a
  check for the first of them, and `chroot`. Namespaces for mounts, joining a namespace, and everything else that the
  default refuses stay refused. `scripts/docker-seccomp.sh` compares the copy with the pinned version, so an update is a
  step somebody takes, and a test names the three rules.
- It replaces the default profile that an operator may have set for Docker (`seccomp-profile` in `daemon.json`) for the
  browser's container, even a stricter one.
- **What is gained:** a second wall. Without it, one hole in Chromium's page code is enough to hold every sign-in of the
  profile and to act within the container.
- **What is risked:** in a user namespace of its own, code in the container gets rights it doesn't have outside, for example
  over a network of its own. They reach nothing of the host, but they open parts of the kernel, such as its packet
  filter, that had many holes in the past. Whoever finds one is out of the container. But a page has to break out of
  Chromium's sandbox before it gets at them, and without the sandbox it would already hold the browser at that point.
- **What a host needs:** a kernel that lets ordinary users have user namespaces (`user.max_user_namespaces` above 0, and on
  older Debian `kernel.unprivileged_userns_clone=1`). Ubuntu since 23.10 restricts them through AppArmor for programs
  without a profile. A container under Docker's `docker-default` profile isn't one of those: it works on Ubuntu 24.04
  without a change to the host. Under a profile of the operator's own, that profile has to allow `userns`.

`kelso-browserd` starts Chromium once with its sandbox when it starts itself. If that fails but a start without the sandbox
works, it tries once more with it, because the first start after a boot may only have been slow. Where that doesn't work
either, it writes what Chromium said to its log and goes on without the sandbox, under Docker's default profile, and says
so: the container is the only wall left then. A host can require the sandbox, and then starts no browser without it.

A browser that is stopped loses its way out first and then gets up to five seconds to write its profile, because Chromium
keeps new cookies in memory for up to half a minute. One that ends with its lease doesn't: a sign-in of the last half
minute may be lost.

The network it shares with the egress proxy gives the machine itself no address. Docker's "internal" networks alone
don't do that: they have no route out, but a browser in one still reaches the machine. So `kelso-browserd` doesn't reach
the browser over the network either, but over sockets in a directory it shares with the first process of the container.
That process passes them on to CDP and to the live view, and the browser's user can't open the directory.

`kelso-browserd` itself needs the Docker or Podman socket, which with Docker means root on that machine. So a browser
host is a machine for that purpose.

The image is built by kelso, from Debian's Chromium and Neko's server, at least weekly in CI, so that a broken update
shows. It isn't published before the first release of kelso; until then the host builds it itself. The host reports the
browser's age and warns after 30 days.

### The way out

The container's network has no route out and no name resolution. The only way is the egress proxy, on one port, which
knows the profile's allowed hosts:

- A name allows ports 80 and 443. Another port has to be written out. `*.example.com` allows subdomains, not the name
  itself.
- The proxy resolves the name, checks **every** address with `pkg/netguard` and connects to the address it checked.
- Private addresses are refused. Only the browser host's own configuration can allow one, by name; the gateway can't.
  Link-local and cloud metadata addresses, the networks of the browser host's containers and the addresses
  `kelso-browserd` gives as the host's own are always refused.
- It speaks SOCKS5, which names a host and a port for every kind of connection, so the proxy has no HTTP to interpret.
- Before every piece of data it passes on, it asks the clock whether the lease still runs. What it hasn't sent when the
  lease ends is thrown away.
- WebRTC in the page can't go around the proxy, because there is no route.

**The proxy decides where a connection goes, not what is said over it.** It doesn't open TLS. Behind an address shared
by many sites, such as a large CDN, a browser that was broken into can ask for another site than the one allowed.

### The live view

The picture comes from [Neko](https://github.com/m1k1o/neko) over WebRTC. `kelso-browserd` stands in front of it:

- The kelso page opens a link that works once, within a minute, and becomes a cookie for one viewer. The secret is in
  the fragment, so it doesn't reach logs or a `Referer`. A link proves that somebody got it, not who they are: if it was
  stolen, the thief sees the picture, the person's own page says that the link was used, and they can end that viewer.
- Every profile's view has an origin of its own, with a strict content security policy.
- **Who may type is decided by `kelso-browserd`,** not by Neko alone.
- **`kelso-browserd` closes the connection of an ended viewer itself,** and refuses it from then on. Neko 3.2 closes it
  only for a viewer who is already watching: one who is ended while still connecting gets picture and sound afterwards.
  The connection's first message names it (the ICE user name), so it can be told from those of other viewers. That is one
  more reason why the picture runs over TCP through `kelso-browserd`, and not over UDP past it.
- Neko gets no STUN server. With none in its settings it takes a public one and names it to the viewers too, so the
  image sets an entry that leads nowhere.
- Neko's chat, file transfer and own accounts are off or unreachable.

A viewer sees everything on the screen. Watching is therefore a permission, not a convenience.

### Files

Uploads and downloads work from the start, through one folder per session. It is in the memory of the browser's
container, so it ends with the session, also when the host crashes, and `kelso-browserd` never writes a file to the
disk. A small server in the container hands its files to `kelso-browserd`, which so never opens a path that somebody in
the container could change. The server is believed nothing: `kelso-browserd` counts, limits and hashes what passes
through it.

- **Upload:** the agent sends the file to the host with its token and then names it in the page's file dialog.
- **Download:** the browser saves into the folder, and the agent fetches the file from the host.
- **The size limit** is a setting of the workspace, per file: 100 MB by default. A transfer over it stops. The folder
  itself holds 512 MB, on top of the browser's memory, so that is also the largest limit that makes sense. The agent can
  delete files to make room.
- **Record:** direction, size, SHA-256, the page's origin and the session, in the journal and in the audit log. Not
  the name, which can be content.
- **Two lines in the journal for each file,** as for a call to a service. The first says that a transfer starts. It is on
  the disk before the container hears of an upload, and before the agent gets a byte of a download; if it can't be
  written, nothing is moved. So the journal knows of a file before anything untrusted can read it. The second has size,
  SHA-256 and the outcome:
  - `complete`: the server in the container said that it has the whole file, or the whole download was passed on to the
    agent's connection. Whether the agent kept it, the host can't know.
  - `refused`: the server didn't take the upload, for example because the folder is full. That can be after all of it was
    sent.
  - `broken_off`: only a part was moved, or nothing.
  - `unknown`: an upload was sent whole, but the answer was lost. A download has no answer to wait for: the host itself
    sees whether all of it came.

  A first line without a second, for example after a crash, counts as `unknown` and is shown so, never as complete.
- **A page sees only whole uploads, and one that ends before it is published leaves nothing.** After that a whole file
  can stay in the folder although the agent isn't told of success: when the server's answer is lost, or when the second
  line can't be written. All this holds for ordinary pages and an honest server. **It doesn't hold for a container that
  was taken over:** whoever did that reads what is sent as it arrives, can keep it in the profile or send it to an
  allowed host, and can answer what they like. The size and SHA-256 are the host's own count even then.
- **What the page may be handed:** only a file directly in the folder, by its full path. The check looks at the path alone.
  Only somebody who has broken into the container could put a link there, and they can read everything in it already.

**Not every byte goes this way.** A script can put bytes into a page's upload field or read a download into memory.
**Playwright does this for every upload when it is connected from another machine:** it reads the file where the agent
runs and hands the content to the page by script. The journal then shows that a script ran, not that a file moved. One
command may have 16 MiB, about 12 MB of file, but that isn't a limit for the file: a script can send it in pieces. The
page where people read the journal says so.

kelso doesn't check files for malware or hidden instructions. A downloaded file is as untrusted as a page.

### The journal

The journal on the host has two lines per [file](#files) and one per command: time, session, method and the **origin**
of the page. No path, because paths carry names and codes. Never typed text, scripts, page content or pictures. The
agent chooses the method, session and origin, so each must have a certain form and has an upper length, but within those
the journal holds what the agent wrote. A command is written **before** it is sent, and when the journal can't be
written, nothing is sent.

It is written by the host, about itself: it helps to understand what happened, and somebody who controls the host can
change it. Session events and files are also in the gateway's [audit log](12-audit-log.md).

The journal is kept as long as the workspace's audit log, 400 days by default
([12](12-audit-log.md#retention-pruning-and-erasure)). The host deletes older lines itself. A session that writes more than its share (64 MB, about 400,000 commands) ends.
The whole journal holds 8 GB, and a session starts only if its share still fits in, next to the shares of those that run. A
session that has ended counts what it wrote, but at least 4 KB, so that empty files don't come together without end. A full
journal never makes room by deleting early: otherwise an agent could flush out its own traces. The price is that many busy
sessions can fill the journal, and then nobody starts one on this host until lines are old enough.

**The 400 days rest on the host's clock**, which must be synchronised like a gateway's
([16](16-operations.md#background-work)). With a wrong clock, lines can go too early. A guard helps with the worst case
and replaces no right clock: the journal remembers the last time it saw, and when the clock is more than 30 days from
it, the host deletes nothing until its operator has confirmed the clock; sessions go on starting. That also happens
after a host was off for so long. The guard sees only a single jump of more than 30 days. Smaller ones aren't noticed,
and several in a row can add up to any length. A session that starts while the clock is behind counts from the last time
seen.

Only one process has the journal open. A second one is refused, because each would count only its own sessions and could
delete a file the other one still writes. That rests on a lock of the operating system, which holds on a local disk. **A
journal on a network disk isn't supported** (NFS, SMB and the like): the lock may not hold there, and the host doesn't
notice.

A line is with the operating system before its command is sent, so it outlives a crash of `kelso-browserd`. When the
machine itself crashes, the lines of the last seconds can be lost, except the first line of a file, which is on the disk
before the file is moved. A disk that doesn't answer within two seconds counts as one that can't be written: the session
ends, because whoever takes control waits for the line that is being written. The same holds for making and deleting
files, and no session waits for the disk operation of another. As long as the outcome of one is unknown, its room stays
taken and no session starts.

### Profile data on disk

**kelso doesn't encrypt profiles in the first version, and the setup page says so.** Whoever can read the disk, a backup
or the container socket has every sign-in in every profile. Files belong to one user, mode 0700, and the setup page
recommends disk encryption and leaving profiles out of backups. With containers, a profile is a volume of Docker, so
`kelso-browserd` needs no right over the files of the browser's user. Deleting a profile deletes its volume; it doesn't
sign out at the services.

## Browser machines and cloud providers

One interface, `Backend`, has both kinds behind it: start a browser for a profile with a deadline, move the deadline,
reach its CDP, show its picture, let one viewer type, stop it and confirm that it is gone, delete the profile. The first
version has one backend, containers on Linux, and the tests that every backend must pass.

`kelso-browserd` stays in front of a provider too, so that tokens, relay, journal and leases are the same. A provider
holds the sign-ins, and it is only connected if it can keep the guarantees above: limit the hosts, stop at a deadline
without being asked, and confirm it. One that can't needs a decision of its own.

## Settings

| Setting | Where | Default |
|---|---|---|
| Allowed hosts | profile | none |
| Agent's time stands still while a person has control | workspace | on |
| Largest file | workspace | 100 MB |
| Private hosts, sessions at once, memory | configuration on the browser host | none, 2, 2 GB |
| Chromium's own sandbox is required | configuration on the browser host | no |

Everything else is a constant. An agent that names no length gets 30 minutes.

### Switches

> **Proposed, not built.** Today opening asks for every agent without a rule of its own, and the 4 hours, the 10 minutes and
> the list of sites are fixed.

A limit that protects only the owner from themselves can be switched off. These four do:

| Limit | Default | The owner can choose | What is lost |
|---|---|---|---|
| Opening asks | as the workspace: under "Full access" it doesn't ask, otherwise it does | ask, don't ask, never | an agent can do everything the signed-in accounts can, and nobody looks first |
| Longest session | 4 hours | another time, or none | a forgotten session runs on, and others wait for the profile longer |
| Time without use | 10 minutes | another time, or none | the same |
| Sites | only those listed | every public site | a page can send what it sees to any site |

- **Who and where:** on the profile's page, under its permissions, or with `kelso browser` on the command line. For a
  personal profile only its owner, for a shared one the workspace's owners and admins. Loosening needs a touch, tightening
  doesn't ([30](30-agent-permissions.md#rules)). An agent can prepare such a change and never make it.
- **"Full access" includes browsers.** Whoever chose it said that agents may do anything the connected accounts can, and a
  browser is that. So its explanation names browsers. It is the one shortcut that reaches this action; a permission set to
  "Allowed" by hand still doesn't. The profile's own choice comes first, and so does a rule that says "ask" or "deny". Who
  has "Full access" already when this is built is told once and keeps being asked until they confirm it.
- **"None" is still not without an end:** the agent can close the session, a person can end it, and access that ends still
  ends it within two minutes.
- **When it counts:** a shorter time at the next renewal, at most 30 seconds later. A site that is taken away ends a running
  browser, because it can't take another list. A new site counts for the next session.
- **The gateway keeps and enforces the first three.** The host has no limit of its own for them: it only says how long nobody
  has used the browser. The sites go to the host with the wanted state, and "every public site" is one more entry there, for
  ports 80 and 443.

**These have no switch,** because they protect others or the system:

| Limit | Protects |
|---|---|
| Two-minute lease, one in control at a time, a second viewer never types | whoever has the profile next, and that an end is an end |
| Private and metadata addresses | the network around the host. Only the host's operator can allow a private one, by name |
| At most 20 sessions wait for a profile, 5 for each person, an hour at most; 10 minutes until the agent connects | the others who wait |
| Sessions at once, memory, processes, size of the transfer folder | the machine. Its operator sets the first two |
| Opening counts as reading foreign text (taint `base`) | other connections. It does something only with the protection against steering on, which has its own switch |

## Threats

| Threat | What limits it | What remains |
|---|---|---|
| A page tells the agent what to do | allowed hosts, approval to open, accounts with few rights, a person watching, taint for later connector calls | the agent can do anything the signed-in accounts can. kelso doesn't screen pages |
| A page or agent waits for a person to type | the warning at take-over, New sign-in with an empty profile | whoever types a secret into a page in use may lose it |
| A stolen session token | one profile, until control changes; replaced by a new one | until then the thief is the agent, files included |
| A stolen view link | one use, a minute, one viewer who can be ended alone | the thief sees the picture until then |
| The agent copies cookies | allowed hosts limit where they can go | they may work elsewhere until the service ends them |
| A page or agent breaks out of the browser | Chromium's sandbox where the host allows it, the container, no route out, a deadline outside the container | a kernel hole reaches the host and all profiles on it. The user namespaces of Chromium's sandbox open more of the kernel |
| The browser as a way into the private network | egress proxy, `netguard`, no route, no names | hosts the operator allowed on the machine |
| `kelso-browserd` crashes or hangs | the deadline runs outside of it; nothing continues after a restart | up to 2 minutes of a browser nobody controls |
| A stolen host certificate **with its key** | own certificate authority; the address can't be changed; a second connection throws out the first and shows in the audit log | until the host is removed, the thief can confirm what isn't true and invent events. It gets no profile data and can't act as a broker or a user |
| A compromised gateway | host-side limits, no page content at the gateway | **it can open every profile on every host.** There is no ceiling as at the broker |
| A compromised browser host | no kelso tokens or broker credentials there | all profiles on it, what people type into it, and false records |
| A stolen disk or backup | disk encryption, if the operator uses it | all sign-ins |

## Not in the first version

Real accounts, other systems than Linux, a cloud provider, encryption of profiles by kelso, several agents in one
profile, sharing a profile between workspaces, [screening](10-content-pipeline.md) of pages, rules for single clicks,
recording the picture, a warning when an allowed host also has a connector, browsers for workspaces run by another
product.
