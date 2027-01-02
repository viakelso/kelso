# 38, annex. kelso's own browser worker

> **State:** proposed ([#279](https://github.com/viakelso/kelso/issues/279)). kelso's own worker is the first
> [provider](38-browser-sessions.md#providers-and-what-they-can-do). The draft contract `kelso.browserhost.v1` follows this
> text. The code in `browser/` and the cases in `conformance/browserhost` cover the control part (wanted state, leases,
> events), the container, the worker's own process in its container, and the agent's CDP as a stream on the worker's side.
> Pictures and input streams, worker setup, the agent socket, profile management, person sign-in and the live viewer
> exist. Setup opens the Website account flow after enrolment. A worker enrols itself (`kelso-browserd -enrol`),
> `kelso browser setup` sets it up and `kelso browser remove` takes it away. Images still build from a checkout;
> no worker image is published.

This annex describes a machine you run yourself with Docker and kelso's worker on it. What it says about leases, control,
streams, files and the journal holds for this provider only. Who may open a profile, the queue and the approval are the same
for every provider and are in [38](38-browser-sessions.md). Comments in the code that say "browser host" mean the worker,
and those that name a section of 38 mean this annex if the section is here.

## Parts

```mermaid
flowchart LR
  A["Agent's browser tool"] -- "CDP (session token)" --> GW["kelso-gateway"]
  P["Person's web browser"] -- "live view, approve, take over, end" --> GW
  A -- "open, wait, close" --> GW
  D["kelso-browserd, in a container"] -- "dials out, mTLS: wanted state, leases, events, streams" --> GW
  D --> C["Browser container, one per running profile"]
  C -- "only way out" --> E["Egress proxy"]
  E --> W["Allowed hosts"]
```

- The **gateway** decides: who may open what, approvals, turns, control, leases, audit log. It is the only way in for
  agents and people: it checks them and passes their CDP messages, the picture and their input as
  [streams](#streams) through the worker's connection. **It doesn't parse, store or log these bytes, but they pass through
  it.** That is new against the earlier text, and the [threats](#threats) say what follows. It still never opens a
  connection to a service ([02](02-architecture.md#design-rules-that-hold-everywhere)): the browser does, on the worker.
- **`kelso-browserd`** carries it out: it starts browsers, relays CDP, makes the picture, passes on a person's input, and
  keeps the journal. It decides nothing about people or agents. It is a module and a process of its own. It isn't part of
  the broker, which runs no foreign code and listens on no port
  ([06](06-broker-protocol-and-grants.md#invariants)), and the two should not share a machine.

**The worker listens on no network.** It dials out to the gateway like a broker, so a machine at home or behind a router
needs no open port, and no port of the worker or of a browser is published. A worker on the gateway's own machine connects
the same way.

### Where the worker runs

`kelso-browserd` runs **in a container**. **For now only on Linux:** `kelso browser setup` says first that it doesn't run on
a Mac yet, because Docker Desktop's socket, group, network and memory are not the machine's. On a Mac a container is
also the only way that can work later: the worker reaches each browser through Unix sockets, and macOS can't connect to
a socket made in a container, while two containers can. A container also means nothing to install outside Docker, and
Docker restarts the worker.

- **It gets the Docker socket, and with it everything that Docker can do.** On Linux with rootful Docker that is root on
  the machine. On Docker Desktop it is Docker's VM and what Docker Desktop shares with it. A service of a user in the
  `docker` group has the same power, so the container takes nothing away and adds nothing. Mounting the socket read-only
  changes nothing. The setup page says this in one sentence, and recommends a machine, or a Docker, for this purpose.
- **Only the worker gets the socket,** never a browser, an egress proxy or the gateway. Its container publishes no port, is
  not privileged, starts no Docker inside Docker, and mounts neither a home folder nor Docker's credentials. The browsers
  and proxies are containers beside it on the same Docker.
- **What lasts is on volumes.** The worker's certificate, its [memory](#what-the-host-remembers) and its
  [journal](#the-journal) are on a Docker volume of their own, which no browser mounts. A new worker container finds them
  there, stops every browser it finds and continues no session. A worker locks its volume before it touches Docker, so a
  second one with the same volume ends at once. Two workers on one Docker, a shared and a personal one or those of two
  people, need different names: one that starts stops every browser of its name. So setup refuses a name that a container
  of another state volume, or browsers without a state volume of setup's, carry. The state volume's name comes from the
  worker's name, so two workers that setup made can't share one; what setup finds in it (`gateway.json`) it compares with
  kelso, and a worker of another gateway, another workspace or another person it leaves alone. In a workspace a name is a
  worker's own until that worker is gone for good.
  The sockets of each session are in a folder of another
  volume, mounted into that session's browser by sub-path. Docker resolves a folder that is bound by its path on its own
  machine, not in the worker, so the worker doesn't bind folders by path.
- **The machine's own addresses** are refused to browsers. The worker's container that setup starts is on the machine's
  own network (`--network host`), so its network interfaces are the machine's, and a gateway on the machine is reached
  too; it also takes addresses from Docker's networks and from its configuration. A planned test checks that a browser
  can't reach the machine, also when private hosts are allowed.
- **A worker that only connects to somebody's existing Neko, and a cloud provider, need no Docker access.**

The program can also run outside a container, for development. That isn't a way of installing it.

## Setting up

`kelso browser setup`, run on the machine by a person of the workspace who is signed in: an owner or admin for a shared
worker, any member for a personal one ([Enrolment](#enrolment)):

- **checks** that Docker 28 or later answers, the architecture (amd64 or arm64), whether Chromium's own sandbox works, and
  that the free memory fits the number of browsers chosen: for each, its memory, the transfer folder and the egress proxy,
  and 1 GB for the machine;
- **asks** for a name and the number of browsers at once. The profile and its sites are chosen on the page, with all public
  sites as the default; setup asks neither question again in the terminal;
- **builds** the images on the machine, starts the worker's container with a restart policy, enrols it, and opens the
  Website accounts page to make the profile and sign in through its live view;
- **never** installs Docker, uses `sudo`, changes Docker's settings, adds anybody to a group, opens or publishes a port, or
  deletes a profile without asking.

**What exists of it.** `kelso browser setup` builds the images from a checkout of kelso (the one it runs in, or
`--source`), in a stage of `browser/image/Dockerfile`, so the machine needs Docker and no Go. A person without a checkout will
get the images that belong to the CLI's release, pinned by digest as the gateway's installation takes its own; until a
release has them, setup says that none is published yet. The name and the number of browsers have defaults from the
machine, asked for on a terminal; the memory of a browser and of the worker are flags (`--memory`, 2 GiB, and
`--worker-memory`, 256 MiB). Run again, it keeps what the worker's container has unless a flag says otherwise.
`--private-hosts` names hosts in the person's own network, which is a choice of whoever runs the worker and off by
default: a browser can then reach these devices and pages, and so can whoever drives it, an agent too, once a profile
names the host as well. The plan says so before the question. The names are exact, without a port or a pattern; the
worker's own machine and metadata addresses stay closed also when they are named, a later setup adds the hosts that it
names, and `--private-hosts ""` takes them all back. On a shared worker every member can name them in a profile, which
the plan says too. Before the plan and before any build it needs the top-level sign-in, since it looks the worker up
in kelso
(`GET /v1/admin/browser-hosts`): on a terminal it signs in there, without one it names `kelso login --admin`. The gateway gives that sign-in only to a key
that is one of the person's signed-in devices, so on a machine that isn't signed in, setup runs the ordinary device sign-in
first, with its ordinary rights, and says that two confirmations come. With `--no-browser` and on a terminal over SSH the
top-level sign-in takes the pasted code. It says first,
a line each, what it makes, how much memory that takes, that the worker gets Docker's socket, and, when it runs again, that
the open browsers end; and asks once. It builds with BuildKit's default builder into this Docker (`buildx`, which it checks
first) and never pulls an image by that name. It names each image and the time passed, on a terminal in one line that is
rewritten and elsewhere only at the start and the end of each image. A failed build is `image_build_failed` with the step and a
reason in setup's own words and the command that shows Docker's messages, which are never repeated: they can hold paths and
secrets. The step-up of the local token comes when the token is due, after the build,
with a new top-level sign-in if the first one ended meanwhile. It can't come before: it is bound to the worker's key, which
exists only once the worker's image does. When nobody confirms it in time, setup asks on a terminal whether to ask again,
with a new one each time; a denied one ends setup. It then enrols the worker, showing what the worker says, and
starts it, and waits at most three minutes for the gateway to report an accepted connection from this start, saying
whether Chromium's sandbox works. A process that runs without the gateway's acceptance is a failure, with its last messages
and recovery advice. `--enrol-again` enrols an owned active worker with its existing key, memory and profiles, after the
plan's confirmation and a passkey step-up; it can repair a refused certificate after a worker CA replacement. A worker
that Docker starts again and again is said at once. A gateway whose TLS certificate is from a CA that only the machine trusts takes `--ca-file`, which goes
into the worker's state; a certificate from a CA that the worker doesn't know ends the enrolment at once. If the start fails
after the token was made, the token is not withdrawn: it lasts ten minutes and only that worker's key can use it. A worker that
was withdrawn, or said not to come back, or whose key is lost on this machine, it enrols anew under its name after a yes, with
a new key: first it says in kelso that the old record doesn't come back. It reaches Docker only through its default socket,
which is the one the worker gets, and refuses another; so does remove. Stopped half-way, it stops what it runs as Ctrl-C
would, and the next run removes what its own short containers left only after confirmation. State volumes record the
gateway's public identity and address, workspace and user as labels. An unfinished setup in the same context resumes;
a different or unknown unfinished context is named in the plan. After confirmation and the builds, setup stops its
enrolment helper and waits for its exit, then reads the enrolment again before replacing unfinished state. A completed
foreign enrolment is refused, also when it completed during the question or builds; profiles stay. A worker known to be
paused is refused at once, with advice to resume it.
Completed enrolments of another gateway, workspace or person stay refused. Existing state and sockets volumes must bear
the chosen worker's label before they are reused, mounted or reset; their names alone give no authority. The profile and sites choices stay on the page; the command opens that page after gateway acceptance. Image selection
and preparation have one boundary in the CLI: source builds today, verified release digests in later work. No release
images are selected or fetched yet.

`kelso browser remove` stops the worker, which ends its browsers first, and removes its container. It keeps the profiles and
the worker's state volume, so that setup brings the same worker back, unless the person says yes to deleting them, with the
profiles named, or gives `--delete-profiles` (on a terminal it still asks, with no as the default). It deletes the profiles
first and the worker's key last, goes on after a volume that is in use and names it, and finds a worker by its volumes
too. Before deleting a volume, including disposable sockets when keeping profiles, it verifies the worker's ownership
label; an absent or different one stops removal and names `--name`. Its plan names the gateway and context recorded in
state labels, when present. Remove is local maintenance and does not check the gateway's signed-in person. In kelso the worker stays listed, and its name taken, until somebody withdraws it or says that it doesn't come back.

Updating builds new images and starts the worker anew, which stops every browser cleanly first. Before confirmation it
says that active browsers end; before stopping it waits for person sign-ins, including save confirmation, unless
`--interrupt-sign-in` explicitly overrides that wait. It looks again directly before stopping, uses the ordinary graceful
shutdown with time to save open profiles, and warns that a page opened during the update may need reopening. Profiles stay.

Setup treats an absent worker sign-in count as unknown: it leaves the worker running and names updating the gateway or
explicitly choosing `--interrupt-sign-in`. After Docker stop it checks the worker's exit status; an unclean or unknown
exit prints that some profiles may not have been saved and points to their profile pages. A clean process exit is not
proof of every profile's saved state.

Three words are kept apart in every text, each with one sentence about what stays:

- **Pause:** the worker is let in no more until it is resumed. Its certificate, its profiles and their sign-ins stay.
- **Withdraw:** the worker is taken out of kelso, and its certificate opens nothing any more. Its profiles stay as records,
  and their data on its machine, until somebody deletes them. It asks for a confirmation and nothing more; a shared worker
  that holds other people's personal profiles names them first.
- **Delete:** a profile's data is removed from the machine, only on request, with the profiles' names listed.

The Browser profiles page offers **Pause worker** to whoever may manage the worker, and **Resume** once it is paused. Its
confirmation says that every profile on the worker stops; the pause on a profile's own page says that it is only for that
profile and links to the worker's.

**Pause and withdraw go in an order:** nothing new starts, the browsers end, the worker confirms that, and only then it is
let in no more; a withdrawal also ends its certificate. Whoever doesn't want to wait does it at once. The page then says that what still runs ends with its
lease, and names the profiles that stay uncertain until the worker is back.

**Through the API** (`/v1/admin/browser-hosts`, a step-up for every change) there are the join token, the list and one
worker, the approval of the typed code, pause and resume, and withdraw. A pause or a withdrawal changes the record first,
which also raises the number of the worker's connection, so that nothing the connection says counts any more on any
gateway. A connection gets its number only from an active worker, in one statement, so one that was let in just before
the change gets none. Then every gateway process on the database is told to cut the connections numbered below the new
number, so that one after a resume stays, and the answer names the processes, seen alive, that didn't confirm within 5
seconds. Each process also looks every 5 seconds, each look for at most 3 seconds and again after 1 second when one
failed, whether the worker is still let in on that very connection. It ends a connection that no look begun in the last
30 seconds has confirmed, also while a look hangs or a frame doesn't get out; when its listener for the cuts is back, it
looks at once. So an outage of the database of up to 15 seconds ends no connection, whenever it begins, if the database
answers within 3 seconds once it is back: the last look that confirmed began at most 8 seconds before the outage, and
the first that can confirm after it begins within 4 seconds. An ended connection stops no browser, only the streams on
it: the worker connects again by itself. For now pause and withdraw are the way at once: the order that waits for the
browsers comes with the message in which the worker confirms that they ended.

**"This worker doesn't come back"** is a statement of whoever may manage the worker, with a step-up, and it is final: its
key is never accepted again, not even to come back. A shared worker that holds other people's personal profiles names them
first: the step-up of `POST /v1/admin/browser-hosts/{host}/give-up` shows each one with its owner, and it cuts the
connection like a withdrawal. The change finds that list again under the worker's lock and is refused when it differs,
to be confirmed again, or when it names anybody and the request carries no step-up of its own that showed it; a profile that is made meanwhile waits for that lock and then finds the worker gone. After it nothing can start in its profiles any more, so their records may be closed and deleted, and the deletion of
the workspace takes it as the word that their browsers are gone. The page says that their data may still be on that machine, and that signing out at the
services is the only sure way. It is how a profile gets free whose worker is lost with its disk or its key.

**`kelso browser` on the machine deletes a profile's data without the gateway,** also after a withdrawal, and also for
volumes of no worker it knows. When the gateway says that a worker's key is out for good, setup says so and makes a new
worker with a new key; the old profiles' data stays until somebody deletes it this way. Through the gateway, a profile is deleted without starting a browser; the contract doesn't
have that message yet.

A worker that hears that its workspace is gone says so in its log and in `kelso browser status`, with the command that
removes its data. It deletes nothing by itself.

**The end of a workspace.** In the final step of a workspace's deletion ([11](11-data-model-and-keys.md), Outside), and only there,
the gateway gives each of its workers the order to delete its profiles (`DeleteProfiles`). The gateway process that has
the worker's connection passes it on. The worker ends every browser, each after its moment to write its profile, and starts
none meanwhile. Then it deletes the data of every profile, also of one its memory doesn't know any more (with containers:
every volume with its label), what sessions left behind when their removal failed (containers, networks, folders), the
wanted states, the sessions it started and the events that wait, and the whole journal, also the lines of sessions that
ended long ago: it is kept as long as the audit log, and that log goes with the workspace. Nothing else deletes the journal
early, and disconnecting one profile leaves it as it is. The worker confirms (`ProfilesDeleted`) only when all of it is
gone; otherwise it names what is left, and does it all again at the next order. A browser that doesn't end within 2
minutes means no confirmation, and nothing is deleted. It answers the same way when it had nothing, or is asked again.
From the start of an order to its answer the worker writes nothing to its memory or its journal: a wanted state that
comes meanwhile, also one that the gateway says again after a new connection, is answered without a browser and without
being written down, and an event is refused, or the confirmation would leave a record behind. The worker takes them
again after the answer. The gateway process that has the connection gives one order at a time for a deletion: whoever
asks for it meanwhile gets the same answer, and the next one goes out only after that answer or the end of the
connection. Orders are carried out one after the other, and each belongs to its connection: one whose connection has
ended before its turn came isn't begun, one under way goes on to its end, since the deletion is final, and its answer
goes only to the connection that gave it, or to none. The answer names the request, the workspace and the number of
the deletion, and the gateway takes it only when all three are those it asked for, on the connection on which it
asked: request numbers are those of one gateway process, and another one may give the same. The next order gets its
own answer.
The gateway process that gave the order records the confirmation (`browser_hosts.profiles_deleted_at`) before it passes it on, so
one that comes after the deletion stopped waiting for it counts too, and a worker that has confirmed may be switched off. With it
ends what the gateway still held of browsers there, also of one of which nobody could tell. The deletion asks every worker with
profiles that is let in, in every round until it has confirmed, and waits 5 seconds each time.
What stays is one line in the worker's own log: the workspace, the number of the deletion, the time and how many profiles
went. No site, label, person or session. Lines the worker's log has from before name profiles and sessions by their ids,
and nothing more. A worker that was given up for good ("doesn't come back") gets no order, and the deletion doesn't wait
for it: the record says that the data may still be on that machine.

## A person takes over

The profile's owner, and for a shared profile the workspace's owners and admins, may watch and take over. Somebody else
can take over from a person only if they are one of them. A person opens a profile the same way without an agent.

1. The gateway gives control to that person's viewer, with a higher [number](#wanted-state). It cuts the agent's streams
   and forgets the agent's token. The worker closes every stream of the earlier number and drops what it had not passed on.
2. The person can type once the worker has reached the new number. Every other viewer stays a viewer. The viewers, the
   person included, get new streams for the new number and go on watching ([Streams](#streams)).
3. On handing back, the same happens to the person, and the clipboard is emptied. The worker answers only once Neko has
   taken control back, which lets go of the keys the person held down. If Neko doesn't, the person's account at Neko is
   removed; if that fails too, the browser ends. The agent fetches a **new** token. A key pressed right before handing
   back may be lost: closing the stream also drops what Neko hadn't read yet.

**The agent's time stands still while a person has control.** This is a setting, on by default. The longest session
goes on counting.

**Taking over isn't safe for typing a password.** The agent is cut off, but a script it started in the page, a service
worker or the page itself goes on and can read what is typed. The page for taking over says so. To sign in, use
**New sign-in**: it ends the session, deletes the profile's data and starts an empty browser with only that person in
control. That is also how a profile starts.

## Ending

**What a person sees:** a session is `ending` from the moment its access ended until the worker says that its browser is
gone. If the worker can't say so, for example because its machine sleeps, the profile is **uncertain**: nobody gets it
until the worker is back and has cleaned up. That can take long, and it is on purpose: two browsers that write to one
profile can damage it. A worker that is lost for good frees its profiles only by somebody's statement that it
[doesn't come back](#setting-up).

Access ends through many doors: a revoked token family, a member who leaves, a removed profile, a changed policy, a
role taken away. Three mechanisms cover them:

- **At once:** a person pressing End marks the session `ending` in their own transaction. The gateway closes the session's
  streams and tells the worker. Pausing or withdrawing the worker cuts its connection, with every stream.
- **Within 5 seconds, while an agent is connected:** everything. The gateway that has the stream asks for the same access as at
  a renewal each time it looks at the worker's connection, and needs no word of the worker for it.
- **At the next renewal,** at most a third of a lease later (40 seconds by default): everything. Each renewal checks the
  whole chain of access, the profile, the limits and the policy again, under a lock on the profile, so that a revocation
  that came first is always seen. If the gateway can't tell, for example because its database is away, it gives no
  answer and the lease that is left runs on. A policy that now says deny ends the session. One that now says ask
  doesn't, because it is about opening.

From that moment the gateway refuses everything for this session, and no stream of it is open. **The browser itself is
gone when the worker confirms it,** and until then every page shows "ending", not "ended". If the message is lost, or
the worker, the gateway or the network fails, the lease runs out, and the worker stops the browser by itself; in a trial
on Linux with a stand-in for `kelso-browserd` it was gone within the lease after the last renewal, also with the
stand-in frozen.

**A lease that ran out ends access. It is no proof that the browser is gone.** A machine that sleeps runs no code, a
Docker that restarts may leave containers behind, and a worker that was taken over can say what it likes. So the gateway
frees the profile only when the worker confirms that the old browser is gone: in a `Reached`, or in a `Hello` that names
the profile as `none`, also much later, when the worker is back and has cleaned up. Until then the profile is
**uncertain**, and every page says so. **No time frees it,** neither the lease nor any time added to it: the rules on
time in [38](38-browser-sessions.md#when-an-unclear-start-frees-the-profile) are for other providers.

The gateway ends the access of a lease that ran out also when nobody asks, by a job of its own. The gateway that gave the
lease knows when that is due. If it is lost together with the worker, another one on the same database notices after the
next audit entry, or within the hour. Nobody has access meanwhile: the worker's own lease has run out, and a late question
is refused.

A profile of this provider lives on one worker's disk, and a new browser for it always waits for that worker, which stops
the old one first. So releasing an uncertain profile gives nobody a browser while the worker is away, and the page doesn't
offer it: it says that nobody gets this profile until the worker is back. (At a provider where another browser really could
start, an authorised person can release it after a warning, as [38](38-browser-sessions.md#ending) says.) Whether the lease
is a sure maximum lifetime, so that the gateway could count on time alone, is open until a restart of Docker, a machine that
sleeps and a cold start have been tried.

### Leases

A lease is the answer to a renewal: "go on for 2 minutes". Two minutes is the default; the gateway's operator can choose
between 1 and 10 minutes, and the gateway names it in its answer to `Hello`. The worker refuses a longer answer. It is a
duration, so the clocks needn't agree. The worker counts from the moment it **asked**, on a clock that also runs while
the machine sleeps, so that a late answer never makes it longer. It asks after a third of the lease, or of the last
grant if that was shorter. There is no first lease without asking: a browser gets no way out before the first answer. If
none comes within one lease, the session ends and the gateway hears that it didn't start. The worker keeps a question
for one lease, because after that no answer could give any time, and asks at most once a second, also after a short
grant. So it keeps at most one question for each second of a lease. The present code
has the default fixed: 2 minutes, asked every 30 seconds.

**The lease doesn't depend on `kelso-browserd` staying alive.** The deadline is handed to two processes that run without
it:

- the egress proxy, in a container of its own, cuts every connection and exits. Nothing in the browser container can
  reach or delay it;
- the first process in the browser container, under another user than the browser, exits and takes the container with
  it.

Neither container is ever restarted by itself. `kelso-browserd` can only move the deadline by passing on an answer of
the gateway, as a point in time on the machine's clock since boot, which containers share. So an answer that comes late,
twice or in the wrong order gives no more time than the gateway did, one that is longer than the worker allows or no valid
duration ends the lease, and nothing revives a lease that is over. The answers go to the process's standard input, which nothing in the
browser container can reach. When that input ends, the lease does too. When it starts, it stops every browser it finds before it reports to the gateway, and doesn't continue any
session: after a restart of the worker, agents open anew.

The gateway stores until when the last lease can run **before** it answers, so that after its own restart it still knows
when access ended. It gives the profile to the next session only once the worker has confirmed that the browser is gone.

A lease isn't a signed document, because nobody but this worker ever checks it, over a connection that already proves
who speaks.

### Viewers

Everybody who watches is a **viewer** with access and a lease of their own, checked like a session's: the person's
sign-in, their membership and role, and the profile. So a viewer can be ended alone, and an admin who loses the role
stops seeing the picture although the agent goes on. Ending a viewer closes its [stream](#streams), and with it the picture
and the input. Taking over is given to one viewer, never to a link or a room.

What outlives all this is in the profile on disk: a service worker, or a setting the agent changed in an account. After
misuse, use New sign-in and sign out everywhere at the service.

## Between the gateway and the browser host

The contract is one protobuf service of its own, `kelso.browserhost.v1` (`api/proto/kelso/browserhost/v1/link.proto`,
a draft that may still change in any way), over the transport the broker tunnel uses
([06](06-broker-protocol-and-grants.md#transport)): the worker dials out, HTTP/2, mutual TLS. It isn't added to the
broker's service. Workers get their certificates from the workspace's **broker CA**, with an id prefix of their own
(`brh_`). **The wall between a worker and a broker is the records:** a key that isn't in them, or is there as something
else, is refused on every link, and tests try both ways ([Enrolment](#enrolment)).

### Wanted state

The gateway doesn't send commands like "take over" or "hand back", because a late or repeated one would act on the wrong
session. It sends the **wanted state** of a profile, with a number that only ever rises:

> profile, number, session, who has control (nobody, this agent session, this viewer), limits, allowed hosts

The worker brings the profile there and answers with the number it has reached.

`Want.deleted` is a terminal data-removal request at that number. The worker first confirms the old browser has stopped,
then calls its per-profile deletion backend and answers `Reached.data_deleted=true` only on success. A deletion failure
answers `FAILURE_DELETE` without that flag. Repeating the request retries safely; the saved wanted-state marker survives
restart and makes earlier running states obsolete. It does not erase the worker's event journal or the gateway's audit.
An ordinary stopped answer, or a worker that does not understand this state, never confirms data deletion. The gateway
keeps the profile's deletion marker and reserved labels and offers retry until confirmation.

- **The number goes up with every change of what is wanted.** The gateway keeps it with the profile, the worker too, both
  together with the content.
- The worker ignores a lower number and answers the same number again with the same result. So a delayed answer or
  retry can't bring back an earlier holder or an ended session.
- The same number with another content is refused. The worker stops the profile's browser at once, and the gateway ends the
  session. It must not happen, except after a restore from a backup.
- **Everything given out belongs to one number:** the agent's token and every [stream](#streams). When the
  number rises, they end. Nothing is carried over a hand-over. An answer to a renewal counts only for the number it was
  asked for. The deadline already set stays until the first answer for the new number, so that a hand-over doesn't cut
  the page's connections.
- **A session's browser starts once, ever.** The worker remembers on disk every session it has started one for, not only
  the last one, and refuses to start another for any of them. Otherwise a hand-over that was on its way during a crash
  would start the session anew, or a gateway restored from a backup one that ended since. The gateway ends the access of
  a session that had a browser when the worker's `Hello` no longer names it. If the worker is at the number that asks for
  the browser and names none, that counts as well: it lost the browser before it could say that it ran, and the same
  `Want` would only repeat the old answer. Neither says that the browser is gone: only `none` does ([Ending](#ending)).
- If the session changes, the worker stops the old browser and confirms that before it starts the new one.
- If the allowed hosts change, a running browser can't take them. The worker ends it and answers with a failure, and the agent
  opens anew.
- The worker answers with a failure only after the browser before is certainly gone, too: the gateway then gives the profile to
  the next session.
- What to send is the gateway's row for the profile. It is sent until confirmed, and again every time the worker connects,
  so a lost message costs time and nothing else. That the worker names the same number proves nothing about the content.
- **A gateway restored from a backup** has forgotten numbers, sessions and leases. If the worker's number is higher than its
  own, it ends the profile's session and those that wait for it, because their approvals may be used up, and goes on above
  the worker's number. If both have the same number for different things, the worker refuses as above. In both cases the
  profile is uncertain until the worker has confirmed that no browser of an older session runs. Agents open anew.

| Direction | Message | Content |
|---|---|---|
| worker → gateway | `Hello` | version, free slots, its [limits](#streams), and for each profile the number reached and `none`, `running` with its session, or `unsure` |
| gateway → worker | `Settings` | the answer to `Hello`: the lease and the gateway's limits |
| gateway → worker | `Want` | the wanted state of one profile |
| worker → gateway | `Reached` | profile, number, or why not |
| worker → gateway | `Renew` | profile and number, or viewer → a duration, or refused |
| gateway → worker | `Open` | a new stream: the link of this connection, its id, profile and number, CDP or VIEW, and the viewer for VIEW |
| worker → gateway | `Refused` | the stream id, and why the worker didn't open it |
| gateway → worker | `EndView` | viewer → its streams close, it never comes back |
| worker → gateway | `Events` | file sent or received |

The worker hands out no secret and no link, because nobody connects to it. `View` of the earlier draft is still in the
contract and goes with the person's way in.

**`none` means that Docker has said that no container of that profile is left.** The worker says `unsure` while it can't
tell, for example when Docker doesn't answer, and never says `none` from what it only remembers. A missing session never
means that a browser ended. Only `none`, and a `Reached` of the present number for `Stopped` or with a failure, free a
profile ([Ending](#ending)), and otherwise only the statement that the worker [doesn't come back](#setting-up).

- Requests carry a rising number on each connection, and the worker ignores a repeated one.
- Every answer names the request it belongs to. The gateway refuses an answer it didn't ask for, and an answer or event
  that names another worker's profile or another profile's session.
- A new connection of a worker replaces the older one, and answers from the older one no longer count.
- Each connection of a worker gets a number in the database, higher than the one before. A gateway checks it in the
  transaction in which it acts on what the worker says, so an older connection counts for nothing, also when the newer one is
  to another gateway on the same database.
- After every `Hello` the worker sends its events that wait, also if there are none, and the gateway answers with the number of
  the last one it has. Before that a process of the worker starts nothing ([What the host remembers](#what-the-host-remembers)).
- A network can drop a connection without a word. The worker's client sends pings every 15 seconds, as the broker's does,
  and the worker ends a connection on which no question about a lease got an answer for a whole lease.
- After a write to its disk that failed, the worker can change nothing until its process starts anew, so `kelso-browserd` ends
  then. Its browsers end with it or with their leases.
- A connection belongs to one run of `kelso-browserd`. Its `Hello` says what that run has, so the connection never outlives
  it, and whatever loses the worker's state ends the connection.
- An event is on the worker's disk before the worker reports success to the agent. It is sent until the gateway confirms
  it. The gateway stores it together with its audit entry and drops duplicates. A gap in the numbers is accepted and
  noted in the entry: a gateway restored from a backup has confirmed events that it no longer has. It has lost the sessions
  opened since the backup too. The worker repeats an event until it is confirmed, with every later one behind it, so an
  event about a session or profile that doesn't exist, or of a kind only a newer worker knows, is stored with a note and
  changes nothing else. The note has every reason, and the number of an unknown kind. Nobody knows any more whether a lost
  profile was personal, so its entry has only the ids, the kind, the time and the number of the event. An id that exists
  and isn't a profile of this worker, for example a connection of a broker, is refused.
- The worker has limits of its own that the gateway can't raise: private addresses, sessions at once, memory, file size,
  streams and viewers, the picture's rate.

### Streams

What an agent and a person do in the browser travels beside the wanted state, as **streams**. A stream is an RPC of its
own, `Carry`, that the worker opens when the gateway asks for one.

1. The gateway checks the agent's session token, or the person's sign-in and role, and sends `Open` on the control
   stream: the link, 16 random bytes that it makes for each `Connect`; a stream id that is new on it; the profile and
   its number; the kind; and the viewer for a picture.
2. The worker opens `Carry` with the link and the stream id as its first message, `Attach`, only if the profile is at
   that number and, for CDP, the agent has control. Otherwise it answers `Refused`. For a picture the `Open` registers
   the viewer for this profile and number, and the worker asks for the viewer's first [lease](#viewers); the stream
   comes only once that is granted, and no picture before it.
3. Both sides pass messages until one closes the stream with a reason: ended, number rose, viewer ended, access taken, limit,
   fault.

**A stream belongs to its `Connect`.** One `Attach` for each `Open`. The gateway refuses an `Attach` whose link isn't
that of the worker's present `Connect`, whose id it didn't open there, that came already, or that comes after the `Open`
was refused or given up: it gives up after 15 seconds. So it doesn't matter which connection of the worker carries the
stream.

**A viewer belongs to a profile and a session; a stream, and each question about the viewer's lease, to a number.** The
first `Open` of a viewer id registers it for the profile and the session at the `Open`'s number. A viewer that is
registered and alive gets a new stream with a later `Open`: after a higher `Want` of the same session was reached, as
when control moves, its lease goes on and the worker asks about it for the new number; its older stream closes. So a
person who watches keeps watching when they take over. A stream or an answer for an older number stays invalid. A viewer
id that was registered for another profile or session, or has ended, is refused: an ended viewer stays ended. The gateway
never uses a viewer id again, so that this holds also where the worker has forgotten the viewer: once its session's
browser is gone, and after a restart.

| Kind | Worker → gateway | Gateway → worker |
|---|---|---|
| CDP | the browser's messages | the agent's messages, at most 16 MiB each, which go through the [relay](#the-cdp-relay) |
| VIEW | JPEG pictures with their size and a counter | keys, pointer and wheel; the rate the person's connection takes |

Messages are cut into pieces of at most 1 MiB. **A stream names a session, never an address:** nothing in the contract makes
the worker connect anywhere.

**The rules:**

- A stream belongs to one session, one number and, for a picture, one viewer. When the number rises, the worker closes
  every stream of the earlier number at once and drops what it hadn't passed on. `EndView` closes that viewer's streams.
  The gateway closes them on its side as soon as it decides, without waiting for the worker.
  If another gateway process on the same database decides, the one with the stream finds out when it next looks, every
  5 seconds, also without the worker. If it can't look, the connection ends within 30 seconds, and its streams with it.
- Input is passed to the browser only from the viewer that has control at the present number. The worker drops the rest.
- When the connection ends, every stream of it ends. **Nothing is sent again after a break:** no input, no command. The agent
  and the viewer connect anew and get the state of that moment, with fresh checks.
- **Data that nobody reads can't stop control:** the renewals, a `Want` and the end of a `Connect`. Every stream has its
  own flow-control window, but HTTP/2 also has one for the whole connection, and data that nobody has read yet counts
  against both. So three numbers bound what a receiver keeps:

  | Limit | Default | Bounds |
  |---|---|---|
  | Streams at once on one `Connect`, of every kind, from the `Open` until both sides have closed, also one that waits for its `Attach` | 32 | 1 to 256 |
  | Unread bytes per stream | 1 MiB | 64 KiB to 16 MiB |
  | Reserve for the control stream | 1 MiB | 64 KiB to 16 MiB |

  Together, streams × unread + reserve is at most 2^31 − 1 bytes, the largest window HTTP/2 allows, counted in 64 bits
  after the defaults are filled in: with both at 16 MiB, at most 126 streams fit. Each side names its own in `Hello` and
  in the answer to it, and the smaller of each counts for both, also for this sum. Each receiver gives a stream the
  window of the second number, and the connection streams × unread + reserve, in both directions: the worker on its
  client, the gateway on its server. HTTP/2 libraries don't do this by default; Go's, for one, gives the connection no
  larger a window than one stream, so pictures that nobody reads would hold up renewals and a hand-back. A side doesn't start
  with its own limits outside these bounds, and ends a connection whose other side names such limits, with an error that
  says which. The gateway opens no stream beyond the limit, and the worker refuses one. `Closed` is sent only if there
  is room for it: ending a stream never waits. This doesn't make one TCP connection faster, nor does it shorten what a
  lost packet delays. A test of the gateway fills every permitted stream in both directions, reads none of them, and
  checks that a renewal and a `Want` still arrive. The planned one between the real gateway and the real worker goes on
  like that for a minute and then ends the `Connect`. If the HTTP/2 library doesn't keep to
  this, the streams move to a second connection of their own, bound by the link as above.
- **Limits** of the worker's owner: CDP streams per session (2), viewers per profile (3), pictures a second (5), the
  size and quality of a picture; the gateway's operator sets a ceiling for pictures a second (10 by default). A picture
  comes once a second or less when nothing moves. CDP commands are bounded, the browser's answers are passed on in
  pieces without waiting for the whole message, and pictures and messages that wait for the network have bounds of their
  own, apart from the HTTP/2 windows. The gateway keeps at most one picture per viewer waiting and drops older ones, so
  a slow viewer gets fewer pictures, not later ones.

### What the host remembers

On its disk the worker has the wanted state of every profile with its number and how it went, every session it has started a
browser for, and the events that the gateway hasn't confirmed. It is one bbolt file, as the broker's is, with the version
of its format in it. A new number, its content and the session that starts with it are one transaction, which is on the
disk before the browser starts. If that fails, nothing starts, and nothing changes any more until the worker is started
again: only then it is certain what the disk has.

- **Only enrolment makes this memory.** A worker that finds it missing, or anything in it missing or damaged, doesn't know
  which sessions have run. It starts nothing, says so, and never begins an empty memory by itself. The way out is a new
  memory, not a new identity: the worker enrols again, proving it with its key ([The same machine comes back](#enrolment)),
  and `kelso browser` empties the memory but keeps the key as that proof. An enrolment with an empty memory ends every
  session of the worker's profiles, because the new memory doesn't know which of them have had a browser, and the gateway
  gives it the number of the last event it has and, for each profile, its number to go on from. Otherwise the new memory
  would take itself for an old copy. If the key is lost too, the profiles of that worker are lost to
  kelso: their records can only be closed ("doesn't come back") and their data deleted on the machine. A sum over all
  records shows the damage, because bbolt has none for them. bbolt also goes back to the state before the last change when
  the page with the newest header is damaged; the worker refuses such a file.
- **An old copy looks whole, and only the gateway can tell.** So after every start of the worker nothing starts and no event is
  made until the gateway has said, to this process, up to which number it has the worker's events. What is there can be read,
  and everything can be stopped. A worker without its gateway starts nothing anyway.
  - **The gateway has more than this copy has ever made:** it is an old copy. The worker writes that down first and then
    starts nothing more, also after a restart. If the disk refuses that too, the next process asks the gateway again.
  - **The gateway has fewer,** because it was itself restored from a backup: the worker isn't behind. It goes on, still knows
    every session it has started, sends the events that wait and numbers on from its own last one. What the gateway had
    confirmed and lost since doesn't come back.
  - Don't restore the file from a backup. A copy that lacks sessions but no event isn't noticed yet; the gateway could, because
    the worker's numbers are behind its own.
- **It has limits, and at a limit something new is refused and nothing old is deleted:** 1,000 profiles, 500,000 sessions,
  which are never forgotten, and 10,000 events; 64 KiB for a wanted state and 2 KiB for an event. What would make another
  event doesn't happen then, for example a file transfer. A browser that runs can always be stopped.
- **Which addresses it keeps:** the start address that a person approved is part of the wanted state and is kept whole, with
  its path and query. Of the page where a file moved only scheme, host and port are kept.
- **What is deleted can stay in the file.** bbolt frees a page without clearing it, so earlier wanted states and events can be
  there until the page is used again. Only the rights of the file protect them, as everything else in it.
- **One process has the memory open,** on a local disk, as with the [journal](#the-journal). The folder and the file belong
  to its user, are closed to everybody else and are no links; otherwise the worker doesn't start.

### Enrolment

As for a broker ([06](06-broker-protocol-and-grants.md#registration)): a person makes a join token (one use, 10 minutes,
with a step-up), the worker registers with it and pins the gateway's identity, and gets a certificate from the workspace's
broker CA that lasts 24 hours, renews itself and is kept on the worker's own volume. A worker belongs to one workspace.
**What a key may do follows from the records:** a worker's key opens only the link of browser workers, a broker's or a
pool's key never opens it, and no key is both: whichever registers a key first has it for good, also when two do at once.
A key that isn't in the records, or is there as something else, is refused on every link, and tests try each way.
**Who may let a worker in is read when it counts:** when the token is made, when a worker is approved, and when the key
registers, the gateway reads in that same transaction whether the person who made the token, or who approves, is still
an active member who may manage such a worker (an owner or admin for a shared one, the owner for a personal one). It
reads that under a hold on the person's row, which a change of their roles or status waits for and which waits for such a
change under way, and it checks a worker only with the worker's row locked. A
token's session or an earlier step-up doesn't count. A worker is found by its key, not by the name the token asks for:
a token takes over the worker of its key only if its maker may manage that worker, so a copy of somebody else's key
and a token for a new name take nothing over. Running the setup again on one's own worker, also under another name,
stays one touch.

Two things don't carry over from a broker, and one does:

- **A worker's id isn't made from its key** (`brh_` and a random part), because a worker that comes back keeps its id with a
  new key.
- **A worker never throws its identity away,** also not when it hears that it was withdrawn: its key is the proof that
  brings its profiles back. A worker that still waits for its code may enrol again with a new token, and so may an active
  one whose answer was lost: a local token for its key gives it its certificate, any other puts it back to wait for its
  new code.
- **Its certificate renews itself however long it was off,** as a broker's does. It lapses for good only when the
  workspace's broker CA was replaced.

**The worker's side.** `kelso-browserd -key` makes the worker's key on its state volume, once, and prints its id, which a
local token names; the key is never replaced, also not by an update. `kelso-browserd -enrol` takes the token on standard
input, so that it is in no list of processes, and writes the join down before it registers: a restart while it waits for
its code goes on with the same token, so with the same key and code, as long as the token lets it. It shows the code while
it waits, and ends with one sentence, not trying again, when the gateway refuses the token. It sends the token only over a
connection whose TLS key the gateway's pinned identity vouches for, as a broker does, and its link checks that on every
connection too. The first enrolment makes the memory. A worker that was enrolled before and finds its memory or its key
missing says so and starts nothing; it doesn't go on as a new one ([What the host remembers](#what-the-host-remembers)).
Before it keeps the answer it checks it: the trust bundle has the token's hash, which covers its workspace, and names the
pinned gateway; the id is a worker's; the certificate is for its key and name and from the bundle's CA, which it keeps
beside the certificate. A name that another worker has ends the join at once with a sentence; other errors it says once
each while it tries again for 10 minutes, and then says that the join stays for the next run. Like a broker's, its
connections honour `HTTPS_PROXY`, give the connection and the handshake 30 seconds, and write down a gateway identity that
moved on.

**Its renewal** looks every minute by the wall clock whether the certificate is within 12 hours of its end, and once
before each `Connect`, so a machine that slept renews at once. It checks a renewed certificate against the workspace's CA
and that it ends later, writes it before using it, and sends the next request over a new connection: the gateway reads
the certificate of the connection on every `Connect` and `Carry` and takes only one in date, and a connection shows the one
of its handshake. The old connection stays for the streams on it and closes after the last. **A limit:** the gateway
attaches a `Carry` to its `Connect` by the link's id, and only within its own process. With several gateway processes behind
one address, a renewal can put the `Connect` and its later streams on connections to different processes, and those
streams are refused until the `Connect` begins anew. Beginning the `Connect` anew on the new connection once no stream is
open would cure it; it isn't built yet. A renewed certificate that is
due again at once means that the machine's clock is off, fast by hours or slow by more than the 5 minutes that the gateway
dates a certificate back, or that the gateway's clock was ahead when it signed; the worker says so once and asks again
only after an hour. If it was the gateway's, the worker can be without new streams for up to that hour once the gateway's
clock is right again, as the gateway then refuses a certificate that begins in its future.
What only a person can undo it says once, with what to do: that it was withdrawn (taking it back isn't built yet), that it
is gone for good, or that the gateway has refused its certificate for 5 minutes, as after the workspace's CA was replaced
(enrol again); a gateway whose database is away refuses in the same way for a while, and a `Connect` let in or a
renewal forgets it.

There are two ways in, and each protects somebody else:

- **On the same machine** `kelso browser setup` has the worker's container make its key first, and then a token that carries
  the key's fingerprint and says that it is local and for which machine; the step-up names that machine. The command hands
  the token to the container without showing it. Only that key can use it, so a token that leaks is worth nothing, and the
  worker is active at once with no code to compare: the command holds both ends. A code is left out because it would protect
  nobody. The token works once, the list of workers shows from where it registered, and if the start fails the token is
  not withdrawn: it ends after ten minutes, and only that key can use it. A setup that was interrupted finds the key when it runs again and goes on with the same worker.
- **On another machine** the token is shown to paste there. The worker shows a short code, and a person with the right
  types it on the page and confirms with a step-up; the approval is of that code, so a worker that came with another token
  meanwhile isn't approved. The page never shows the code, as for a broker, because people confirm two codes without
  looking. This protects against a token that leaked or was pasted on the wrong machine: whoever registers first with it
  still isn't let in. The code is the broker's; a switch to leave it out, if one ever comes, comes for both.

An owner or admin enrols, approves and manages a **shared** worker, which may hold shared profiles and anybody's personal
ones. Any member may enrol a **personal** worker, which holds only their own personal profiles, the same rule as for a
personal provider, and manage it. Owners and admins may withdraw any worker, and when a member with a personal worker has
left, they may say that it doesn't come back. **Whoever runs a shared worker can read every sign-in on it**
([Profile data on disk](#profile-data-on-disk)), so a person who puts a personal profile on a shared worker reads that,
with the name of who runs it, at that moment. Personal workers have no restriction beyond that rule.

**The same machine comes back.** When a worker was withdrawn by mistake, its memory was damaged, or the workspace's broker
CA was replaced, its profiles and their sign-ins are still on its machine. A worker that enrols again goes on under its old
record, if the person who enrols it may manage that worker. **The old key is only the proof:** the worker makes a new key,
signs with the old one, and the record takes the new one; the local token carries the fingerprint of the new key. Until
the gateway has answered, the worker keeps both, so that an interrupted setup goes on. After a withdrawal the person is told
which profiles come back, and confirms. Whoever has a copy of the old key can't come back in the worker's place, because
that also takes a token from a person who may manage the worker.

**A copy of the state** has the same key as the original, for example in a cloned virtual machine. Until one of the two has
enrolled again, both are the worker and take the connection from each other, as with a stolen certificate
([Threats](#threats)); after that the older key opens nothing. The copy finds no browser on its own Docker and says so
truthfully, so the gateway may free a profile whose browser still runs on the original, for up to a lease. Nothing is
damaged, because the profiles are on two disks, but the sign-ins are there twice. A profile is a volume of its own, not part
of the state: a worker that got only the state has the records and no data. So `Hello` will say for each profile whether
the worker has data for it, and the page shows "no sign-in here" for one that has none.

### Testing both sides apart

One list of cases (`conformance/browserhost`), played by a fake worker against the real gateway service and by a fake
gateway against the real `kelso-browserd`, over a link that holds messages back, repeats them, breaks and adds forged
ones: lost and repeated answers, a restart on either side, two opens at once, a hand-over that crosses an end, a refused
renewal, a second connection with the same certificate. Planned cases for streams and presence: a stream for an old
number, an `Attach` of another `Connect`, input from a viewer without control, a stream that outlives its connection,
every stream full while renewals must go on, input that would be sent again after a break, a missing session that is
taken for an end, and a worker that comes back with an empty memory under its old record. Two fakes that agree prove nothing, so the contract stays a draft until both the real gateway and the
real `kelso-browserd` have passed every case. Of the cases that exist, about wanted state, leases and events, the
gateway passes all but those about viewers, which it doesn't have yet. So does the core of `kelso-browserd`
(`browser/internal/host`).

## The browser host

### Session tokens

The gateway makes the token for the agent's CDP connection (`kelso_cdp_…`) and stores only its hash, bound to the session and
its number.
CDP tools can't prove possession of a key (DPoP), so this is a **bearer token: whoever has it is the agent, for CDP, until
control changes**. It opens nothing else at the gateway. Fetching a new one replaces the old one. It goes in the
`Authorization` header; Playwright, Puppeteer and Playwright MCP all send one. Tools that take only an address may carry
it in the query. The gateway keeps it out of its logs, but **a proxy in front of the gateway writes the address into its own
log, with the token**, and whatever hands out the address says so. A request with a foreign `Origin` is refused. The worker never
sees the token: it gets a stream that the gateway has already checked.

- **The address** is `wss://<gateway>/v1/browser-sessions/<session>/cdp`. The token opens it only while the session's agent has
  control and its access holds. The gateway checks that before it asks the worker for a stream, and again once it has the
  stream, because a change in between would have found no stream to end.
- **A connection that is open stays open when a new token is fetched.** It ends when control changes, the session ends, the
  worker's connection does or the gateway stops. The agent's tool is told which: a person took over, the session was closed,
  its time was up, nobody used it, or access was taken away.
- **Access that was taken away** ends an open connection when the gateway next looks, every 5 seconds, also if the worker asks
  nothing.
- **A quiet connection stays open.** The gateway sends a ping every 20 seconds. A missing answer ends nothing.
- **The gateway itself notes when an agent connects and disconnects.** The agent's time starts with the first connection.
- **Limits:** 120 requests at once from one address, then 10 a second, and 4 at once that are being let in to one session.
- **With several gateway processes on one database** the agent has to reach the one that the worker is connected to.
  Another one answers that the worker isn't connected.

### The CDP relay

It runs on the worker, at the end of a CDP [stream](#streams). One agent connection is one stream and one browser
connection, so ids and events of others never mix. The debugging port is never
published. The relay parses each message, writes it anew from what it parsed, limits its size and refuses commands
that reach beyond the page: other debugging targets, port binding, a proxy of its own, a list of all cookies, crashing
or closing the browser, file paths outside the [transfer folder](#files), and addresses such as `file:`, `chrome:` and
`devtools:`. The browser's own policy blocks those pages too. The download folder is always the transfer folder,
whatever a tool asks for. Once control has changed, the relay passes nothing on any more, not even what it had already
read.

**This prevents accidents and easy ways out. It isn't a wall,** because scripts in the page can do most of the same.
The walls are the container and the egress proxy.

### The container

One container per running profile: no capability it doesn't need, no privilege gain, limits for memory, processes and
CPU, a root file system it can't write to, no published port, no container socket. Of the machine it has only its
profile, a volume that no other container gets, the folder with the sockets below, and its transfer folder. The egress
proxy runs in a container of its own with the same limits, but smaller ones.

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
  over a network of its own. They reach nothing of the worker, but they open parts of the kernel, such as its packet
  filter, that had many holes in the past. Whoever finds one is out of the container. But a page has to break out of
  Chromium's sandbox before it gets at them, and without the sandbox it would already hold the browser at that point.
- **What a worker needs:** a kernel that lets ordinary users have user namespaces (`user.max_user_namespaces` above 0, and on
  older Debian `kernel.unprivileged_userns_clone=1`). Ubuntu since 23.10 restricts them through AppArmor for programs
  without a profile. A container under Docker's `docker-default` profile isn't one of those: it works on Ubuntu 24.04
  without a change to the worker. Under a profile of the operator's own, that profile has to allow `userns`.

`kelso-browserd` starts Chromium once with its sandbox when it starts itself. If that fails but a start without the sandbox
works, it tries once more with it, because the first start after a boot may only have been slow. Where that doesn't work
either, it writes what Chromium said to its log and goes on without the sandbox, under Docker's default profile, and says
so: the container is the only wall left then. A worker can require the sandbox, and then starts no browser without it.

A browser that is stopped loses its way out first and then gets up to five seconds to write its profile, because Chromium
keeps new cookies in memory for up to half a minute. One that ends with its lease doesn't: a sign-in of the last half
minute may be lost.

The network it shares with the egress proxy gives the machine itself no address. Docker's "internal" networks alone
don't do that: they have no route out, but a browser in one still reaches the machine. So `kelso-browserd` doesn't reach
the browser over the network either, but over sockets in a directory it shares with the first process of the container.
That process passes them on to CDP and to the live view, and the browser's user can't open the directory.

`kelso-browserd` itself needs the Docker socket, with what that means ([Where the worker runs](#where-the-worker-runs)):
root on Linux with rootful Docker, Docker's VM on Docker Desktop. So a worker's machine, or its Docker, is for that
purpose.

The image is built by kelso, from Debian's Chromium and Neko's server. Its base digests, Neko commit and dated Debian
and Debian-security indexes are pinned. The small snapshot-refresh script advances the package inputs; builds do not
choose packages by the day they happen to run. The [image inventory](../../browser/image/README.md#inventory) includes
installed packages, exact source versions, complete copyright records and Go notices. JPEG capture copies only the
plugins it uses. Browser images have traceable inputs, not a byte-identical rebuild promise; published revisions will
have signed output digests. Gateway and broker reproducibility is unchanged.

The image's machine policy disables new password saving and address/card autofill and saving prompts. It protects the
person signing in from browser dialogs covering the picture; the worker operator can change the image policy, not a
page or agent inside the session. Previously saved passwords, cookies and site storage are retained.

Images are not published yet; setup still builds from a checkout. Independent Chromium refreshes and reporting the
installed and newer compatible Chromium versions are planned separately. Unknown stays unknown, and an older choice
asks first; an age or metadata deadline does not stop a running browser. A periodic native real-browser test is planned
so that a broken update shows before publication.

### The way out

The container's network has no route out and no name resolution. The only way is the egress proxy, on one port, which
knows the profile's allowed hosts:

- A name allows ports 80 and 443. Another port has to be written out. `*.example.com` allows subdomains, not the name
  itself. `*` alone allows every public name on 80 and 443: "all public sites". Private and refused addresses stay refused
  with it, also for a name the worker's configuration allows a private address: only a rule that names the host opens
  that. An address written as one has to be listed. The check goes by address ranges, so an address that is public by
  its number but private in fact passes it: a global IPv6 address in the owner's network, the network's own NAT64
  prefix, the router's public address. With `*` any page can name one, so a worker that allows all public sites lists
  those with `-forbid`.
- The proxy resolves the name, checks **every** address with `pkg/netguard` and connects to the address it checked.
- Private addresses are refused. Only the worker's own configuration can allow one, by name; the gateway can't.
  Link-local and cloud metadata addresses, the networks of the worker's containers and the addresses
  `kelso-browserd` gives as the worker's own are always refused.
- It speaks SOCKS5, which names a host and a port for every kind of connection, so the proxy has no HTTP to interpret.
- Before every piece of data it passes on, it asks the clock whether the lease still runs. What it hasn't sent when the
  lease ends is thrown away.
- WebRTC in the page can't go around the proxy, because there is no route.

**The proxy decides where a connection goes, not what is said over it.** It doesn't open TLS. Behind an address shared
by many sites, such as a large CDN, a browser that was broken into can ask for another site than the one allowed.

### The live view

The picture and a person's input go over HTTPS through the gateway, with no port of their own:

- The worker takes pictures of the screen from [Neko](https://github.com/m1k1o/neko)'s screencast, as JPEG, and sends them
  on the viewer's stream. It sends at most the rate the viewer can take and the worker allows, and one a second or less when
  nothing on the screen moves. A trial showed 100–200 KB a picture at 1280×720, so a viewer costs the gateway up to about
  1–2 MB a second while the screen moves. That is a projection, not a measurement at a gateway. It is enough to sign in and
  to watch, not for video.
- The person's keys, pointer and wheel go back on the same stream. The worker passes them to Neko as that viewer, and only
  while the [wanted state](#wanted-state) gives that viewer control. **Who may type is decided by the gateway and enforced
  by `kelso-browserd`,** not by Neko alone; Neko's own lock for control is on as a second wall. In a trial, Neko let only the
  viewer it was given to type, also over its WebSocket alone.
- The gateway serves the viewer on its own origin with an opaque response-header sandbox and a strict CSP, including
  on errors ([38](38-browser-sessions.md#a-person-signs-in-through-kelsos-worker)). Separate viewer origins may be added
  later. The signed-in page opens it by a click with a one-time secret in the fragment; the viewer sends it in the first
  WebSocket message, uses no cookie and calls no API. `Origin: null` is accepted only on that socket and authorizes
  nothing. A silent socket ends after a few seconds. A new viewer replaces the old one; reconnecting does not end the
  person's browser session. A stolen link proves possession, not identity, and its viewer can be ended alone.
- Pictures are decoded from JPEG Blobs with `createImageBitmap`, drawn to a canvas and released, never interpreted as a
  site's HTML. Pictures and input are neither stored nor logged. The gateway checks control before forwarding input,
  in addition to the worker's checks.
- A picture is bounded in size before it is sent on (4096 pixels a side, and no more pixels than 4096×2160), not checked in
  content: the page for watching treats every picture as untrusted.
- Neko's WebRTC isn't used, so no port, STUN or TURN server is needed, and a viewer who was ended while connecting can't
  keep a picture, as Neko 3.2 allows over WebRTC. WebRTC can come later for a better picture.
- Neko's chat, file transfer and own accounts are off or unreachable, and Neko's server listens only inside the container.

A viewer sees everything on the screen. Watching is therefore a permission, not a convenience.

### Files

Uploads and downloads go through one folder per session, and to the agent through a stream of their own. **That stream
comes after the first version**; until then the relay sends downloads to the folder and nobody can fetch them, and an upload
works only by script, as Playwright does from another machine anyway. It is in the memory of the browser's
container, so it ends with the session, also when the worker crashes, and `kelso-browserd` never writes a file to the
disk. A small server in the container hands its files to `kelso-browserd`, which so never opens a path that somebody in
the container could change. The server is believed nothing: `kelso-browserd` counts, limits and hashes what passes
through it.

- **Upload:** the agent sends the file to the worker with its token and then names it in the page's file dialog.
- **Download:** the browser saves into the folder, and the agent fetches the file from the worker.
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
    agent's connection. Whether the agent kept it, the worker can't know.
  - `refused`: the server didn't take the upload, for example because the folder is full. That can be after all of it was
    sent.
  - `broken_off`: only a part was moved, or nothing.
  - `unknown`: an upload was sent whole, but the answer was lost. A download has no answer to wait for: the worker itself
    sees whether all of it came.

  A first line without a second, for example after a crash, counts as `unknown` and is shown so, never as complete.
- **A page sees only whole uploads, and one that ends before it is published leaves nothing.** After that a whole file
  can stay in the folder although the agent isn't told of success: when the server's answer is lost, or when the second
  line can't be written. All this holds for ordinary pages and an honest server. **It doesn't hold for a container that
  was taken over:** whoever did that reads what is sent as it arrives, can keep it in the profile or send it to an
  allowed host, and can answer what they like. The size and SHA-256 are the worker's own count even then.
- **What the page may be handed:** only a file directly in the folder, by its full path. The check looks at the path alone.
  Only somebody who has broken into the container could put a link there, and they can read everything in it already.

**Not every byte goes this way.** A script can put bytes into a page's upload field or read a download into memory.
**Playwright does this for every upload when it is connected from another machine:** it reads the file where the agent
runs and hands the content to the page by script. The journal then shows that a script ran, not that a file moved. One
command may have 16 MiB, about 12 MB of file, but that isn't a limit for the file: a script can send it in pieces. The
page where people read the journal says so.

kelso doesn't check files for malware or hidden instructions. A downloaded file is as untrusted as a page.

### The journal

The journal on the worker has two lines per [file](#files) and one or two per command: time, session, method and the **origin**
of the page. No path, because paths carry names and codes. Never typed text, scripts, page content or pictures. The
agent chooses the method, session and origin, so each must have a certain form and has an upper length, but within those
the journal holds what the agent wrote. A command is written **before** it is sent, and when the journal can't be
written, nothing is sent. So a command's line is an attempt. One that was written down but not sent, because control
moved or the connection ended meanwhile, gets a second line that says so, and that is certain where it stands. Without
it the outcome is unknown, as after a crash between the two: nothing that reads the journal may take a missing line
for "sent".

It is written by the worker, about itself: it helps to understand what happened, and somebody who controls the worker can
change it. Session events and files are also in the gateway's [audit log](12-audit-log.md).

The journal is kept as long as the workspace's audit log, 400 days by default
([12](12-audit-log.md#retention-pruning-and-erasure)). The worker deletes older lines itself. A session that writes more than its share (64 MB, about 400,000 commands) ends.
The whole journal holds 8 GB, and a session starts only if its share still fits in, next to the shares of those that run. A
session that has ended counts what it wrote, but at least 4 KB, so that empty files don't come together without end. A full
journal never makes room by deleting early: otherwise an agent could flush out its own traces. The price is that many busy
sessions can fill the journal, and then nobody starts one on this worker until lines are old enough.

**The 400 days rest on the worker's clock**, which must be synchronised like a gateway's
([16](16-operations.md#background-work)). With a wrong clock, lines can go too early. A guard helps with the worst case
and replaces no right clock: the journal remembers the last time it saw, and when the clock is more than 30 days from
it, the worker deletes nothing until its operator has confirmed the clock; sessions go on starting. That also happens
after a worker was off for so long. The guard sees only a single jump of more than 30 days. Smaller ones aren't noticed,
and several in a row can add up to any length. A session that starts while the clock is behind counts from the last time
seen.

Only one process has the journal open. A second one is refused, because each would count only its own sessions and could
delete a file the other one still writes. That rests on a lock of the operating system, which holds on a local disk. **A
journal on a network disk isn't supported** (NFS, SMB and the like): the lock may not hold there, and the worker doesn't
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

**The worker has no key of its own for a profile.** A volume is as safe as the disk it is on, and a deleted volume is a
deleted file, no more: what the disk, a backup or a snapshot kept of it may still be there, and kelso doesn't promise to
erase it. The memory is a bbolt file, which keeps what it frees until it is written over.

## Browser machines and cloud providers

One interface, `Backend`, has the runtime behind it: start a browser for a profile with a deadline, move the deadline,
reach its doors, stop it and confirm that it is gone, delete the profile. The first version has one backend, containers on
Linux, and the tests that every backend must pass. It fits our own runtime, not every provider: what each provider can do
is said in [38](38-browser-sessions.md#providers-and-what-they-can-do).

**Somebody's own Neko** gets the same code for picture and control: Neko's sign-in, its sessions, giving control to one
viewer, its screencast and input. A worker that is only connected to such a Neko needs no Docker access. It can't start or
end that browser, limit its sites, or keep others away from it, so closing kelso's streams ends kelso's access, not the
browser. That comes after the first version.

## Settings

The numbers are defaults. The worker's owner sets those that protect the machine, on the machine; the workspace and the
profile's people set those about sessions, within what the operator allows.

| Setting | Who | Default |
|---|---|---|
| Browsers at once, memory, CPU and processes per browser, the transfer folder | the worker's owner | 2, 1.5 GB, 2 cores, 1,000, 512 MB |
| Streams per session, viewers per profile, pictures a second | the worker's owner | 2, 3, 5 |
| Ceiling for pictures a second | the gateway's operator | 10 |
| Streams per connection, unread bytes per stream, reserve for control | both ends, the smaller counts | 32, 1 MiB, 1 MiB |
| Private hosts | the worker's owner, only on the machine | none |
| Chromium's own sandbox is required | the worker's owner | no |
| Time to write the profile at a clean stop | the worker's owner | 5 s |
| Lease | the gateway's operator, 1 to 10 min | 2 min |
| Allowed sites | the profile's owner, admins | asked at setup |
| Agent's time stands still while a person has control | workspace | on |
| Largest file | workspace | 100 MB |

No setting forbids personal workers, and none leaves out the code for a worker on another machine. The code is the
broker's, and a switch for it, if one comes, comes for brokers and workers alike.

A clean stop gives the browser the time to write its profile first. Nothing holds up an end or a revocation: when the lease
runs out, the browser ends at once, and a sign-in of the last half minute may be lost (Chromium keeps new cookies in memory
for up to 30 seconds). An agent that names no length gets 30 minutes.

## Threats

| Threat | What limits it | What remains |
|---|---|---|
| A page tells the agent what to do | allowed hosts, approval to open, accounts with few rights, a person watching, taint for later connector calls | the agent can do anything the signed-in accounts can. kelso doesn't screen pages |
| A page or agent waits for a person to type | the warning at take-over, New sign-in with an empty profile | whoever types a secret into a page in use may lose it |
| A stolen session token | one profile, until control changes; a new one replaces it, but ends no connection that is open; the audit log has every connection | until then the thief is the agent |
| A stolen view link | one use, a minute, one viewer who can be ended alone | the thief sees the picture until then |
| A slow or stuck viewer or agent | stream limits, a connection window larger than all streams, one waiting picture per viewer | fewer pictures for that viewer |
| The agent copies cookies | allowed hosts limit where they can go | they may work elsewhere until the service ends them |
| A page or agent breaks out of the browser | Chromium's sandbox where the worker allows it, the container, no route out, a deadline outside the container | a kernel hole reaches the worker and all profiles on it. The user namespaces of Chromium's sandbox open more of the kernel |
| The browser as a way into the private network | egress proxy, `netguard`, no route, no names | hosts the operator allowed on the machine |
| `kelso-browserd` crashes or hangs | the deadline runs outside of it; nothing continues after a restart | up to a lease of a browser nobody controls. The profile stays uncertain until the worker confirms |
| The machine sleeps, or Docker restarts | the deadline counts sleep; a new worker stops what it finds | whether a browser can outlive its lease here isn't tested yet, so time alone frees nothing |
| A stolen worker certificate **with its key** | the records: its key opens only the link of workers; a second connection throws out the first and shows in the audit log; the worker's withdrawal ends it, and it comes back with a new key | until the worker is removed, the thief is the worker to the gateway: it gets the agents' CDP messages and what people type from then on, can show false pictures, confirm what isn't true and invent events. It gets no profile that is on the worker's disk, and can't act as a broker or a user |
| A join token for the same machine leaks | it carries the fingerprint of the key the container made; one use, 10 minutes | nothing |
| A join token for another machine leaks, or is pasted on the wrong one | a person types the code that the worker shows; one use, 10 minutes | a person who types a code they didn't read on that machine lets the wrong worker in, and signs in on it next |
| A worker enrolled by somebody who shouldn't | only owners and admins enrol shared workers, with a step-up; a personal worker holds only its owner's personal profiles | a member's own worker holds what that member puts there |
| A copied state folder | the copy and the original take the connection from each other until one enrols again; the audit log shows it | a profile may be freed for up to a lease while its browser runs on the other copy; the sign-ins are on two disks |
| A compromised gateway | the worker's own limits: private addresses, sessions at once, memory and processes | it can let in a worker of its own and hand it profiles. **It can open every profile on every worker with any allowed sites, and read and change what passes through it: CDP, pictures and what people type, passwords included.** There is no ceiling as at the broker |
| A compromised worker | its certificate opens nothing at the broker, another worker or as a person; streams name sessions, not addresses | all profiles on it, what people type into it, false records and false ends, and the machine's Docker |
| A stolen disk or backup | disk encryption, if the operator uses it | all sign-ins |
