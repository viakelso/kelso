# ADR-0062: Give agents signed-in browsers at a provider, and decide only who may open one

- Status: proposed; not built. Revised on 2026-12-31: kelso's own worker is the first provider
  ([#279](https://github.com/viakelso/kelso/issues/279))
- Date: 2026-12-31; amended 2027-01-02 (§11, no default)
- Deciders: owner, maintainers
- Related: [38 Browser sessions](../design/38-browser-sessions.md) (the design),
  [38, annex: An own browser host](../design/38-browser-host.md), [08 Approvals](../design/08-approvals.md),
  [06 Broker protocol](../design/06-broker-protocol-and-grants.md), [ADR-0004](0004-separate-broker-and-gateway.md),
  [ADR-0005](0005-broker-dials-out.md), [ADR-0015](0015-open-core-boundary-and-plugins.md)

## Context

Some services have no API an agent could use, or none for what is needed. Agents then drive a browser, usually with a
person's own profile, no limit, no record and no way to take it back. Agents already have good tools for this. What is
missing is what kelso does elsewhere: who may, for how long, with whose approval, and an end.

A browser doesn't fit kelso's model in one important way. kelso decides about single operations, and in a browser there
are none, only clicks and scripts.

An earlier version of this decision, never accepted, put browsers on a host of kelso's own. Running browsers safely and
keeping an image current is a product in itself, and others offer it: as a cloud service, and as software for an own machine.
But many people want the browser on their own machine, set up with one command, and a cloud first leaves them out. A trial
showed that existing software carries the hard parts: Neko for the picture and a person's input, Debian's Chromium for the
browser, both on Linux and arm64.

## Decision

1. **kelso decides who may open a profile, not what happens in it,** and says so wherever a profile is made, allowed or
   approved.
2. **Browsers run at providers,** behind one interface: kelso's own worker first, then cloud services and browser servers on
   own machines. kelso owns the worker's set-up and life cycle; Neko and Chromium do the browser and the picture. The worker
   only dials out, and agents and people reach it through the gateway. What each provider can do is stated ability by
   ability.
3. **Provider, profile, session, access and lease are five things.** The profile is what people name, share and allow.
4. **A provider at a service is a connection,** and its key stays at the broker. kelso's own worker isn't: it is
   enrolled like a broker, with a certificate of its own, and the broker holds nothing for it. A profile is a connection
   too, and names its provider. Agents never get the provider or its operations.
5. **Opening is an operation the gateway runs itself.** Whether it asks is a setting, and "Full access" includes it from the first
   version on.
6. **An agent connects directly where the provider's address is good for one session only,** and through a relay of kelso
   everywhere else. The direct address passes through the gateway, which is a stated exception to what a gateway may see.
7. **A session has ended when the provider says so,** and no other session gets the profile before that and before the
   profile is saved. A lease that has run out only starts the ending. **A start is sent once and never again,** at every
   provider. **One exception to one browser at a time:** after a start or an end without a clear answer the profile is
   free again by itself once the provider itself guarantees that no browser of it can run any more; no time of kelso's
   own frees it. Whoever prefers can have it wait for a person. These rules on time don't apply to kelso's own worker: only
   the worker's confirmation that the old browser is gone frees a profile there, or the final statement that the worker
   doesn't come back.
8. **The gateway ends sessions on the authority of the session's own record,** with an ordinary grant for one fixed request.
   This authority covers ending and reading the status, nothing else. **Searching for forgotten browsers has its own, narrower
   one:** it only reads, and finds only the namespace of its own workspace, which is computed and so survives a restore.
9. **What a provider can't enforce isn't offered.**
10. **Limits that protect only the owner have a switch.** Those that protect others or the system don't.
11. ~~**A clean profile is the default after an expired sign-in,** the same one a choice.~~ (Amended: on a used profile the
    person chooses, and nothing is preselected. Each choice says what it costs.) A person signs in by default, an agent
    may if the owner allows it, and a sign-in that hides credentials from the agent stays possible.
12. **A workspace brings its own account** at a provider.

## Consequences

- An approval to open a browser is worth much more than one for a single operation. The text of the request is part of the
  security.
- A provider sees every page, cookie and password in its browsers. Choosing one means trusting it.
- With the direct way kelso can't cut a connection itself. An agent whose access has ended keeps the browser until the provider
  has ended it, and a person has it alone only after the agent's session has ended.
- A profile can stay blocked for as long as a provider doesn't answer. kelso frees it by itself only when the end is
  confirmed or the provider's own limit rules out a late browser; no time of kelso's own does. A person can free it on
  their own word, after a warning, except on kelso's own worker, where that would give nobody a browser. If a browser of
  a start or an end without a clear answer still runs after such a release, two browsers run in one profile until the
  late one is found and ended, and the one that saves last can replace newer sign-ins. Nobody can bring those back.
- The first version serves one workspace of a gateway, on kelso's own worker, where people sign in through kelso's live
  view.
- Without an absolute time limit at the provider, a browser runs on when kelso is down.
- A compromised gateway can open profiles within the broker's ceiling and can use the addresses that pass through it.
- The relay costs a two-way stream in the tunnel, and page contents then pass through the gateway.
- Uploads and scripts aren't controlled, and kelso doesn't claim it.
- What was built for an own host is used for the worker. The gateway now carries CDP, pictures and what people type to the
  worker. It doesn't parse or store them, but a compromised gateway can read and change them.
- The worker holds the Docker socket, which on a Linux machine with rootful Docker is root there.
- Everything works with software on an own machine once the relay exists, with no closed part of kelso.

## Alternatives considered

- **Cloud providers first, the own host as a later option.** The decision before this revision. It leaves out everybody who
  wants the browser on their own machine. Rejected; a cloud provider follows the worker.
- **A worker that listens, behind a VPN.** Works, but asks every user for a network set-up. Rejected for the worker that dials out.
- **Only the relay, for every provider.** One way, and kelso could always cut. But it is the larger part of the work, and the
  cloud providers don't need it to be useful. Rejected as a condition for starting.
- **Only the direct way.** Leaves out browser servers without a sign-in for each session, so nearly all software for own
  machines. Rejected.
- **Keeping a profile blocked after every unclear start until a person comes.** It has no exception. But an agent that works alone
  would be locked out for one lost answer, and a start that is carried out hours later is much rarer than one that never arrived.
  Rejected as the default, kept as a choice.
- **Sending a start again where names are unique among running sessions.** The name is free again after the first session has
  ended, so a delayed second request can start another browser. Rejected.
- **A new kind of grant for ending.** The existing one is already bound to one exact request. A new one would need every
  broker to be updated and would protect no better against a compromised gateway, which signs both. Rejected.
- **The approval or token of the opener as the authority to end.** Both can be gone exactly when a session has to end.
  Rejected.
- **The adapter at the broker,** with a protocol of its own. It would keep a direct address from the gateway no better, because
  the agent asks the gateway for it. Rejected for the direct way.
- **Tables and pages of their own for profiles.** Access per agent, owner's approval, personal and shared use and audit
  filters would all exist twice, and drift apart. Rejected.
- **The browser as a tier-2 MCP server at the broker.** Every click would pass the gateway as a call, which is slow, and
  asking for each is useless. Rejected.
- **A list of allowed CDP commands as the boundary.** `Runtime.evaluate` alone can do nearly everything, and without it
  the usual tools don't work. Rejected as a boundary.
