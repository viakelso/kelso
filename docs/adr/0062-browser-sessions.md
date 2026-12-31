# ADR-0062: Give agents signed-in browsers on a host of their own, and decide only who may open one

- Status: proposed; not built
- Date: 2026-12-30
- Deciders: owner, maintainers
- Related: [38 Browser sessions](../design/38-browser-sessions.md) (the design),
  [08 Approvals](../design/08-approvals.md), [06 Broker protocol](../design/06-broker-protocol-and-grants.md),
  [ADR-0004](0004-separate-broker-and-gateway.md), [ADR-0005](0005-broker-dials-out.md),
  [ADR-0015](0015-open-core-boundary-and-plugins.md)

## Context

Some services have no API an agent could use, or none for what is needed. Agents then drive a browser, usually with a
person's own profile, no limit, no record and no way to take it back. Agents already have good tools for this. What is
missing is what kelso does elsewhere: who may, for how long, with whose approval, and an end.

A browser doesn't fit kelso's model in one important way. kelso decides about single operations, and in a browser there
are none, only clicks and scripts.

## Decision

1. **kelso decides who may open a profile, not what happens in it,** and says so wherever a profile is made, allowed or
   approved. Opening asks, unless somebody allows it on purpose: for one agent on one profile, for a
   whole profile, or with "Full access".
2. **A browser host is a component of its own,** `kelso-browserd`: not the broker, not the gateway. It dials out to the
   gateway, and agents and people connect to it directly. The gateway sees no page, command, file or picture.
3. **A profile is a connection** that names a browser host instead of a broker group. It has no operations in the
   catalog.
4. **Opening is an operation the gateway runs itself,** on the path that exists for releasing withheld content: policy,
   approval, check before running, one transaction. Nothing new runs operations.
5. **The gateway sends the wanted state of a profile with a number that only rises,** not commands. Everything given to
   whoever has control belongs to one number and ends with it. One agent or one person has control at a time.
6. **A browser runs only while its lease does.** A lease is a short duration on the authenticated connection, renewed by
   the host after a full check at the gateway. The deadline is kept by processes that don't need `kelso-browserd`.
7. **Every end stops the browser.** An end is shown as done only when the host has confirmed it or the lease has run
   out.
8. **Everybody who watches has access of their own** that is checked and can end alone.
9. **An own protocol, certificate authority and id prefix** for browser hosts, so that none can act as a broker.
10. **The existing tools stay:** agents speak CDP through a relay, people see the picture through Neko.
11. **Container and egress proxy are the boundary,** the filter on CDP commands isn't. Private addresses can only be
    allowed in the configuration on the browser host.
12. **Own machines and cloud providers have one interface.** The first version has containers on Linux. A provider that
    can't keep the guarantees isn't connected.
13. **Profiles aren't encrypted by kelso in the first version, and it is for test accounts only.**

## Consequences

- An approval to open a browser is worth much more than one for a single operation. The text of the request is part of
  the security.
- A compromised gateway can open every profile. The broker's ceiling has no counterpart here.
- Every connection has a broker group today. A migration ends that, and everything that picks a broker needs a test that
  it refuses a profile.
- Revoking access takes effect in the browser when the host confirms it, normally within moments, and after two minutes
  at the latest. What a page or a cookie does elsewhere can't be called back.
- A crash or restart of the host ends its sessions. Agents open anew.
- Taking over isn't safe for typing passwords, because scripts in the page go on. Signing in means an empty profile.
- File transfers through kelso are recorded. A script in a page can move bytes without a record.
- A browser host listens on the network and needs the container socket. It is a machine for that purpose.
- kelso takes on building a browser image and keeping it current.
- Everything needed works self-hosted, with no closed part.

## Alternatives considered

- **Tables and pages of their own for profiles.** No change to connections, but access per agent, owner's approval,
  personal and shared use and audit filters would all exist twice, and drift apart. Rejected.
- **A second kind of executor next to the broker,** with the browser's operations in the catalog. More general, but only
  opening needs a decision, and the gateway can already run an approved operation itself. Rejected.
- **Commands such as "take over" and "hand back".** A late or repeated one can act on the next holder. A wanted state
  with a rising number has no such cases.
- **A deadline in `kelso-browserd` only.** Simple, but a crash would leave a signed-in browser running for as long as
  nobody looks. Rejected.
- **A browser host with its own keys and approvals,** usable without a gateway. A second place that decides who may do
  what, with weaker sign-in and no passkeys. Rejected.
- **The browser as a tier-2 MCP server at the broker.** Every click would pass the gateway as a call, which is slow, and
  asking for each is useless. Foreign code with a network would run next to the credentials. Rejected.
- **Signed leases.** Needed if somebody other than the connected host checked them, or if they travelled through others.
  Neither is so. Can be added later.
- **A list of allowed CDP commands as the boundary.** `Runtime.evaluate` alone can do nearly everything, and without it
  the usual tools don't work. Rejected as a boundary, kept against accidents.
- **Neko's published image.** It is rebuilt only with a Neko release, so its Chromium falls months behind, and it
  contains a proprietary component that kelso can't pass on. Rejected; its server is used.
- **noVNC instead of Neko.** Simpler, but who may type would be ours to build. Stays the fallback, since the picture is
  behind the backend interface.
