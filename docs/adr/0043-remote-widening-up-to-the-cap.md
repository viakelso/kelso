# ADR-0043: In `remote` mode the tunnel may widen a ceiling up to the remote cap, never above a lock or a host-set ceiling

- Status: accepted; not built yet
- Date: 2026-12-08
- Related: [27 Broker management modes and
  locks](../design/27-platforms-and-tenancy.md#broker-management-modes-and-locks),
  [ADR-0039](0039-broker-management-modes.md),
  [06 Who can change it](../design/06-broker-protocol-and-grants.md#who-can-change-it),
  [04 Compromised gateway](../design/04-threat-model.md#compromised-gateway),
  [ADR-0038](0038-owner-confirmed-connection-specs.md)

## Context

Today no change from the tunnel widens an existing connection's ceiling: widening is the broker host's
([06](../design/06-broker-protocol-and-grants.md#who-can-change-it)). The tunnel may create a connection at most at
the broker's `creation_cap`. Someone whose broker runs on another host and who wants to manage everything from the
web admin therefore has to delete and recreate a connection, or go to that host, to let an agent write where it only
read. [ADR-0039](0039-broker-management-modes.md) built modes and locks with `remote` kept at today's rule, and left
remote widening to this decision.

## Decision

1. **In `remote` mode the tunnel may widen an existing connection's ceiling up to the remote cap** (today's
   `creation_cap`, which now bounds remote widening too), without a broker-verified confirmation. `confirmed` allows
   the same only with an owner's change statement the broker verifies; `local` allows none.
2. **Never above a lock.** No tunnel change, in any mode and with any confirmation, takes a ceiling above a lock
   ([ADR-0039](0039-broker-management-modes.md) §3 and §4) or touches a fully locked connection.
3. **Host-set ceilings are locks.** `kelso-broker ceiling apply`, `connection add` and every host narrowing write a
   lock at the ceiling they set, unless the operator passes `--no-lock`. A tunnel narrowing writes no lock, so the
   gateway may widen back, up to the cap and any lock, what it narrowed itself.
4. **Upgrading changes nothing that exists.** The release that brings remote widening writes a frozen lock on every
   connection that exists at the upgrade, in the same store transaction that records in the `management` object that
   remote widening is on. Until that marker is there the tunnel widens nothing, so a failed upgrade fails closed.
   Frozen locks written this way don't count toward ADR-0039's limit of 1000 locks. At every start, a connection
   whose current ceiling came from a host change (per the change log's source) and has no lock gets one, so a ceiling
   set on the host by an older broker after a downgrade is still kept.
5. **Shipped together.** Remote widening, host-set-ceiling locks and the frozen locks ship in one broker release. A
   gateway sends a widening only to a broker that reports the marker; an older broker refuses it
   (`widening_requires_local`), as today.
6. **The gateway asks before it widens.** A widening from the web admin is a workspace widening as any other: a fresh
   step-up, or an admin window ([27](../design/27-platforms-and-tenancy.md#admin-step-up-lifetime)), and an audit
   entry; the broker's change log records it with source `tunnel`.

## Consequences

- People manage ceilings from the web admin within what the operator put in the cap, without visiting the host.
- **One v1 property weakens, only in `remote`:** a compromised gateway can widen, up to the cap, a connection whose
  ceiling the host never set. Before, it could only create a new connection at the cap for an account no connection
  holds. It still can't exceed the cap, lift a lock, move an account pin or touch a host-set ceiling. 04 and 06 carry
  the caveat; operators who want the v1 property choose `confirmed` or `local`, or keep the cap read-only, which is
  the default.
- The broker keeps more locks, and the host's `ceiling apply` changes meaning: it now also writes a lock. The upgrade
  note says so and names `--no-lock` and `kelso-broker lock clear`.

## Alternatives considered

- **Keep today's rule in `remote`, widening only in `confirmed`.** Safer against a compromised gateway, but everyone
  who wants to manage a broker remotely must set up broker-verified confirmations first. Rejected: the cap is already
  the operator's statement of what the gateway may do.
- **Widening without a cap.** Rejected: nothing on the host would bound a compromised gateway.
- **Frozen locks only, without host-set ceilings as locks.** Rejected: a ceiling the operator narrowed on the host
  after the upgrade could be widened back through the tunnel.
