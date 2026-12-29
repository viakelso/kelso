# ADR-0004: Separate the credential broker from the gateway from day one

- Status: accepted
- Date: 2026-12-05
- Related: [02 architecture](../design/02-architecture.md),
  [06 broker protocol](../design/06-broker-protocol-and-grants.md)

## Context

When one process holds the encryption key, opens credentials and returns plaintext to its own callers, everything is
in one trust domain: a bug anywhere in policy, MCP handling or the admin API could expose every credential. Mature
products separate the secret holder from the caller: brokered vs injected credentials, secretless brokers,
integration proxies that inject tokens, and coordination servers that never hold private keys.

## Decision

Two components:

- **Broker**: small; holds encrypted credentials; performs the outbound call itself; never returns secrets; acts
  only on grants signed by the gateway, within its own local ceiling.
- **Gateway**: holds no credentials; does client auth, policy, approvals, the content pipeline, routing and audit.

The split is a process and network boundary in every deployment, including the smallest self-hosted install.

## Consequences

- The broker is a small TCB to review, fuzz and later attest. It is a separate Go module with an allow-listed
  dependency set.
- The broker can run where the key owner wants ([ADR-0005](0005-broker-dials-out.md),
  [ADR-0016](0016-one-architecture-many-placements.md)).
- Every outbound call crosses a protocol boundary: added latency (sub-millisecond locally) and a protocol to version.
- What touches a credential belongs in the broker: OAuth refresh, leak scanning and the tier-2 egress swap. Error
  mapping stays in the gateway.

## Alternatives considered

- **A module boundary inside one process:** cheaper, but no isolation from memory-level bugs, no separate placement,
  nothing to attest.
- **An external secrets manager** (Vault/OpenBao) that hands secrets to the gateway: the gateway would still see
  plaintext.
