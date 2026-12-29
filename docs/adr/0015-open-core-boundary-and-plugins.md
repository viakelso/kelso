# ADR-0015: Open data plane; closed code only behind open interfaces

- Status: accepted
- Date: 2026-12-05
- Related: [15 What is open](../design/15-open-vs-cloud.md)

## Context

The project exists to earn trust and to be useful to solo developers and small teams. Someone may also build closed
software around it, such as a hosted service. Common failure modes of open core are drift (features that exist only in a
private fork), security fixes in private mirrors, and "community editions" that are weaker.

## Decision

- Everything that touches credentials or data or makes security decisions is open: gateway, brokers, connectors,
  tokens and auth, policies, approvals, the audit log, the content-pipeline framework and rule-based filters, the
  full public API, SDKs, webhooks, app registration, and teams.
- A hosted service runs the **same signed images unmodified**. Closed code is only a client of the public API, or a
  separate service behind an open extension interface. Adapters for key services (`KeyWrapper`, `Signer`) are open,
  because they touch keys.
- Each extension point has a Go interface, an open built-in default and an open remote adapter speaking a public
  protocol.
- No security feature is closed.

## Consequences

- "The data plane is 100 % Apache-2.0" is true by construction, and a host's claims can be checked against published
  digests.
- Every hook that closed code needs must first be added here, in public, behind an interface.
- Plugin calls cross a process boundary: they need latency budgets, timeouts and declared failure modes.

## Alternatives considered

- **`ee/` directory with a source-available license:** cheaper, but makes the data plane mixed-license.
- **Build tags or a private submodule:** two builds; a hosted binary would not be the open binary.
- **Private fork:** drift and loss of trust.
