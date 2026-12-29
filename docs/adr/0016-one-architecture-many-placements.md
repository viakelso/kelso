# ADR-0016: One architecture, many placements

- Status: accepted
- Date: 2026-12-05
- Related: [03 deployment and topology](../design/03-deployment-and-topology.md)

## Context

Users range from a solo developer on a VPS to companies with private networks. Separate products for
each would diverge and double the testing.

## Decision

All deployment modes are placements of the same components: fully self-hosted (P1), run by a host (P2), and hybrid
with brokers at the user (P3). One workspace can mix broker placements. No code branches on the mode. The
differences are configuration, plugin endpoints and `KeyWrapper` backends. The design publishes, per placement,
exactly which party can see which data.

## Consequences

- Multi-tenancy, broker routing and signed config are part of the open code from the start.
- The data-visibility table is a contract: features that would change it need an ADR.
- Testing covers placements through configuration in the end-to-end suite.

## Alternatives considered

- **Separate hosted and self-hosted editions:** drift; weaker trust story.
- **Hybrid as an exception for large companies:** keeps "keys stay home" away from the users who most want it.
