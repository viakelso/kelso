# ADR-0003: Apache-2.0, DCO, a never-relicense pledge and a trademark policy

- Status: accepted
- Date: 2026-12-05
- Related: [15 open vs cloud](../design/15-open-vs-cloud.md#promises)

## Context

kelso asks people to trust it with their credentials and data. Trust needs a license that security reviewers and
procurement accept without discussion. The history of open-core projects shows that lasting damage came from
**changing** licenses and taking away rights (Terraform → OpenTofu, Vault → OpenBao, Redis → Valkey), not from the
starting license. Peer MCP gateways are almost all MIT or Apache-2.0.

## Decision

- License all published code Apache-2.0. Its explicit patent grant matters for protocol and crypto code.
- Contributions under the Developer Certificate of Origin (sign-off). No CLA.
- Publish a pledge: never relicense released code, never move an open feature to a paid offering, no closed
  security feature.
- Publish a trademark policy for the name and logo.

## Consequences

- Anyone, including competitors, may host kelso. The project's moat is operations, provider relationships
  (verified OAuth apps), team features and models, not the code.
- Without a CLA, the project can't sell license exceptions or relicense. That is intended.
- The trademark policy is what prevents confusing hosted clones.

## Alternatives considered

- **AGPL-3.0 (+ CLA):** deters hosted clones while staying OSI, but is banned by many corporate policies for
  components in the data path.
- **FSL / BSL / ELv2:** not open source. They weaken "verify it yourself", and foundations and distributions
  avoid them.
- **MIT:** no patent grant.
