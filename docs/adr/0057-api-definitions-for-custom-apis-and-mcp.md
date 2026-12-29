# ADR-0057: Custom APIs and MCP servers become hash-pinned API definitions, reviewed in bulk and accepted by the broker with the owner's confirmation

- Status: proposed; not built yet, except that a vendor MCP tool is pinned by the hash of its definition
- Date: 2026-12-09
- Deciders: owner, maintainers
- Related: [31 Custom APIs](../design/31-rules-and-reach.md#custom-apis-end-to-end),
  [31 Custom MCP servers](../design/31-rules-and-reach.md#custom-mcp-servers),
  [09 Data-defined ops and imports](../design/09-connectors.md#data-defined-ops-and-imports),
  [ADR-0018](0018-connectors-code-plus-manifest.md), [ADR-0038](0038-owner-confirmed-connection-specs.md)

## Context

09 foresees OpenAPI import into candidates, GraphQL and gRPC later, and tier-2 MCP tools classified by an admin. It
doesn't say where the accepted classification lives so that the broker can enforce it, how a person reviews hundreds
of candidates, or how MCP annotations, which a server may lie about, are used.

## Decision

1. Every import (OpenAPI 3.x, GraphQL SDL or introspection, observed GraphQL documents, gRPC descriptors on request
   in R6, an MCP server's tool list) produces candidates in one **API definition**: a data-defined manifest with ops,
   patterns and a field map, pinned by the SHA-256 of its JCS form.
2. Candidates carry a **proposed** class from the protocol default and names; MCP annotations only prefill. The review
   is one table with bulk accepts; what isn't accepted stays unknown.
3. The broker holds the definition. Installing or loosening it is accepted from the local operator or over the tunnel
   with an owner confirmation verified against the passkeys the broker pinned, within the creation cap and locks;
   tightening applies at once.
4. MCP tools of any tier are classified like any op by whoever adds the server; no tier caps them. Unclassified tools
   follow the unknown-requests setting. A changed tool definition is blocked until reviewed.
5. Data-defined writes take whatever class the owner gives them. A re-import shows a diff and blocks changed ops
   (`definition_changed`).

## Consequences

- One path for every structured format; gRPC needs a transcoder in the gateway, not a new model.
- The broker's manifest router grows to per-connection definitions.
- A team can import a few endpoints and leave the rest to the unknown-requests setting.

## Alternatives considered

- **Definitions only in the gateway**: the broker would trust the gateway's word that a `POST` is a read.
- **Local-operator install only**: safe, but the owner can't add an API from the admin.
- **Trusting `readOnlyHint`**, or caps per tier (vendor tools at most *Ask me*): the first trusts the server, the
  second is a special case where the owner's classification already decides.
