# ADR-0018: Connectors are gateway-side code plus a manifest that the broker also enforces

- Status: accepted
- Date: 2026-12-05
- Related: [09 connectors](../design/09-connectors.md)

## Context

Operation code (input mapping, projections, previews, canonicalisation) is large and changes often. It doesn't
belong in the broker TCB. But the broker must independently know where a credential may go and which routes are
reads or writes, or a compromised gateway (or a malicious connector) could make it send any request.

## Decision

Each connector = a declarative, versioned **manifest** (auth variants, fences, partitions, op routes with kind,
effects and flow roles, webhook schemes, field maps, rate groups), loaded by both gateway and broker, plus **Go
code** that runs only in the gateway and reaches the network only through `ctx.Do` (which attaches grants).
Third-party connectors are data-defined (manifest-only) in v1. WASM components (`wazero`) are planned for later.

## Consequences

- The broker checks route, kind and effects against the manifest for every request, whatever the grant claims.
- Manifests and code must agree. A conformance kit enforces it (lint, fence coverage, read safety).
- Dynamic third-party code waits for WASM. The long tail uses data-defined ops or sandboxed MCP servers meanwhile.

## Alternatives considered

- **Connector code in the broker:** large TCB.
- **No manifest at the broker:** the broker would trust the gateway's classification.
- **Go plugins (`plugin` package):** fragile, platform-limited, and against unmodified images.
