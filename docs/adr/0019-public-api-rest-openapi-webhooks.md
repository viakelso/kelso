# ADR-0019: One public REST API (OpenAPI 3.1), RFC 9457 errors, Standard Webhooks, thin events

- Status: accepted; amended by [ADR-0030](0030-event-ingestion.md) (service events carry content screened per
  subscriber, delivered from durable queues)
- Date: 2026-12-05
- Related: [13 public API](../design/13-public-api-and-integrations.md)

## Context

The web UI, CLI, SDKs, third-party apps and hosted services all need to drive kelso. Private endpoints for
first-party clients would make every other client second-class and what a host does unverifiable.

## Decision

- One versioned REST API (`/v1`), with OpenAPI 3.1 as the source of truth, stability levels per endpoint, and
  RFC 9457 problem details with stable codes.
- MCP streamable HTTP at `/mcp` as an additional surface over the same catalog.
- Events are thin (ids, types, masked summaries) over SSE and webhooks signed per the Standard Webhooks
  specification. Subscribers fetch details with their own token.

## Consequences

- SDKs are generated plus thin hand-written auth layers. Breaking changes need `/v2`.
- Thin events mean an extra fetch, and subscribers never learn more than their token allows.

## Alternatives considered

- **gRPC/Connect for the public API:** good for services, worse for browser apps, curl users and webhooks.
- **GraphQL:** flexible reads, but complicates per-field authorisation and audit summaries.
- **Fat events with content:** leak content to subscribers with weaker rights.
