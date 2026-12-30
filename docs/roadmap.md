# Roadmap

What kelso plans after its first public release, in rough order. Nothing here has a date, and an item may change or be
dropped. What each release contains is in the [changelog](../CHANGELOG.md).

## 1.0

- Witnesses: independent parties that cosign the audit log's checkpoints
  ([12](design/12-audit-log.md)).
- `kelso audit reconcile` remembers for each broker where the next comparison must start (`next_since`), so that the
  person who runs it doesn't have to ([12](design/12-audit-log.md)).
- An external security audit of the broker, the formats, the token service and workspace isolation, with its report
  published.
- API `v1` marked stable, with its stability levels enforced in CI.
- Tested backup and restore drills, and alert rules.

## After 1.0

- **Apps:** Client ID Metadata Documents, pushed authorization requests, token introspection and a TypeScript SDK
  ([13](design/13-public-api-and-integrations.md)).
- **Your own APIs:** definitions imported from OpenAPI, GraphQL or an MCP server, and staged sign-in flows
  ([31](design/31-rules-and-reach.md)).
- **MCP servers in a sandbox,** with their network access through the broker ([09](design/09-connectors.md)).
- **Content:** pseudonyms and confidentiality labels ([10](design/10-content-pipeline.md)).
- **Events:** webhooks from services and to apps ([23](design/23-events-and-watches.md)).
- **Teams:** accounts, roles and removal driven by the identity provider, and verified domains
  ([14](design/14-team-mode.md), [29](design/29-workspaces-and-teams.md)).
- **High availability:** several gateway instances, and several brokers in a group ([02](design/02-architecture.md)).
- **Approvals the broker verifies itself,** for a gateway and a broker run by different parties
  ([06](design/06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement)).
- **More mail services,** beyond Gmail and IMAP ([32](design/32-mail.md)).
- **A single binary** for a laptop or a small board, without Postgres.

## Known limits

- One gateway process per database ([its limits](../gateway/cmd/kelso-gateway/README.md#limits)).
- One broker per broker group.
- On Windows the broker doesn't check the access list of its state file
  ([06](design/06-broker-protocol-and-grants.md)).
- An agent's token can be narrowed to connections, not to a target inside one, such as a repository.

## Phases in the design documents

The design documents name the phase a part belongs to:

| Phase | What it covers |
|---|---|
| R0 | foundations: formats, build and test setup |
| R1 | the core path for one person: connections, policy, approvals, audit |
| R2 | events, more connectors, registered apps, content controls, sign-in through an identity provider, teams, signed releases |
| R2b | the first public release (0.x) |
| R3 | [1.0](#10) |
| R4 | [after 1.0](#after-10): apps, your own APIs, sandboxed MCP servers, more content controls, high availability |
| R5 | a gateway and a broker run by different parties, with approvals the broker verifies |
| R6 | later reach, on request, such as gRPC |
