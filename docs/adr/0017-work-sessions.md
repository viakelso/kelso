# ADR-0017: Taint and pseudonyms attach to kelso work sessions, not MCP sessions

- Status: accepted
- Date: 2026-12-05
- Related: [05 work sessions](../design/05-identity-and-tokens.md#work-sessions); extended by
  [ADR-0063](0063-an-app-outlives-its-work-session.md) (an app's session goes on)

## Context

Taint and pseudonyms need a scope: one agent's work on one task. MCP session ids look like one, but the MCP
2026-07-28 revision removed protocol-level sessions (`Mcp-Session-Id` and the initialize handshake). Non-MCP
clients (REST, SDK, CLI) never had MCP sessions anyway.

## Decision

A **work session** is created with an agent's token family (token exchange with `kelso_session=new`) or explicitly
through the API. Every token in the family carries its `wsid`. Taint, the confidentiality high-water mark, issued
pseudonyms and withheld items attach to it. Child families may inherit a parent's session. Bearer/PAT clients get
one implicit session per token per day.

Sessions can be created only by users and devices (and by apps that policy allows). Families minted from agent tokens
must inherit their parent's session. A family can join only a session created in its own lineage. Families can start
tainted. These rules stop agents from laundering taint by minting a clean session, and stop one lineage from using
another's pseudonym labels.

## Consequences

- Taint works the same across MCP, REST and CLI, and survives MCP transport changes.
- Agents that want separate taint per task must mint separate token families. `kelso agent token` does this by
  default.
- Coarse sessions for bearer clients mean more taint than necessary. That is acceptable, and the docs steer to the shim.

## Alternatives considered

- **MCP session id:** gone in the current revision.
- **Per-request taint only:** loses the "after reading X" property that the taint gate exists for.
