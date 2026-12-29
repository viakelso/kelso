# ADR-0055: Classify every request into an action or an unknown request, then decide and shape it the same way for every tier

- Status: accepted; API definitions and gRPC are not built yet
- Date: 2026-12-09
- Deciders: owner, maintainers
- Related: [31 Rules and reach](../design/31-rules-and-reach.md),
  [30 Categories](../design/30-agent-permissions.md#categories), [07 Policy model](../design/07-policy-model.md),
  [ADR-0009](0009-policy-rules-with-cel.md), [ADR-0044](0044-agent-permissions-by-category.md) (amends its rule that
  categories reach manifest ops only)

## Context

kelso reaches services through typed ops, data-defined and imported ops, raw HTTP and GraphQL, sandboxed MCP servers
and vendor MCP servers. Permissions by category ([ADR-0044](0044-agent-permissions-by-category.md)) reach manifest
ops only: a raw request, a tier-2 tool or an imported op needs a per-action override or a hand-written rule. kelso
needs one concise rule system with settings instead of special cases: simple defaults (GET and GraphQL queries are
reads), easy overrides by pattern, and a configurable answer for requests nothing describes. Gateways that do this
well use one field vocabulary across request and response phases (Cloudflare's Rules language), a fallthrough action
for undescribed endpoints (Cloudflare API Shield), and deny-overrides with default deny (Cedar, AWS IAM).

## Decision

1. Every call passes three stages with one matcher vocabulary: **classify** (what is it), **decide** (may this agent
   do it), **shape** (what may this caller see).
2. A request is classified by the first of: an **op** whose route matches; an ordered list of **patterns** (method
   and path glob, GraphQL type and roots, MCP tool, gRPC method), each with an id, a label and a class; a
   **protocol default** (HTTP `GET`/`HEAD`, GraphQL `query`, gRPC `NO_SIDE_EFFECTS`: read; anything else, every MCP
   tool included: an unknown write in every write category). Services that write over `GET` set
   `classify: { get_reads: false }`. The service's reported edition or version never classifies.
3. **What a signed manifest or the owner classified is an action, and the categories reach it. What nobody
   classified is unknown**, decided by `permissions.unknown` (`deny` by default, `reads`, `reads_ask`) per
   workspace and service, never past the categories; exceptions are patterns (to make requests known) or rules on
   `op.known: false` (to refuse them), not a second rule list. An unknown write always needs a
   person; to run one unattended, describe it with a pattern. Connecting one's own API offers `reads` for it at once.
4. Every owner pattern or op needs the owner's touch. One looser than its protocol default (a `POST` or an MCP tool
   marked read) is a trust change: the owner's passkey and the broker's acceptance, never in setup mode. Making an
   action stricter applies at once.
5. The broker classifies with the same table from its own copy and refuses a grant whose class is looser. It doesn't
   parse GraphQL: a raw GraphQL request is a write to it unless the body is a pinned document, so read-only ceilings
   allow pinned queries only.
6. The descriptor gains `op.known`, `op.classified_by` (a pattern's id is the `op.id`), `instance`, `surface` and
   `principal.group`; evaluation order is unchanged.
7. The four categories, the unknown-requests setting and the protection against steering are the simple path. No
   presets are added; rules on call order are out of scope.

## Consequences

- Custom APIs and MCP servers join the categories once classified; every tier explains the same way
  (`kelso policy explain` names the pattern or the unknown entry).
- The broker carries patterns and API definitions: a small, data-only table in its manifest router.
- Amends 07's floor: an unmatched raw write may ask without a raw rule, and an unclassified tier-2 tool follows the
  unknown-requests setting instead of being refused.

## Alternatives considered

- **Keep per-tier rules** (raw rules, tool overrides): every new tier is a new special case.
- **Every `GET` an allowed read without a setting**: opens endpoints nobody looked at; the setting keeps it a choice.
- **Any-match classification with "most restrictive"**: a request could have several classes and labels; ordered
  first match gives one answer.
- **A string expression language** (Cloudflare style): structured matchers with CEL already serve policy
  ([ADR-0009](0009-policy-rules-with-cel.md)).
