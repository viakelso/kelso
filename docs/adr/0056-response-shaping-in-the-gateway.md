# ADR-0056: Shape responses of every tier with the gateway's data rules, opt-in, with visibility per consumer group; the broker only scans for its secrets and, later, hard-redacts for the hybrid placement

- Status: proposed; not built yet
- Date: 2026-12-09
- Deciders: owner, maintainers
- Related: [31 Shape](../design/31-rules-and-reach.md#shape), [10 Content pipeline](../design/10-content-pipeline.md),
  [ADR-0014](0014-content-pipeline-and-taint.md), [06 Outbound](../design/06-broker-protocol-and-grants.md#outbound)

## Context

Masking today is configured through connector field maps and data rules on typed op outputs; profiles are stored but
not interpreted, and the production masking guard (`masking_required`) is reserved but not built. People need
response shaping for every connection (drop, full and partial masks, keyed hashes, format-preserving pseudonyms; per
connection, op and field pattern; detectors) as an opt-in feature, with one simple way to say which apps, agents and
devices see what. Proven systems split detection from transformation (Presidio), offer character masks, keyed hashes
and FFX format-preserving encryption (Google Sensitive Data Protection), and express partial responses as field
paths (Google AIP-157/161).

## Decision

1. Data rules apply to the projected output of every tier: typed, imported, raw HTTP and GraphQL, MCP tool results
   and the watch events built from them. Nothing is hidden by default, in any workspace or environment.
2. `match.path` takes globs (`*`, `**`, `[*]`, `{a,b}`) and `match.except`; `mask` takes `style: full | partial`;
   `pseudonymize` takes `style: format` (FF1, keyed per workspace and domain); `hash` stays a keyed HMAC. The
   precedence of 10 is unchanged. Profiles become named rule sets; kelso ships `personal-data`, off until turned on.
3. **Consumer groups**: the person groups agents, apps and devices by trust (`people` and `others` built in). Each data
   rule's `visible` says per group `always`, `never` (the default) or `on_request`. Groups and `visible` are policy:
   widening them is a loosening with a touch. A request to reveal is an approval decided like any other; once approved,
   that caller receives the value once. `visible` replaces `match.principal` in data rules and the question of who may
   reveal pseudonyms.
4. The masking guard (`masking_required`) is a setting, `masking.require`, that the person turns on per connection
   or environment; `env: prod` alone implies nothing.
5. Shaping runs in the **gateway**, which holds policy, session, taint, the vault and the screening service and
   already relays the plaintext. Taint is computed after shaping. No renaming or adding of fields.
6. The **broker** keeps the leak scan of its own secrets and gains, with the hybrid placement (R5), an optional
   keyless **hard redaction** in the ceiling (drop or full mask by path; card, IBAN and secret detectors).

## Consequences

- One mechanism hides first-party, custom and MCP data, and one mechanism says who sees it.
- Reveal requests add a kind of approval to the inbox, and the gateway keeps originals of on-request values for the
  rule's `ttl` in the vault.
- A gateway operator still sees what it shapes; only the hybrid hard redaction keeps data from a gateway someone else
  runs.

## Alternatives considered

- **Hiding by default** (per workspace type, or always for production): extra conditions in code and UX; the owner
  chose opt-in.
- **Separate settings for reveal, detokenisation and per-principal rules**: three mechanisms for one question.
- **Shape at the broker**: needs policy, sessions and keys in the broker's TCB
  ([ADR-0004](0004-separate-broker-and-gateway.md)).
- **Transformers that rename or add fields** (Kong, Apigee): unstable shapes, and added text could pass as service data.
