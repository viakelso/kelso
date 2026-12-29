# ADR-0009: Own rule model with CEL conditions and four outcomes

- Status: accepted
- Date: 2026-12-05
- Related: [07 policy model](../design/07-policy-model.md)

## Context

Policies must decide per operation, per argument and target, per principal, level and session state, with outcomes
beyond permit/deny: a human approval (`ask`) and a judge (`ask_judge`). Users must be able to read and edit them.
Candidates: OPA/Rego, Cedar, CEL alone, an own model.

## Decision

An own rule model: structured matchers (connection, tier, op, effects, flow roles, targets, args comparisons,
principal, session) plus optional CEL `when` conditions, type-checked at save and cost-limited at runtime. Outcomes
`allow`, `deny`, `ask`, `ask_judge`, combined by "most restrictive wins" (deny > ask > ask_judge > allow), then a
built-in floor, a taint gate and hard invariants that only lower outcomes. Default deny. Versioned, with dry-run
replay and explain.

## Consequences

- The common cases are forms in a UI. The rare cases are CEL. The extra outcomes are first-class.
- No formal analysis at runtime. An optional Cedar export can prove "only narrows" offline later.
- The evaluation order is a security contract and is property-tested.

## Alternatives considered

- **Rego:** any outcome is possible, but it is hard for users to author and opaque when generated.
- **Cedar as the core:** best analysis, but permit/forbid only, and `cedar-go` lagged the Rust core.
- **CEL alone:** an expression language without a policy frame.
