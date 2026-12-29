# ADR-0001: Record architecture decisions

- Status: accepted
- Date: 2026-12-05
- Related: [template](template.md)

## Context

kelso is security-critical open source. Users, auditors and contributors need to know not only what the design
is but why. Decisions that are hard to reverse (formats, protocols, boundaries, licensing) must not be relitigated
from scratch every time someone new joins.

## Decision

Keep Architecture Decision Records in `docs/adr/`, one file per decision, numbered, using [the template](template.md)
(Context, Decision, Consequences, Alternatives). An ADR is written for any change that alters a trust boundary, a
wire or storage format, a public API stability promise, a dependency of the broker, or the open/closed boundary. ADRs
are immutable once accepted, except for status. A later ADR supersedes an earlier one.

## Consequences

- Design documents in `docs/design/` describe the current design. ADRs explain how it got there.
- Pull requests that need an ADR are not merged without one
  ([engineering standards](../design/17-engineering-standards.md#security-review)).

## Alternatives considered

- Design docs only: the reasons get lost when documents are edited.
- An external wiki: not versioned with the code, not reviewable in pull requests.
