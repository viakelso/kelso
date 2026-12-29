# ADR-0014: Content pipeline with a separate screening service; taint by provenance

- Status: accepted
- Date: 2026-12-05
- Related: [10 content pipeline](../design/10-content-pipeline.md), [07 taint gate](../design/07-policy-model.md#taint-gate)

## Context

Detectors don't stop adaptive prompt injection. Architectural limits do: Rule of Two, CaMeL, FIDES. Agents need to
know when data was removed, or they guess. Secrets, one-time codes and personal data must not reach agents' model
providers. Detection needs CPU and models with different scaling and failure modes than the gateway.

## Decision

- A synchronous screening service (`kelso-screen`) returns findings only (offsets, kinds, scores). It caches
  context-free detector results keyed by text hash and every relevant version.
- The gateway decides and transforms: field maps per connector, unmapped long strings still screened,
  drop/mask/hash/pseudonymise/withhold, explicit markers (`[kelso:removed otp]`, `[PERSON_1]`), a machine-readable
  `screening` block, forged-marker escaping, random-keyed untrusted delimiters, and the pseudonym vault encrypted under
  tenant keys.
- Layers: rules → small local classifier → LLM judge (escalation only), each behind an open interface.
- **Taint by provenance:** reading from an untrusted author taints the work session, and policy gates outward
  writes. Scores can raise taint, never lower it. Failures count as unscreened (high taint) and filters fail closed.

## Consequences

- The protection holds even with no classifier at all. Models add friction and signal.
- Withholding is per field, so the rest of the data stays usable. A release flow turns false positives into an
  approval instead of a dead end.
- The screening service is another process to run (small with rules only).

## Alternatives considered

- **Detectors in the call path as the gate** (most gateways): bypassable, and over-defensive on security discussions.
- **Silent filtering:** agents fabricate.
- **Cloud screening APIs:** content would leave the deployment. Allowed only as an explicit plugin choice.
