# ADR-0007: Brokers enforce local ceilings and can verify approval evidence themselves

- Status: accepted for broker-local state and ceilings; approval evidence deferred to the hybrid placement by
  [ADR-0022](0022-broker-verified-approvals-later.md)
- Date: 2026-12-05
- Related: [06 ceiling and
  evidence](../design/06-broker-protocol-and-grants.md#broker-local-state-and-the-trust-boundary),
  [04 compromised gateway](../design/04-threat-model.md#compromised-gateway)

## Context

In the hybrid placement where brokers run at the customer and the gateway is hosted (P3), a signed grant alone means
"the hosted gateway wanted this". A compromised or malicious hosted gateway could make a customer broker do anything
its credentials allow. The broker separation must protect against that, not only against credential theft.

## Decision

**Amendment.** Item 1 is in v1, with widening by the local operator only. Items 2–4 are the later broker-verified
approvals feature ([ADR-0022](0022-broker-verified-approvals-later.md)): in v1 the broker checks no approval evidence,
and the grant keeps a reserved field for it.

1. Each broker keeps **broker-local state** that the gateway can narrow but not widen: per-connection ceilings
   (access, ops, raw and MCP tiers, personal-root binding, account pin, rates), resolved fences and the config that
   shapes them, and manifests. In v1, widening needs the broker's local operator. Later, a change statement with
   evidence from pinned approvers can also widen it.
2. (Later.) Approvers sign **approval statements** with passkeys (WebAuthn assertions whose challenge is the hash of the
   statement). The statement binds the descriptor hash, the target fields, body values by JSON pointer, the chain
   root and chain hash, one broker id, a nonce, a short expiry (≤ 10 min), a use count and, for single-request writes,
   the exact request hash. The broker consumes each statement.
3. (Later.) Approver public keys are **pinned at the broker**. The first one comes from the local operator. Later
   ones come from the local operator or from a quorum of distinct already-pinned users. Keys of one user count as
   one user.
4. (Later.) A ceiling can require valid evidence for writes or for effect classes, and evidence from the owner for
   personal connections. The broker then verifies the evidence itself before executing.

## Consequences

- In v1, a compromised gateway can make the broker act within ceilings and fences, but can't widen them, move the
  account pin or read a credential ([04](../design/04-threat-model.md#compromised-gateway)).
- Later, with evidence-required ceilings, a compromised gateway can't execute writes for which no human approved
  anything. It also can't replay an approval, and it can't use one at another broker.
- **Evidence is only as good as the page that rendered it.** The authenticator signs an opaque hash. If the gateway
  served the page that rendered the statement and computed the hash, a compromised gateway could show one statement
  and get a signature over another. So brokers will accept evidence only from an approver the gateway doesn't
  serve, which renders from the bytes it hashes ([ADR-0022](0022-broker-verified-approvals-later.md)).
- Further residual risk: body fields that are not bound, within the approved number of requests of multi-request ops.
- Reads are never evidence-gated.
- When the feature lands, brokers verify WebAuthn assertions, which adds a parser to the broker TCB. It must be
  fuzzed and kept minimal.
- Reviewer agents' decisions never count as broker evidence: only human passkeys do.
- Approver lifecycle (leave, lost passkey) must update broker pins. Narrowing updates propagate automatically.

## Alternatives considered

- **Trust the gateway's signature only:** P3 would protect keys but not actions.
- **Broker-side human approval UI as the only approval surface:** rejected, because brokers on servers have no
  humans nearby. A broker-served page remains one candidate approver for the later feature
  ([ADR-0022](0022-broker-verified-approvals-later.md)). The gateway keeps the general approval flow.
- **Threshold signatures between gateway and customer:** heavier and needs a customer online service; passkey
  evidence reuses what approvals already produce.
