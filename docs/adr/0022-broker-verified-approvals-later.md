# ADR-0022: v1 approvals live in the gateway; broker-verified approvals come later for the hybrid placement

- Status: accepted; §4 amended by [ADR-0038](0038-owner-confirmed-connection-specs.md)
- Date: 2026-12-06
- Related: [06 later: broker-verified
  approvals](../design/06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement),
  [06 broker-local state](../design/06-broker-protocol-and-grants.md#broker-local-state-and-the-trust-boundary),
  [04 compromised gateway](../design/04-threat-model.md#compromised-gateway),
  [ADR-0007](0007-broker-verified-approval-evidence.md)

## Context

The design review found that approval evidence wasn't bound to what the human saw. A passkey signs an opaque hash, and
the pages that rendered approval statements and computed that hash were served by the gateway. A compromised gateway
could show one statement and get a signature over another, so broker-verified evidence was much weaker than claimed.

Two fixes were written up: an independent approver client, and a page served by the broker itself. A first decision
put the broker page, the CLI approver and a configurable broker floor into v1. The owner then judged the floor, the
page and the reachability work (loopback, private listeners, a relay) too complex for v1, which runs one tenant with
the gateway and broker usually on the same host.

## Decision

1. **v1 approvals live only in the gateway**: the web UI and the CLI. There is no broker floor, no broker approval
   page and no relay in v1. The broker checks grants, its ceiling, the fence and the account pin, but no human
   approval.
2. **The seam stays.** The grant keeps an optional `appr` field for evidence, and the broker's verification order
   keeps step 9 for checking it. Protocol field and frame numbers for approval offers, evidence reports and change
   statements are reserved. A v1 broker refuses a grant that carries `appr` (`evidence_unsupported`).
3. **Broker-verified approvals are a later feature** for the hybrid placement (P3), roadmap phase R5. In
   their simplest form:
   - **no policy layer at the broker**, only one setting per connection or broker-wide:
     `require_evidence: none | critical | writes`. It reuses the risk class that connector manifests already declare
     per operation (`critical` = destructive, money, security or irreversible effects);
   - evidence is signed in an **approver whose code the gateway doesn't serve** and which renders from the exact bytes
     it hashes: a CLI approver, a page served by the broker, or an independent open approver app. Which one is built
     is decided when the feature is scheduled;
   - each action is still approved exactly once: the gateway routes covered approvals to that approver, and the
     evidence also settles the gateway's approval;
   - the statement format, binding and consumption rules are kept in 06 so the feature doesn't start from zero.
4. **In v1, widening broker-local state is local-operator only.** Fence-shaping config, moving the account pin,
   installing third-party manifests, raising ceilings and destroying a credential need `kelso-broker` on the broker
   host. The gateway can create connections with fixed fences, put sealed credentials, start OAuth, and narrow.

## Consequences

- **The threat model says it plainly.** In v1 a compromised gateway can't read or exfiltrate credentials, can't move a
  fence or swap a connection's account, but **within fences and ceilings it can execute actions through the broker**,
  reads and writes alike. Broker-verified approvals close that later. Until then, the ceiling (`access`, `ops`,
  `raw`, `mcp`) is the control that limits it.
- The broker keeps no HTTP server, no approver pins and no WebAuthn parser in v1. Its TCB is smaller.
- The approval UX in v1 is one surface: the web UI inbox and `kelso approvals`. Phone approvals use the web UI.
- When the feature lands, the gateway has to route covered approvals to the approver. Nothing in v1 grants or audit
  entries needs to change: `appr`, `dh` and receipt `aid` are already in the formats.

## Alternatives considered

- **Broker page, CLI approver and a configurable floor in v1** (the first version of this ADR): stronger against a
  compromised gateway, but it adds a server, a page, approver pinning and reachability to the broker before anyone
  runs the hybrid placement. Deferred, not rejected.
- **Keep gateway-served approvals as broker evidence:** rejected, because a deceiving gateway defeats it.
- **Full policy evaluation in the broker:** rejected. It would move rules, identity and taint into the broker TCB.
