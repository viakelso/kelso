# ADR-0038: Let the broker accept configured-host connections from the gateway on well-known hosts or with an owner passkey it pinned

- Status: accepted; amends [ADR-0022](0022-broker-verified-approvals-later.md) §4
- Date: 2026-12-07
- Deciders: owner, maintainers
- Related: [26 Owner-confirmed connections](../design/26-owner-confirmed-connections.md),
  [06 Who can change it](../design/06-broker-protocol-and-grants.md#who-can-change-it), [06 Approver pins and remote
  changes](../design/06-broker-protocol-and-grants.md#approver-pins-and-remote-changes),
  [ADR-0022](0022-broker-verified-approvals-later.md) (amends §4 and its consequence "no approver pins and no
  WebAuthn parser in v1")

## Context

In v1 a connection whose fence takes config (Jira, GitLab, Mattermost) can only be created by the broker host's
operator, so that a compromised gateway can't point a credential at a host of its choosing. The admin's form for a
new connection therefore can't add these services at all, and the owner requires that adding accounts be possible
calmly from the admin. The later broker-verified approvals design already foresees "creating a connection with a
configurable fence" through change statements signed by pinned approvers.

## Decision

1. A manifest config field may declare `well_known` host patterns run by the provider itself (`*.atlassian.net`,
   `gitlab.com`). The broker creates a connection whose fence config matches them over the tunnel, like a connector
   without config: clipped to the creation cap.
2. Any other configured host is created over the tunnel only with an **owner confirmation**: a WebAuthn assertion
   over `SHA-256("kelso-connection-v1" ‖ statement)`, where the statement carries the exact connection record, the
   tenant, the broker and a ≤ 10-minute window. The broker verifies it against **approver keys it pinned** (the
   owners' passkeys with the RP ID and origin), in `ChangeProposal` fields 3 and 4, which were reserved for change
   statements.
3. Approvers are pinned at join from `RegisterResult`, and re-pinned or cleared only by the local operator
   (`kelso-broker approvers show`, `approvers pin --expect <digest>`, `approvers clear`), from the gateway's current
   offer, which the running broker asks for (`ApproversRequest`) rather than keeping the one from `Welcome`. A pin
   names the exact set by its digest; removing a passkey or an owner in the admin does not unpin it at brokers.
4. The broker gains a WebAuthn **assertion** verifier, `pkg/passkey`, shared with `pkg/evidence`. `pkg/evidence`
   itself stays forbidden in the broker.
5. Moving an existing connection to another host stays impossible over the tunnel, confirmed or not.

## Consequences

- Owners add Jira Cloud and GitLab.com connections with the usual step-up, and self-hosted ones with one passkey
  touch, then put the credential as before. `kelso-broker connection add` is unchanged.
- A compromised gateway still can't create a self-hosted connection on its own. While it serves the admin page it
  can deceive an owner who is adding one into confirming another host: the passkey signs an opaque hash ([06
  Approvers the gateway doesn't
  serve](../design/06-broker-protocol-and-grants.md#approvers-the-gateway-doesnt-serve)). This is the same trust as
  a token pasted in the admin, and the design note states it where the form is.
- The broker's TCB grows by an assertion parser (no attestation, three algorithms). `scripts/brokerdeps.sh` keeps
  refusing `pkg/evidence`.
- Brokers that joined earlier need `kelso-broker approvers show` and `approvers pin --expect <digest>` once.
- A lost or removed owner passkey stays pinned at every broker until its operator re-pins or clears.

## Alternatives considered

- **Keep host-only creation**: fails the owner's requirement.
- **Trust the gateway's step-up**: the step-up challenge is an HMAC under the gateway's session key; the broker can't
  verify it, so a compromised gateway could forge it. Rejected.
- **Allow-list of hosts set on the broker host ahead of time**: still a host operation for every new server.
- **An approver the gateway doesn't serve (CLI over CTAP2, a broker-served page)**: closes the deception gap above
  but needs the reachability and client work deferred by ADR-0022. Left for the broker-verified approvals feature;
  the statement format and pins built here are its first part.
- **Trust on first use of the gateway's approver offer**: a gateway compromised at any later time could pin itself.
  Pins come only from the join or a local command.
