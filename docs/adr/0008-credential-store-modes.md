# ADR-0008: Two broker credential-store modes: local and gateway-sealed

- Status: accepted
- Date: 2026-12-05
- Related: [06 credential store](../design/06-broker-protocol-and-grants.md#credential-store), [11 keys](../design/11-data-model-and-keys.md)

## Context

Customer and personal brokers want credentials stored on their own host. Hosted broker pools want stateless,
horizontally scalable brokers with backups handled centrally. Both must keep the gateway unable to read credentials.

## Decision

- `local` (default outside hosted pools): an embedded store (bbolt) on the broker host, envelope-encrypted under a
  broker store KEK held through `KeyWrapper` (OS keychain, TPM, PKCS#11, OpenBao transit, or a passphrase-derived
  file key).
- `gateway-sealed` (hosted pools): ciphertext rows kept in the gateway's database, encrypted under per-tenant KMS keys
  that only the broker pool's runtime identity can use. The broker fetches ciphertext over the tunnel.
- Credentials enter the broker without the gateway seeing them: HPKE-sealed to the broker's key from the UI or CLI, a
  local prompt on the broker host, or an OAuth code exchange performed by the broker with its own PKCE verifier.
- A per-connection account pin refuses a credential or OAuth result for a different service account, and only the
  broker's local operator can move it or destroy a credential. The gateway can deliver HPKE-sealed credentials and
  start OAuth over the tunnel
  ([06](../design/06-broker-protocol-and-grants.md#who-can-change-it)).

## Consequences

- Moving a connection between broker groups is a local, broker-side export sealed to the target broker, or a
  re-connect. The gateway can't move credentials.
- `local` brokers in a group need replication between members for HA (local operator on both sides).
- Anything entered through a page the gateway serves trusts the gateway. A compromised gateway could capture a pasted
  token before sealing, seal it to a broker it enrolled, or start OAuth at such a broker. High-value credentials should
  be entered through the local prompt or local `oauth start`.
- `gateway-sealed` brokers are stateless, so the gateway could serve an older ciphertext. Signed credential heads and
  per-broker caching of the highest version reduce this, and the gap that remains is documented
  ([06](../design/06-broker-protocol-and-grants.md#credential-store)). Their receipts go to a sink the tenant chooses,
  so that reconciliation stays independent of the gateway.

## Alternatives considered

- **Only local:** hosted pools would need per-broker persistent volumes and complex backup.
- **Only gateway-sealed:** ciphertext would leave customer premises, against the hybrid promise.
- **External secrets manager only:** possible as a `KeyWrapper`/store backend later, not as the only option.
