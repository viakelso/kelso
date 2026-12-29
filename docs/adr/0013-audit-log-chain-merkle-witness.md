# ADR-0013: Per-tenant audit log: hash chain, Merkle checkpoints, witnesses

- Status: accepted
- Date: 2026-12-05
- Related: [12 audit log](../design/12-audit-log.md)

## Context

A hash chain with checkpoints under an HMAC is the simple design, but an HMAC can be verified only by its key
holder. Users of a hosted service, and teams wary of their own admins, need to verify that history was not rewritten
or forked, without trusting the operator. Witnessed transparency logs (Certificate Transparency, Go's checksum
database, Sigstore) solve exactly that.

## Decision

- One log per tenant. Entries carry salted commitments of redacted JSON. Each entry chains to its predecessor.
- Leaves form an RFC 6962 Merkle tree (tiles per C2SP tlog-tiles).
- Checkpoints in the C2SP signed-note format, signed with an Ed25519 tenant log key through `KeyWrapper`.
- Witnesses cosign via C2SP tlog-witness. `kelso-witness` is open, and anyone can run one.
- Brokers keep their own receipt logs, which are reconciled against the gateway log.
- Erasure removes an entry's body and salt but keeps its commitment.

## Consequences

- Inclusion and consistency proofs are logarithmic. Witnesses don't need the entries.
- Personal data can be erased without breaking verification.
- More moving parts than a chain: tile storage, checkpoint scheduling, witness submission.
- Restores from older backups show as an audit gap that an admin must acknowledge.

## Alternatives considered

- **Hash chain + HMAC checkpoints:** no third-party verification.
- **Chain only, with asymmetric checkpoints:** witnesses would need full replays to check consistency.
- **An external ledger or blockchain:** heavy, and with no benefit over witnessed logs.
