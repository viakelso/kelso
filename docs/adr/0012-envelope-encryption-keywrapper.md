# ADR-0012: Per-tenant envelope encryption behind a KeyWrapper interface

- Status: accepted
- Date: 2026-12-05
- Related: [11 key hierarchy](../design/11-data-model-and-keys.md#key-hierarchy)

## Context

Database encryption at rest protects disks, not queries. The gateway must hold some secrets (approval inputs,
pseudonym values, webhook secrets) and signing keys. A key interface that exposes raw key bytes, or derives purpose
keys with HKDF, can't be backed by a KMS.

## Decision

All key use goes through `KeyWrapper` (wrap, unwrap, sign a message, public, MAC, current, rotate, disable, schedule
destroy). No method returns key bytes. Signing takes the message, not a digest, because the signing keys are pure
Ed25519. One KEK per tenant per purpose, a fresh AES-256-GCM DEK per record version, and length-framed associated
data binding purpose, tenant, table, row, field and version. Open backends: local keyring file, PKCS#11,
OpenBao/Vault transit. Cloud KMS adapters (AWS, GCP, Azure) sit behind the same interface and are open too. Azure
Key Vault has no Ed25519, so on Azure the signing keys use another backend. The gateway's and the brokers' keys are
separate, with separate KMS identities.

## Consequences

- Crypto-shredding by tenant becomes possible. A leaked dump or RLS bug yields ciphertext.
- Signing keys (token, grant, audit) can live in KMS/HSM and never be exported.
- A DEK cache is needed to keep KMS calls down. It is a short-lived memory cache.

## Alternatives considered

- **Transparent data encryption:** doesn't protect against query-level access.
- **One global key:** no tenant isolation in the key hierarchy, no per-tenant shredding.
