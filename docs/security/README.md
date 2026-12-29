# Security documents

For operators and reviewers. The design's threat model is [04](../design/04-threat-model.md); how to report a
vulnerability is in [SECURITY.md](../../SECURITY.md).

- [Signing keys: threat model](signing-keys.md): what each signing key lets its holder forge, where it can be
  stolen, and what ends it ([ADR-0047](../adr/0047-signing-keys-behind-a-signer.md)).
- [Runbook: gateway host compromised](host-compromise.md): what to rotate, in what order (infrastructure
  credentials, root key, identity key, signing keys, MAC and data keys, brokers and CLIs, credentials and secrets).
