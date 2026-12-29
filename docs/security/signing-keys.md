# Signing keys: threat model

What an attacker gains from kelso's signing keys, what limits it, and what ends it. The design is
[ADR-0047](../adr/0047-signing-keys-behind-a-signer.md); the key inventory is in its context section. The wider threat
model is [04](../design/04-threat-model.md), and the response to a host compromise is the
[runbook](host-compromise.md).

## What each key lets a holder forge

| Key | A holder can forge | What still stands in the way | Ends when |
|---|---|---|---|
| Token key (`token-sign`) | access tokens for any user, agent or app of the workspace, any scope | every token check reads the token family from the database: the family must exist, be live, match the token's subject, chain, level and work session, and a DPoP-bound family needs a proof by the family's own key. A forger without database write access and without a family's DPoP key can mint usable tokens only for bearer families (clients configured with `AllowBearer`), within the family's scopes | the key is out of the published set: `keys rotate-signing --purpose token-sign --revoke-previous` (within 30 s on every replica), or the end of its overlap |
| Grant key (`grant-sign`) | grants that brokers execute within their ceilings and fences; keysets that roll the brokers' pins to a key the forger holds | the forger must reach the broker as the gateway: brokers dial out, check the TLS binding signed by the identity key, and accept a tunnel only from a gateway that proves the pinned identity. Ceilings, fences and the account index are broker-local and no grant widens them | brokers stop pinning the key: a local re-pin on every broker (`kelso-broker trust revoke-key` first, then `kelso-broker join --rejoin`). Disabling it at the gateway alone is not enough: a broker that pins it would accept a keyset it signs |
| Audit log key (`log-sign`) | checkpoints over a forged log | the audit pins give each key a window of tree sizes; witnesses cosign; the CLI pins log keys through the identity-signed audit keys statement and remembers the last checkpoint it verified | the next checkpoint after a rotation closes the key's window; checkpoints it signs past that window fail verification (`key_window`) |
| Gateway identity key | TLS bindings (impersonate the gateway to brokers and CLIs with any TLS key), identity rotation statements, audit keys statements | the attacker needs a network position to receive the connection (DNS, routing, the proxy) | every broker and CLI re-pins locally with an explicit fingerprint; a rotation chain signed by a compromised key is not trusted ([ADR-0025](../adr/0025-gateway-identity-key.md)) |
| Broker CA key | broker client certificates, so a tunnel that looks like any enrolled broker | the broker id must be registered and not revoked; the forged broker gets only what the gateway sends a broker (grants addressed to it, sealed credentials only if someone seals to its key) | revoking the brokers and re-joining them under a new CA (no command yet: ADR-0047 follow-ups) |
| MAC key (`mac`) | list cursors, step-up challenges, remote sign-in tickets; pseudonym lookups become computable | each of these is one check among several (a step-up also needs a passkey assertion; a remote ticket is bound to a device and its DPoP-bound token) | the previous key is disabled: `keys rotate-mac --purpose mac --revoke-previous` at once, or the end of its 24-hour overlap ([ADR-0053](../adr/0053-mac-and-data-key-rotation.md)) |

## Where the keys can be stolen

- **Database only** (a dump, a replica, a backup, an SQL injection that reads): wrapped keys only. Nothing opens
  without the root key ([ADR-0046](../adr/0046-root-key-and-workspace-keys-in-the-database.md#threat-model-notes)).
- **The keyring file or its recovery-key export:** the identity key and the root key. With a database copy, the root
  key opens every workspace key of the deployment, the signing keys included.
- **Code execution as the gateway:** everything the gateway uses, including the unwrapped seeds in its memory (cached
  at most 5 minutes) and the broker CA key (in memory for the process's life). With the file backend, an attacker
  who copies the seeds keeps them after the host is cleaned. With a non-exporting backend (`signer.Remote`: a KMS,
  Vault transit, a PKCS#11 token), the attacker can ask it to sign while they run on the host and must keep the host's
  credentials to it afterwards; revoking those ends the forgery.
- **A broker host:** that broker's identity key and its store; not the gateway's signing keys.

## What the design guarantees

- **Every signed artefact names its key, and every verifier holds a set.** A rotated-out key stops verifying when it
  leaves the set, everywhere at once for the gateway's own checks, and at the next keyset for brokers.
- **Rotation is routine.** The gateway rotates token keys every 90 days, grant keys every 30 and log keys yearly, with
  an overlap sized to the longest-lived artefact (token keys 1 hour for 15-minute tokens; grant keys 7 days for
  offline brokers). Each rotation is audited (`key.rotated`).
- **The incident path is the routine path with the overlap cut:** `kelso-gateway keys rotate-signing --purpose all
  --revoke-previous`.
- **A non-exporting backend needs no change in callers.** Signing goes through `keywrap.Signer` by key reference;
  records keep each version's public key, so verification never asks the backend.
- **Signatures from a backend are checked before use.** `signer.Remote` verifies each signature against the version's
  public key, and the audit log verifies each checkpoint against its pins before publishing it.

## What it does not guarantee

- **Forgery during the compromise.** While an attacker runs as the gateway, they can sign with any backend. Only
  broker-verified approvals ([06](../design/06-broker-protocol-and-grants.md#later-broker-verified-approvals-hybrid-placement))
  would make a broker refuse a grant the gateway signs without a human's evidence.
- **Past secrets.** Rotating keys does not make secrets the attacker already read unreadable: approval inputs,
  pseudonym values, webhook secrets, OAuth app secrets entered in the web admin. Those are rotated at their source
  (the runbook's last step).
- **Brokers re-pinning themselves after a revocation.** The gateway can't prove to a broker that it is not the
  attacker, so after a grant key or identity key revocation every broker needs its operator.
- **Self-hosted with the file backend, the key bytes are on the host.** Protecting the keyring file (0600, its
  owner, full-disk encryption, the recovery-key export kept offline) is the operator's part.
