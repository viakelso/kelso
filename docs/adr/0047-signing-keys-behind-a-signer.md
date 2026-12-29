# ADR-0047: Sign by key reference through one Signer; key ids on everything signed, key sets with an overlap, and a revocation path

- Status: accepted
- Date: 2026-12-09
- Deciders: maintainers
- Related: [ADR-0025](0025-gateway-identity-key.md) (gateway identity key),
  [ADR-0046](0046-root-key-and-workspace-keys-in-the-database.md) (root key and workspace keys; this ADR decides
  [where signing keys go](0046-root-key-and-workspace-keys-in-the-database.md#signing-keys)),
  [ADR-0012](0012-envelope-encryption-keywrapper.md), [ADR-0013](0013-audit-log-chain-merkle-witness.md),
  [11 Rotation](../design/11-data-model-and-keys.md#rotation),
  [06 Gateway keys](../design/06-broker-protocol-and-grants.md#gateway-keys),
  [Signing keys: threat model](../security/signing-keys.md),
  [Runbook: host compromised](../security/host-compromise.md)

## Context

[ADR-0046](0046-root-key-and-workspace-keys-in-the-database.md) put every workspace key, the signing keys included,
in the database, wrapped by one root key per deployment. To sign, the gateway unwraps a signing key's seed
into its memory. Anyone who once runs code on a gateway host can copy those seeds, or unwrap the stored keys through
the root key, and keep forging access tokens, grants and audit checkpoints for every workspace after the
host is cleaned, until each signing key is rotated. ADR-0046 left open whether signing keys stay there or can move
to a service that signs without releasing them.

Mature open-source security projects (Vault, Teleport, step-ca) share a few traits here: one interface between the
code that signs and the place the key lives, a file or software default with HSM and KMS backends behind the same
interface, a key id on every signed artefact, verifiers that hold a published set of keys rather than one, rotation
in phases with an overlap so nothing in flight breaks, and a documented emergency path that cuts the overlap.

### Inventory of signing keys

Every key that signs something in kelso, what verifies it, and how it is rotated today.

| Key | Signs | Algorithm | Where it is kept | Verified by | Life of what it signs | Key id on the artefact | Rotation before this ADR |
|---|---|---|---|---|---|---|---|
| **Token key** (`token-sign`, per workspace) | access tokens: RFC 9068 JWTs, `typ at+jwt` | EdDSA (Ed25519); ES256 supported by the verifier, not made by any backend | database (`workspace_key_material`), wrapped by the root key; seed unwrapped in gateway memory, cached ≤ 5 min | the gateway itself on every request (`tokens.parseAccess`, against `Verifiers`); JWKS published for others | 10 min default, at most 15 min (`MaxAccessTTL`); never past the family's ceiling | JWS `kid` = key record id | `keys.Manager` had stage/activate and a 90-day schedule (`RotateEvery`), but **nothing called them**; overlap was 14 days |
| **Grant key** (`grant-sign`, per workspace) | grants (COSE_Sign1), broker keysets | Ed25519 (COSE `-19`, `-8` accepted) | as the token key | every broker of the workspace (`grant.Verify` against its pinned keyset; `grant.VerifyKeyset` for keysets) | grants 60 s (`GrantLifetime`); a keyset until replaced; each key has `nbf`/`exp` in the keyset | COSE `kid` and the grant's `kid` claim = key record id | as the token key: 30-day schedule never run; keysets were always signed by the active key, so a broker that missed a staged keyset could not follow a rotation |
| **Audit log key** (`log-sign`, per workspace) | audit checkpoints (C2SP signed notes) | Ed25519 | as the token key | `kelso audit verify`, witnesses, the gateway's own pins (`audit-pins`), the identity-signed audit keys statement | forever (checkpoints are permanent) | the note signature's key hash; pins give each key a window of tree sizes | staged rotation existed (both keys sign the announcing checkpoint), but activation was manual and nothing staged |
| **Gateway identity key** (`gateway-identity`, per deployment) | TLS bindings, identity rotation statements, the audit keys statement | Ed25519 (COSE) | keyring file (`keyring.json`, 0600) under `wsp_deployment`; never in the database | brokers and the CLI on every connection (`gatewayid.VerifyBinding`), the CLI for audit keys | binding: 7 days (`BindingLifetime`, at most 30); rotation statement: permanent; audit keys statement: until replaced | COSE `kid` = the 32-byte public key; `gid` = its SHA-256 | `kelso-gateway identity rotate` (old signs new, [ADR-0025](0025-gateway-identity-key.md)); no schedule by design |
| **Broker CA key** (per workspace) | 24 h broker client certificates (mTLS on the tunnel) | Ed25519 (X.509) | `broker_cas.key_enc`, a DEK under the workspace data key; held in gateway memory for the process's life | the gateway (tunnel client auth); brokers pin the CA certificate in the trust bundle | certificates 24 h; the CA 10 years (`caLife`) | X.509 authority key id | **none**; replacing it means re-joining every broker |
| **Broker identity key** (per broker) | receipts, the broker's own log checkpoints, its CSR, the sealing-key message the SAS covers | Ed25519 | broker host, identity file (seed) | the gateway (receipts), `kelso audit reconcile`, the CLI (SAS) | receipts permanent | COSE `kid` = broker id | none built (`kelso-broker rekey` is in [11](../design/11-data-model-and-keys.md#rotation) but not built); re-join |
| **Release keys** ([ADR-0029](0029-release-signatures.md)) | release artefacts | Sigstore keyless; an offline maintainer key | off any host | installers, `kelso-gateway` self-check | per release | Sigstore bundle; key fingerprint | out of scope here |

Symmetric authenticators are not signatures but are forgeable by whoever holds the key, so they belong in the same
incident: the **MAC key** (`mac`, HMAC-SHA-256: pseudonym lookups, list cursors, step-up challenges, remote sign-in
tickets, audit query and file-name lookups) and the **event cursor key** (`event-cursor`). They are workspace keys
in the database like the signing keys; their rotation is [ADR-0053](0053-mac-and-data-key-rotation.md)
(`keys rotate-mac`, with a version on everything stored and an overlap).

Keys the gateway only verifies, never holds: user passkeys (approval statements, step-ups), DPoP keys, registered
apps' client assertion keys (JWKS by `kid`), the broker identity keys.

Findings that shaped the decision:

1. Every artefact a workspace signing key signs already carries a key id, and every verifier already checks against
   a set: JWKS and `Verifiers` for tokens, the pinned keyset for grants, pins with windows for checkpoints.
2. The interface between callers and keys (`keywrap.KeyWrapper`) mixes signing with wrapping and MACs, so signing
   keys could not live in a backend of their own.
3. Nothing rotated signing keys in a running deployment: the schedules and the two-step stage/activate existed only
   as library code, and `ExpireRetired` was never called.
4. The 14-day token overlap was 1,300 times the longest access token's life, and kept a rotated-out key able to
   mint tokens that long.
5. There was no incident path that cuts the overlap.

## Decision

### 1. One Signer interface, by key reference

`keywrap.Signer` is the signing half of a key backend:

```go
type Signer interface {
	Sign(ctx context.Context, ref KeyRef, message []byte) ([]byte, error) // the message, never a digest
	Public(ctx context.Context, ref KeyRef) (crypto.PublicKey, error)
	Current(ctx context.Context, workspace WorkspaceID, purpose Purpose) (KeyRef, error)
	Rotate(ctx context.Context, workspace WorkspaceID, purpose Purpose) (KeyRef, error)
	Disable(ctx context.Context, workspace WorkspaceID) error
	ScheduleDestroy(ctx context.Context, workspace WorkspaceID, after time.Duration) error
}
```

`KeyWrapper` embeds it, with the same methods as before, so every existing backend is a Signer. No method returns
private key bytes. A `KeyRef` (backend, workspace, purpose, key id, version) names one key version; `keys.Manager`
stores it in each `workspace_keys` record with the public key, and every sign call names the exact version the record
holds.

`keys.Manager` takes its signing backend separately (`keys.WithSigner`). The three signing purposes (`token-sign`,
`grant-sign`, `log-sign`) are created, read and used through it; every other purpose stays with the KeyWrapper.
Without the option the signer is the KeyWrapper: today's behaviour.

### 2. Backends

- **File (default, built).** The KeyWrapper is the signer: `envelope.Split`, workspace keys in the database wrapped by
  the root key, the identity key in the keyring file. The private key is in gateway memory while it signs. This
  needs no configuration.
- **Remote (built as a seam; adapters later).** `signer.Remote` over a `signer.Client`: a service creates the key, keeps
  it and signs with it, and has no call that returns it. `Remote` checks the reference, refuses messages longer than
  the service signs whole (`MaxMessage`, `ErrTooLong`), verifies every returned signature against the version's
  public key before returning it (`ErrBadSignature`), and caches public keys (a version's public key never changes).
  The adapters for AWS KMS, Google Cloud KMS, Vault/OpenBao transit and PKCS#11 implement `signer.Client` outside
  the `pkg` module, so it takes on no cloud SDK, and each passes `signertest.Run` against its service or an emulator
  before it ships.
- **Mux (built).** `signer.Mux` routes by `KeyRef.Backend`: refs of a registered remote go there, everything else to
  the file default, and new workspace signing keys are made in the backend `Create` names, numbered above every
  version any backend holds (`signer.AboveRotator`). A workspace moves to a KMS with one `keys rotate-signing` per
  purpose: the new version is made in the KMS, the old file version keeps verifying for the overlap, and the
  records' versions keep rising. The deployment's identity key always stays in the default backend for now.
- **Test double (built).** `signertest.HSM` is a `signer.Client` that generates keys inside itself and keeps them as
  opaque `crypto.Signer` values. The gateway's key manager runs against it with a KeyWrapper that fails the test if a
  signing key is made, read or used through it (`TestNonExportingSigner`): every signing purpose is created,
  published, used, rotated and shredded without the gateway holding a private byte.

What each service supports, from the vendors' documentation as of 2026-12:

| Backend | Pure Ed25519 (what COSE `-19`, C2SP notes and EdDSA JWS need) | Size limit on a whole message | ES256 | Rotation model | Cost model | Not verified |
|---|---|---|---|---|---|---|
| AWS KMS | key spec `ECC_NIST_EDWARDS25519` (since November 2025, all Regions); `Sign` with `ED25519_SHA_512` and `MessageType: RAW`. `ED25519_PH_SHA_512` with `DIGEST` is Ed25519ph, which no kelso verifier accepts | **4096 bytes** in RAW mode | `ECC_NIST_P256` / `ECDSA_SHA_256` | a new KMS key per version under the purpose's alias (no automatic rotation of asymmetric keys) | a monthly fee per key | whether automatic rotation of asymmetric keys is still unsupported (from earlier documentation, not rechecked) |
| Google Cloud KMS | `EC_SIGN_ED25519` (PureEdDSA over raw data), purpose `ASYMMETRIC_SIGN` | **not documented**; a public forum question about it was unanswered | `EC_SIGN_P256_SHA256` (Google's recommended default) | a new key version | a fee per active key version | the raw-message size limit; whether `EC_SIGN_ED25519` is offered at the `HSM` protection level as well as `SOFTWARE` |
| Vault / OpenBao transit | key type `ed25519`; `exportable` is false by default | the server's request size limit only | `ecdsa-p256` | `rotate` makes a new version; `min_decryption_version` retires old ones | no fee per key (the service is self-run) | that `sign` on an `ed25519` key signs the input pure (it does in Vault as far as we know; not rechecked against current docs); OpenBao behaviour not checked separately from Vault |
| PKCS#11 (3.0) | key type `CKK_EC_EDWARDS`, mechanism `CKM_EDDSA` with no parameters (pure Ed25519; the prehash flag selects Ed25519ph) | token-specific | `CKM_ECDSA` on P-256 | a new key object | per HSM | per-token support: documented for Thales Luna; SoftHSM2, YubiHSM 2 and cloud HSMs not checked; the PKCS#11 3.0 text itself was not consulted, only vendor and library documentation |
| Azure Key Vault / Managed HSM | **none**: EC keys are P-256, P-384, P-521 and P-256K only | — | yes | — | — | — |

Consequences for the purposes: grants and keysets can be up to 64 KiB (`MaxGrantBytes`, `MaxKeysetBytes`), so **AWS KMS
cannot hold `grant-sign`** unless grants are bounded to about 4 KiB of `Sig_structure`; it fits `token-sign` and
`log-sign` (tokens and checkpoints are far below 4 KiB). Grants, keysets and checkpoints are Ed25519 by protocol, so
Azure Key Vault can't hold them; it could hold an ES256 `token-sign` key once a Remote adapter signs ES256 (the
token verifier already accepts ES256). `Remote` signs Ed25519 only today.

### 3. Key ids on everything signed, verifiers hold a key set

Kept as built, now a rule for every new signed artefact: each carries the id of the key that signed it, and each
verifier checks it against a published set of keys, never against one implicit key.

| Artefact | Key id | Key set the verifier holds |
|---|---|---|
| access token | JWS `kid` (key record id) | `Verifiers(token-sign)`: staged, active and retiring keys inside their overlap; JWKS publishes the same set. The gateway refetches it on an unknown `kid` (at most once a second) and caches it 30 s |
| grant | COSE `kid` and the grant's `kid` claim | the broker's pinned keyset; each key has `nbf` and, once retiring, `exp`; a grant's `iat` must fall inside its key's window |
| keyset | COSE `kid` | the keyset the broker pinned before; the signing key must be valid at the new keyset's `iat` |
| audit checkpoint | note key hash | the audit pins: each key with the window of tree sizes it may sign |
| TLS binding, rotation and audit keys statements | COSE `kid` = public key | the pinned `gid` and the rotation chain from it ([ADR-0025](0025-gateway-identity-key.md)) |
| broker client certificate | X.509 authority key id | the workspace's broker CA |

### 4. Rotation with an overlap, and the incident path

`keys.Manager.RotateSigning(workspace, purpose, {Overlap, RevokePrevious})` and the command
`kelso-gateway keys rotate-signing --purpose token-sign|grant-sign|log-sign|all [--overlap D] [--revoke-previous]`.
The command runs while the gateway serves (the keys are in the database and read on every call) and writes a
`key.rotated` audit entry per purpose.

| Purpose | Normal rotation | Overlap (default, minimum) | `--revoke-previous` |
|---|---|---|---|
| `token-sign` | new key staged and activated at once; the previous key retires | **1 hour** (was 14 days), at least 20 min (15-min tokens plus skew) | previous and every retiring key disabled at once; tokens they signed stop verifying within 30 s (the verifier cache) and clients refresh (refresh tokens are opaque and database-held) |
| `grant-sign` | new key staged and activated at once; **the keyset is signed by the previous key while its overlap lasts**, so a broker that meets the new `kid` asks for the keyset and accepts it from a key it pins | **7 days**, at least 5 min (60-s grants plus skew) | previous keys disabled at once; the next keyset is signed by the new key, which no broker pins: **every broker re-pins locally** (`kelso-broker trust revoke-key` first, then a re-join with `--rejoin` or `trust repin`), as [06](../design/06-broker-protocol-and-grants.md#gateway-keys) already requires after a grant key theft |
| `log-sign` | new key staged; the running gateway's next checkpoint is signed by both keys and then activates it; the previous key retires with no overlap (`--overlap` is refused) and the sweep disables it | none in time: the audit pins close the previous key's window at that checkpoint | the same; the previous key can never sign a checkpoint the pins accept past its window |

The gateway's sweep (every minute) now disables retired keys whose overlap ended (`ExpireRetired`) and rotates
signing keys on their schedule (`RotateEvery`: token 90 days, grant 30 days, log 365 days) with the default overlap,
auditing each (`key.rotated`, `via: schedule`). The schedule is checked again under the purpose's lock
(`RotateSigningOptions.IfDue`), so several gateway instances sharing a database rotate a due purpose once. The
gateway identity key keeps its own command and has no schedule ([ADR-0025](0025-gateway-identity-key.md)).

### 5. Lifetimes reviewed

| Artefact | Lifetime | Verdict |
|---|---|---|
| access token | 10 min default, 15 min max | short; kept |
| refresh token | opaque, 30 days sliding (24 h for bearer clients), revocable in the database | not signed; kept |
| agent login (refresh family) | up to 30 days | long, but revocable and DPoP-bound; noted |
| admin session (top family) | up to 24 h, tokens 15 min | kept |
| grant | 60 s | short; kept |
| approval statement | ≤ 10 min | short; kept |
| step-up challenge | 120 s (MAC) | short; kept |
| remote sign-in ticket | 10 min (MAC) | short; kept |
| TLS binding | 7 days (max 30) | acceptable while the identity key is not compromised; on compromise, rotation and re-pin, not expiry, is the fix |
| broker client certificate | 24 h | short; kept |
| **broker CA** | **10 years, no rotation** | **long**; noted as a follow-up below |
| keyset key overlap | 7 days | kept for offline brokers; cut with `--revoke-previous` |
| token key overlap | 14 days → **1 hour** | changed |
| audit checkpoints | permanent | by design; protected by pins and witnesses, not by expiry |

### 6. Where signing keys live

Signing keys stay workspace keys in the envelope by default. A deployment, or one workspace of it, can move them to a
backend that signs without releasing them, through the Signer. Vault/OpenBao transit fits many workspaces, because it
charges nothing per key: each workspace keeps signing keys of its own, and a forger then needs the transit token of a
live gateway, which is revoked with the host. A KMS fits one workspace that wants its keys in its own account (Google
Cloud KMS or PKCS#11 for `grant-sign`; also AWS KMS for `token-sign` and `log-sign`).

## Consequences

- A stolen signing key is useful only until `keys rotate-signing --revoke-previous` and, for grants, the brokers'
  re-pin. With a non-exporting backend, a host compromise yields signing only while the attacker runs on the host:
  revoking the host's credentials to the service ends it.
- Rotations are routine, scheduled and audited, so the incident path is the routine path with the overlap cut.
- Brokers follow a scheduled grant key rotation by themselves (the previous key signs the keyset during its overlap),
  including brokers that were offline for less than the overlap. Only the newest rotated-out key signs keysets, so a
  second grant key rotation inside the overlap strands brokers that had not yet moved past the first: they need a
  local re-pin. The keyset that drops the previous key after its overlap brings no new key and raises no
  early-rotation alert on the brokers. A revocation needs every broker's operator, by
  design: the gateway can't prove it is not the attacker.
- Each remote signature costs one service call; `Remote` adds one public-key call per version per process. Grants are
  signed per call, so a remote `grant-sign` puts the service's latency on every call path.
- The `keys` package now depends on the signer's numbering rule (`AboveRotator`) to keep record versions rising across
  backends; a backend that numbers its own versions must start above the floor or `Stage` refuses its key.
- The token key's overlap is 1 hour: an external resource server that caches the JWKS for longer than that and does not
  refetch on an unknown `kid` would reject new tokens for the rest of its cache period. kelso's own verifier refetches.
  The JWKS response says `Cache-Control: public, max-age=300` ([ADR-0053](0053-mac-and-data-key-rotation.md)), well
  inside the overlap; a verifier that meets an unknown `kid` should refetch at once.

### Follow-ups (not in this change)

- Adapters (`awskms`, `gcpkms`, `transit`, `pkcs11`) as `signer.Client`s, each with `signertest.Run` against an
  emulator or the service; configuration to choose `Mux.Create`.
- One `rotate-signing` over every workspace of a deployment.
- The broker CA under the Signer (a `crypto.Signer` adapter over `keywrap.Signer` is enough for `x509`), a shorter CA
  life and a CA rotation that brokers follow by a signed statement, instead of a 10-year key in gateway memory.
- Rotation commands for the MAC and event cursor keys, and the DEK re-wrap job that lets an old data key be disabled:
  done in [ADR-0053](0053-mac-and-data-key-rotation.md), which also takes this ADR's review fixes (no overlap for
  `log-sign`, a bounded public key cache, a cacheable JWKS).
- The gateway identity key in a non-exporting backend (it is a deployment key and stays in the keyring today).
- `kelso-broker rekey` for the broker identity key, which [11](../design/11-data-model-and-keys.md#rotation) lists but
  no code provides.

## Alternatives considered

- **A KMS signing key per workspace now:** the strongest isolation, but three keys per workspace with a fee each, the
  cost ADR-0046 rejected, and AWS can't sign grants above 4 KiB. Still possible for one workspace, through `Mux`.
- **One KMS signing key per deployment:** no per-workspace fee, but one key would sign for every workspace, so a
  workspace's tokens and grants would no longer be checked against a key of that workspace, and a broker could not
  tell one workspace's keyset from another's.
- **Short-lived signing keys certified by a non-exportable key** (step-ca, Teleport style): the in-memory key would
  expire on its own within hours of a compromise. It needs certificate chains in every token, grant and checkpoint
  and new verifier logic in brokers and the CLI. A later option, which the Signer seam doesn't block.
- **Keep the stage/activate API and leave rotation to operators:** that is what existed, and nothing rotated.
- **Revoke by publishing a revocation list instead of disabling keys:** verifiers already work from the published
  key set; removing a key from it is the revocation, and a second mechanism would add a way to get it wrong.
