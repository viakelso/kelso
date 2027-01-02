# ADR-0046: One root key per deployment wraps each workspace's keys, which the database keeps

- Status: accepted; amends [ADR-0012](0012-envelope-encryption-keywrapper.md); its AWS KMS row is amended below
  ([A KMS key seals the file](#a-kms-key-seals-the-file))
- Date: 2026-12-09
- Deciders: maintainers
- Related: [ADR-0012](0012-envelope-encryption-keywrapper.md) (amends its "one KEK per tenant per purpose" in the
  backend), [11 Key hierarchy](../design/11-data-model-and-keys.md#key-hierarchy),
  [11 Deletion and crypto-shredding](../design/11-data-model-and-keys.md#deletion-and-crypto-shredding),
  [16 Backup and restore](../design/16-operations.md#backup-and-restore), [ADR-0025](0025-gateway-identity-key.md),
  [ADR-0041](0041-workspaces-and-global-accounts.md), [ADR-0045](0045-recovery-key-handover-in-the-web-admin.md)

## Context

How kelso's keys work today:

- **Every key goes through `keywrap.KeyWrapper`** ([ADR-0012](0012-envelope-encryption-keywrapper.md)): wrap and
  unwrap a DEK, sign a message, public key, MAC, current, rotate, disable, schedule destroy. No method returns key
  bytes. `keys.Manager` keeps the lifecycle records (`workspace_keys`: next, active, retiring, disabled) and names the
  exact backend key version on every call.
- **The backend holds one key per workspace and purpose**: a data KEK, the token, grant and audit-log signing keys
  (Ed25519), the MAC key, and the R2 purposes (event queue, event cursor, file handle). Self-hosted, all of them sit
  in the keyring file (`keywrap/localfile`, 0600, refused otherwise), next to the gateway identity key under
  `wsp_deployment` ([ADR-0025](0025-gateway-identity-key.md)).
- **Each secret has its own DEK** (AES-256-GCM), wrapped by the workspace's data KEK, with associated data binding
  purpose, workspace, table, row, field and version
  ([11 AEAD framing](../design/11-data-model-and-keys.md#aead-framing)).
- **Audit checkpoints** are signed by the workspace's log key; the MAC key serves pseudonym lookups, cursor sealing,
  step-up challenges and remote sign-in tickets.
- **Backups:** the database holds only ciphertext. The keyring is exported separately, sealed (HPKE) to the X25519
  recovery key the owner makes in the web admin ([ADR-0045](0045-recovery-key-handover-in-the-web-admin.md)).

The first design wanted one KMS key per workspace wherever a KMS is used. A KMS charges a fixed monthly fee per key,
which grows with the number of workspaces even when most of them are idle.

## Decision

1. **One root key per deployment.** It is an AES-256-GCM wrapping key that never leaves its backend: the
   keyring file by default, or a KMS or Vault/OpenBao transit. It wraps the workspaces' keys and
   nothing else: no DEK and no data.
2. **Each workspace's keys live in the database, wrapped by the root key.** One row per workspace, purpose and
   version (`workspace_key_material`, under row-level security like every table) holds the key's 32-byte secret
   wrapped by the root key, and the root version that wrapped it. The associated data of that wrap binds the
   workspace id, purpose, key id, version and algorithm. A wrapped key copied to another workspace's row, purpose or
   version doesn't unwrap. In a KMS this is the encryption context or additional authenticated data.
3. **Below that nothing changes.** Every secret keeps its own DEK, wrapped by the workspace's data key. Signing and
   MAC keys are workspace keys like the data key. `keywrap.KeyWrapper` stays the interface callers use: the
   `envelope` backend implements it over the root key and the store, and `keys.Manager` keeps its records and
   lifecycle as before.
4. **One small interface per layer, all open code.**
   - `rootkey.Root`: `Current`, `Rotate`, `Wrap(ref, plaintext, aad)`, `Unwrap(ref, ciphertext, aad)`, by root key
     reference (backend, key id, version). Its bytes never leave the backend.
   - `keywrap.KeyWrapper` (unchanged): wrap, unwrap, sign, public, MAC, by workspace key reference.
   - `envelope.Store`: insert, get, latest, list, rewrap (compare-and-set on the root reference), disable, destroy.
   - Conformance suites: `rootkey/roottest` for root backends, `envelope/envtest` for stores and the wrapper. Every
     backend and store passes them, including the stolen-ciphertext cases.
5. **The deployment's own keys stay in the keyring.** The gateway identity key and the root key itself are not
   workspace keys. `envelope.Split` routes `wsp_deployment` to the keyring and everything else to the envelope, and
   it never disables or destroys a deployment key.
6. **Rotation of the root key:** `Rotate` makes a new version current. A rewrap then unwraps each stored workspace
   key with the version that wrapped it and wraps it with the new one, for every workspace that has stored keys. On
   a self-hosted gateway that is `kelso-gateway keys rotate-root`, run with the gateway stopped (a running gateway
   holds the keyring it read at start, without the new version), and `--rewrap-only` finishes an interrupted run.
   The secrets don't change, so every DEK, token, grant and checkpoint keeps verifying. The old root version is
   retired in its backend once no row of any workspace names it and the backup retention has passed:
   `kelso-gateway keys prune-root --backup-retention …`
   ([16](../design/16-operations.md#rotating-and-pruning-the-root-key)). Both read across workspaces only which root
   version wraps how many keys of each, through one database function that runs as the schema's owner
   (`kelso_root_key_usage`); every table keeps its one workspace policy. The commands that change
   the keyring offline take its writer lock, so two can't each write over the other's version. Rotation of workspace
   keys is unchanged ([11 Rotation](../design/11-data-model-and-keys.md#rotation)).
7. **Crypto-shredding a workspace:**
   - `keys.Manager.Shred` disables the records and the stored keys at once, on every replica: each call reads the
     key's row, and the unwrapped-key cache is keyed by the wrapped bytes.
   - `ScheduleDestroy` then deletes the workspace's wrapped keys (`state = destroyed`, `wrapped = NULL`). Nothing the
     workspace's DEKs protect opens again.
   - Destroyed rows stay as tombstones, so the workspace never gets a new key. The store enforces it: an insert takes
     the same per-workspace lock as Disable and Destroy and is refused once any key of the workspace is disabled, so
     a rotation racing the shredding can't leave a live key behind.
   - The workspace deletion job (not built yet) runs Shred and then ScheduleDestroy.
8. **Backends:**

   | Backend | Root key | AAD | Rotation | Status |
   |---|---|---|---|---|
   | Keyring file (default, self-hosted) | `PurposeRoot` under `wsp_deployment` in `keyring.json` | AES-GCM associated data | new keyring version; old versions kept until pruned | built |
   | AWS KMS | one symmetric key | `EncryptionContext` (the AAD under one key) | on-demand or yearly key rotation; the adapter counts rotations for `Ref.Version` | not built; [a KMS key seals the keyring file](#a-kms-key-seals-the-file) instead |
   | Google Cloud KMS | one `ENCRYPT_DECRYPT` key | `additionalAuthenticatedData` | new primary version | adapter later |
   | Vault/OpenBao transit | one `aes256-gcm96` key | `associated_data` | `rotate`, `min_decryption_version` to retire | adapter later |
   | PKCS#11 | an AES key on the token | GCM AAD | new key object | later |

   Remote backends fit `rootkey.Client`: backend, key id, primary version, rotate, and encrypt and decrypt by version
   with AAD. The adapters live outside the `pkg` module, so it takes on no cloud SDK. Each passes `roottest` against
   the service or its emulator before it ships.
9. **A workspace may get a key of its own**, for example in its own KMS, through the same seam: a
   `rootkey.Root` chosen per workspace, or that workspace's keys in a KMS-backed KeyWrapper behind `Split`. Callers
   don't change.

### Migration

kelso is not released, so this needs no compatibility path. A gateway set up before this decision has workspace keys
in its keyring and no root key. `serve`, `init` and the commands that open the host refuse it with one message, and
none of them adds a root key to it (one added to such a keyring would wrap nothing, and `serve` would start and fail
on every key). Wipe and redeploy. `init` makes the root key once, next to the identity key;
the workspace's first keys are made during bootstrap in the database. The keyring export to the recovery key now
holds the identity and root keys only; the database backup holds the wrapped workspace keys. A restore needs both,
as before.

### Threat model notes

- **A database-only leak** (a dump, a replica, a backup, an SQL injection that reads tables) yields wrapped
  workspace keys, wrapped DEKs and ciphertext. Nothing opens without the root key, as before. New: the attacker
  also has the wrapped signing and MAC keys, which are equally useless without the root key.
- **Write access to the database** can't turn one workspace's key into another's. The root key's AAD binds the
  workspace, purpose, key id and version, and a DEK's AAD binds its row: moved rows fail to open (tested in
  `envtest`). It can still delete keys, which is denial of service, as it can delete any row.
- **A gateway host compromise** (code execution as the gateway) exposes what the gateway can use: it can ask the
  root backend to unwrap any workspace key of the deployment, as it could ask the old backend to unwrap any DEK.
  With the keyring file, the root key's bytes are on the host, as every workspace key's were. With a KMS root, the
  attacker must keep calling the KMS, which logs every call and stops working when the host's credentials are
  revoked. The cache holds unwrapped workspace keys for at most 5 minutes (expired entries are dropped and zeroed).
- **Signing keys after a host compromise.** The token, grant and audit-log keys are workspace keys like the others,
  so their seeds are in the gateway's memory while used, not in a KMS that signs. While an attacker runs code on the
  host, they can sign either way. The difference is afterwards: with a KMS that signs, revoking the host's
  credentials ends the forgery; with the envelope, an attacker who read the seeds, or unwrapped the stored keys once
  through the root key, can keep forging tokens, grants and checkpoints for every workspace after the host
  is cleaned, until each workspace's signing keys are rotated. Self-hosted with the keyring file nothing changes: the
  seeds were in the file on the host before. The broker and gateway split doesn't change either: the brokers' keys
  are their own, and the gateway identity key brokers pin is a deployment key, outside the envelope. So recovering
  from a gateway host compromise includes rotating every workspace's signing keys
  ([ADR-0047](0047-signing-keys-behind-a-signer.md)).
- **A KMS-only compromise** (someone who can call `Decrypt` with the root key, without the database) exposes nothing
  by itself: the wrapped workspace keys are in the database. With the database too, it exposes every workspace of
  the deployment. Before, it exposed one workspace per compromised key. Separate deployments with separate root keys
  and least-privilege KMS policies (only the gateway's role may decrypt, with the encryption context required) limit
  the blast radius. A workspace can opt out with its own key (point 9).
- **Backups and shredding:** a database backup taken before a workspace was shredded still holds its wrapped keys.
  They open only with a root version that is still live. To make shredding reach old backups, rotate the root key
  and retire the old version once the backup retention window has passed (`keys prune-root`), and delete the keyring
  exports that still hold it; until then the shredded workspace stays readable to whoever holds both an old backup
  and a live old root version. With a key per workspace, its destruction reached every backup at once. That is the
  cost of not having one.

## Consequences

- No KMS key per workspace, so an idle workspace costs no fixed KMS fee. KMS requests go down too: the gateway
  unwraps a workspace key once per cache period, not a DEK per call.
- One root key protects a whole deployment, so its access policy, logging and rotation matter more than any single
  workspace key did before.
- Shredding is immediate for the live database. For backups it takes effect when the root version that wrapped the
  keys is retired (Threat model notes). The workspace deletion runbook includes that.
- Signing keys are no longer non-exportable from a KMS or HSM. An install that needs that keeps them in a KMS-backed
  KeyWrapper for its workspace (point 9).
- Each key operation reads its stored row: one short read per call, besides the key record `keys.Manager` reads.

## A KMS key seals the file

Amended on 2027-01-02 ([ADR-0069](0069-seal-the-keyring-file-with-a-kms-key.md)). With AWS KMS, the root key stays in the keyring file,
and a KMS key seals that file. KMS is asked once, when the gateway starts, and not for each workspace key as point 8 foresaw.

What this gives up, against a root key inside KMS:

- **The root key is in the gateway's memory.** Somebody who breaks into the running machine can copy it, and can then open the
  workspaces' keys in any copy of the database that they have, also after they are locked out, until the root key is rotated
  and for older copies for good. With a root key inside KMS they could only ask KMS while they are in. But they could ask for
  every workspace key in that time, and keep the answers.
- **KMS logs one opening for each start,** not one for each workspace key. What an intruder opens doesn't show there.
- **Disabling the KMS key doesn't stop a running gateway.** With a root key inside KMS it would stop within the five minutes of
  the key cache.

What it gives: an outage of KMS doesn't touch a running gateway, the recovery export opens the database without KMS, the file's
identity key is protected too, and the broker, which destroys single key versions at once, works the same way. A root key inside
KMS can still be added behind `rootkey.Client`.

## Signing keys

[ADR-0047](0047-signing-keys-behind-a-signer.md) decides where signing keys go: they stay workspace keys in the envelope
by default and can move to a backend that signs without releasing them, through `keywrap.Signer`. The host-compromise
runbook rotates them with `keys rotate-signing --revoke-previous` ([runbook](../security/host-compromise.md)).

## Alternatives considered

- **A KMS key per workspace, as designed:** the cleanest isolation and shredding, but a fixed monthly fee per
  workspace. Still possible for one that needs it (point 9).
- **One root key wrapping DEKs directly**, with no per-workspace key: no per-workspace shredding short of
  re-encrypting or deleting every row, and a DEK moved between workspaces would be bound only by the row's AAD.
- **Deriving workspace keys from the root key** (HKDF on the root key's bytes, or KMS `GenerateMac` as a KDF): nothing
  to store, but nothing to delete either, so no shredding without rotating the root for every workspace. HKDF also
  needs the root key's bytes, which a KMS never exports.
- **Workspace keys in the keyring file:** what the self-hosted gateway did until now. A deployment whose root key is in
  a KMS has no such file, and keeping two models would mean two shredding and backup stories.
