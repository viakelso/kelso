# ADR-0069: Seal the keyring file with a KMS key

- Status: proposed; built for the gateway, the broker and the broker pool
- Date: 2027-01-02
- Deciders: maintainers
- Related: [ADR-0012](0012-envelope-encryption-keywrapper.md), [ADR-0045](0045-recovery-key-handover-in-the-web-admin.md),
  [ADR-0046](0046-root-key-and-workspace-keys-in-the-database.md) (amends its AWS KMS row),
  [ADR-0047](0047-signing-keys-behind-a-signer.md), [AWS KMS guide](../setup/aws-kms.md)

## Context

- The keyring file holds the gateway's root key and identity key, and in a broker the keys of its credential stores. It is
  plain JSON with mode 0600. Whoever gets a copy of a disk, a snapshot or a backup of that folder has the keys.
- A KMS keeps a key that never leaves it. But it can't take over everything the file does:
  - A broker pool destroys a credential by deleting the version of the key that wrapped it, at once. AWS KMS
    [keeps all key material of a key](https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html) until the
    whole key is deleted, which takes [7 to 30 days](https://docs.aws.amazon.com/kms/latest/developerguide/deleting-keys.html).
  - The identity key signs at every start and rotation, and brokers pin it (ADR-0047 keeps it in the keyring).
- So with or without a KMS for the root key, both programs need the file, and the file needs protection.

## Decision

1. **The keyring file can be sealed.** Its content is encrypted (AES-256-GCM) with a data key of its own, and a symmetric KMS
   key wraps that data key. The file names the KMS key, so there is no second setting that could disagree with it.
2. **The plain file stays the default.** Sealing is a command (`keys seal --kms-key ARN`) or an option of `init`,
   `keys restore`, `join` and `pool setup`; `keys unseal` goes back. The keys inside don't change by it.
3. **KMS is asked once, when the file is opened.** The keyring then works from memory as before, and changes are written under
   the same data key. A KMS that is away doesn't touch a running program. At a start, `serve` repeats the request for up to
   two minutes if KMS is unreachable or busy, and ends at once if KMS refuses.
4. **The seal is bound to the program and the file** by the encryption context: `kelso:role` (`gateway` or `broker`) and
   `kelso:keyring` (a random id). It doesn't say which of two files is newer, or whose: an older one of the same installation opens.
   KMS writes the context into its log in the clear, so it names no workspace and no address. Use one KMS key
   for each program.
5. **Credentials are the machine's own**: the role of an EC2 instance (IMDSv2 only) or of a container. For machines without a
   role, Amazon's usual variables for an access key are read too; kelso has no setting of its own for one and writes none down.
   Credential files, profiles, single sign-on and web identity tokens aren't supported: each needs more code or another service.
6. **The recovery export holds the keys, not the sealed file.** It opens with the recovery key alone, also when the KMS key is
   lost. An export leaves a note of when it was made and of which keys, without the keys; `keys seal` says from it, before it
   seals, whether there is a recovery copy of the keys in use. It refuses without one, unless the operator gives
   `--without-recovery-copy`: once the KMS key is gone, no export can be made any more.
   A broker has no export, as before: a lost KMS key means connecting its accounts again. So its `keys seal` always wants the option.
7. **Sealing and unsealing replace the file in one step.** What a full disk or a power cut stops leaves the old file, which opens.
8. **kelso sends the two requests itself** (`pkg/keywrap/awskms`: `Encrypt` and `Decrypt`, Signature Version 4, standard library).

## Consequences

- A copied disk, snapshot or backup of the state directory no longer opens anything by itself, and each opening is in the
  AWS account's log.
- **What it doesn't protect:** a machine that is broken into while the program runs has the keys in memory and may ask KMS
  itself. Whoever administers the AWS account can open the file if they also get it, and can lock the operator out by
  disabling the key. Copies of the plain file from before open later copies of the database until the root key is rotated, and with a database
  copy from before they open that one and the workspace keys in it for good.
- Disabling the KMS key doesn't stop a running program; stop the program for that.
- A start depends on KMS, and so does every host command that opens the keyring.
- A pool deletes a key version from the file at once, also while KMS is away. As with a plain file, an older copy of the file
  still has that version, for whoever may use the KMS key.
- A broker's identity keys, and those of each store of a pool, lie in files of their own. While the keyring is sealed, a key in it
  (`broker-identity`) wraps them, so a copy of the folder can't connect as that broker. The public keys lie beside them in the
  clear: `status` needs no KMS. So a keyring from before the sealing doesn't open these files, and `keys seal` asks for a new backup.
- `keys unseal` makes the identity files plain again, but leaves `broker-identity` in the keyring: without it, a store brought back
  from a backup of the sealed time would have lost its identity for good. The price is that a release that doesn't know this key
  refuses the keyring.
- Losing the KMS key without a keyring export loses the gateway's keys, and with them everything sealed in its database.

## Alternatives considered

- **Only the root key in KMS, asked for each workspace key** (`rootkey.Client`, ADR-0046): an intruder couldn't copy the root
  key. But they could have every workspace key opened while they are in, an outage of KMS would stop the gateway as soon as
  its five-minute cache ends, the recovery export would no longer open the database, and the file would still need protection
  for the identity key. It can be added on top with the same client.
- **Amazon's Go SDK:** Apache-2.0, but seven more modules and about 1.5 MB in the broker, whose short list of dependencies is a
  promise, for two requests. Our signature is tested against the examples that Amazon publishes, and
  against values that the SDK made.
- **A separate build with the SDK:** a second set of binaries and images to sign and test.
- **Encrypting the disk only:** it protects a stolen disk, not a copy of the folder in a backup. It is still advised.
