# Runbook: gateway host compromised

What to rotate, in what order, when someone may have run code on a self-hosted gateway's host, or read its state
directory. Why each step matters is in the [signing keys threat model](signing-keys.md) and
[04 Compromised gateway](../design/04-threat-model.md#compromised-gateway); the key design is in
[ADR-0046](../adr/0046-root-key-and-workspace-keys-in-the-database.md) and
[ADR-0047](../adr/0047-signing-keys-behind-a-signer.md).

Assume the attacker took everything on the host: the keyring file (the root key and the gateway identity key), the
database URL and password in the install's environment file, the TLS private key, and the seeds of the workspace
signing keys the gateway had unwrapped. With the root key and a database copy they could open every workspace key.
Rotation can't undo what they already read; it stops what they could do next.

The order matters:

1. Cut the attacker off from the infrastructure first, so nothing you rotate afterwards leaks again.
2. Rotate the root key before any workspace key, so the new workspace keys are wrapped under a root the attacker
   doesn't hold.
3. Rotate the identity key with the root key, while the gateway is stopped: both change the keyring.
4. Rotate signing keys with the overlap cut, then the MAC keys with the overlap cut, then the data keys, whose
   re-wrap job runs while you go on.
5. Re-pin brokers and CLIs, which need the new identity and keyset: on each broker, revoke the old grant keys first,
   then re-join.
6. Rotate the secrets the attacker could read last; they are useless to rotate while the attacker can still read
   the new ones.

Commands run on the gateway host as root or as the gateway's service user, with the install's environment (a binary
install reads it by itself; otherwise pass `--state-dir` and set `KELSO_DATABASE_URL_FILE`).

## 0. Contain and preserve

- [ ] Take the host off the network, or at least stop the gateway: `systemctl stop kelso-gateway`.
- [ ] Keep evidence before changing anything: a disk image or a copy of the state directory, the gateway's and the
      proxy's logs, and a database dump (`pg_dump`). Store them where the host can't reach.
- [ ] Note the time window: from the earliest sign of access to now. Steps 6 and 7 use it.
- [ ] If a broker ran on the same host (the one-line installer joins one there), treat that broker as compromised
      too: its store holds service credentials. Stop it (`systemctl stop kelso-broker`).

## 1. Rebuild and cut infrastructure credentials

- [ ] Build a clean host from a known-good image and install the same kelso release (verify its signatures).
- [ ] Restore the state directory and the database onto it (the current ones, so the rotations below carry every
      workspace over). Then check the log: `kelso audit verify`. A fork or rollback alarm means the attacker
      changed the database or the pins: restore both from the last backup before the time window, from the same
      point in time ([16 Backup and restore](../design/16-operations.md#backup-and-restore)).
- [ ] Database: set a new password for the gateway's role (`kelso_app`) and for the owner role, and write the new
      URL into `KELSO_DATABASE_URL_FILE`. If the database ran on the compromised host, rebuild it too.
- [ ] TLS: a new private key and certificate; revoke the old certificate at the CA. Behind a proxy, run
      `kelso-gateway tls bind --cert …` for the new certificate.
- [ ] Other secrets in the install's environment file: the upstream OIDC client secret, mail and any API keys it
      holds. Rotate each at its issuer.
- [ ] With a remote key backend: revoke the old host's credentials to the KMS or Vault transit (its
      instance role, its token). From then on the stolen credentials sign and unwrap nothing. A KMS key that
      [seals the keyring file](../setup/aws-kms.md) changes nothing in this runbook: the keys were in the gateway's
      memory, so rotate all of them.

## 2. Root key and identity key (gateway stopped)

- [ ] Rotate the root key and rewrap every workspace's stored keys under it: `kelso-gateway keys rotate-root`. If it
  stops partway, `kelso-gateway keys rotate-root --rewrap-only`.
- [ ] Rotate the gateway identity key: `kelso-gateway identity rotate --yes`. The old key may be compromised, so
      brokers and CLIs must not follow the chain it signs; step 5 re-pins them by hand. Note the new `kelso-gw:`
      fingerprint it prints.
- [ ] Make a new keyring export to the recovery key: `kelso-gateway keys export --to-recovery-key --out FILE`.
      Exports made before hold the stolen root version; keep them only as long as the dumps taken with them.
- [ ] After your backup retention has passed, retire the old root version:
  `kelso-gateway keys prune-root --backup-retention 30d` (your retention), and delete the old exports
  ([16 Rotating and pruning the root key](../design/16-operations.md#rotating-and-pruning-the-root-key)). This
  doesn't take the old version from the attacker; it makes sure nothing of yours still depends on it.

## 3. Workspace signing keys (gateway running)

- [ ] Start the gateway: `systemctl start kelso-gateway`.
- [ ] Rotate every signing key with no overlap: `kelso-gateway keys rotate-signing --purpose all --revoke-previous`.
  - `token-sign`: the new key is active and the old ones are disabled. Access tokens they signed stop verifying
    within 30 seconds; clients refresh.
  - `grant-sign`: the new key is active and the old ones are disabled. No broker pins the new key yet: grants fail
    until step 5. Note the revoked kids the command prints.
  - `log-sign`: the new key is staged. The gateway's next checkpoint (within a minute: the rotation's own audit
    entry makes one due) is signed by both keys and activates it; from that checkpoint on, the old key's pinned
    window is closed. Check with `kelso audit verify` that the newest checkpoint is signed by the new key.
- [ ] Check the audit log for the three `key.rotated` entries.

## 4. Workspace MAC and data keys (gateway running)

The MAC and data keys are workspace keys in the database ([ADR-0053](../adr/0053-mac-and-data-key-rotation.md)).
The attacker may have them, and everything they protected up to now: approval inputs, withheld items, the broker CA
key, subscription keys, file handles. Rotating them stops forgery and makes a later leak of the database plus the
old keys open nothing new; step 6 rotates the secrets themselves at their source.

- [ ] Rotate the MAC and event cursor keys with no overlap:
  `kelso-gateway keys rotate-mac --purpose all --revoke-previous --all`. List cursors, remote sign-in tickets and
  event cursors made before stop working at once; clients list or sign in again. DPoP nonces fail once and clients
  retry; nonces under the revoked key stop within 30 seconds on every replica.
- [ ] Rotate the data keys: `kelso-gateway keys rotate-workspace --purpose all --all`. New data is sealed under the
      new versions at once. The gateway's sweep re-wraps every stored data key in the background and retires the old
      versions about 10 minutes after it has moved the last one.
- [ ] Follow the jobs: `kelso-gateway keys rewrap status --all`. Each purpose reaches `retired`. For a workspace no
      running gateway serves, run `kelso-gateway keys rewrap run --workspace wsp_…`. A `stuck` job names the table and
      row that doesn't open: fix or delete the row, then `keys rewrap run` resumes it.
- [ ] Check the audit log for the `key.rotated` entries and, per data purpose, a `key.retired` entry.

## 5. Brokers and CLIs

- [ ] Brokers: every broker must re-pin. Its pinned identity and its keyset are both the attacker's to use now.
      On each broker host, first run `kelso-broker trust revoke-key <kid>` for each grant kid step 3 revoked, so
      neither the re-join nor a later keyset can bring one back. Then, for each broker group, get a join command
      (`kelso-gateway admin join-token` for the default group; the web admin for others), stop the broker and run it on the broker
      host with `--rejoin` added: the broker keeps its identity and state and pins the new identity and keyset.
- [ ] A broker that ran on the compromised host: revoke it in the web admin, wipe its state, join a new broker on a
      clean host, and re-enter its connections' credentials (step 6).
- [ ] CLIs: every user runs `kelso login --gateway-identity kelso-gw:…` with the new fingerprint, which they get from
      you over a channel you trust, not from the gateway.
- [ ] Check every broker's change log for changes in the time window: `kelso-broker state log`.
- [ ] Reconcile receipts with the audit log for the time window: `kelso-broker receipts export` on each broker host,
  then `kelso audit reconcile --broker brk_… --receipts FILE`
  ([12 Reconciliation](../design/12-audit-log.md#reconciliation)). A receipt without an entry is an action the
  attacker hid. Exports in parts must overlap by at least the grace: start the next one at the result's `next_since`.

## 6. Credentials and secrets

- [ ] Service credentials held by a broker on the compromised host: revoke each at its service and enter a new one
      through a local path (on the broker host or with the CLI), not through the web admin.
- [ ] Service credentials pasted or OAuth flows started through the gateway's pages in the time window: the attacker
      could capture them before sealing. Revoke and re-enter them the same way.
- [ ] OAuth app client secrets entered in the web admin: rotate them at the provider.
- [ ] Webhook signing secrets and inbound secrets the gateway holds: rotate them, and update the receivers.
- [ ] Token families and sessions: revoke those created or used in the time window, and every bearer family (a
      forger with the old token key could mint tokens for those). When in doubt, sign every device and agent out
      and let users sign in again.
- [ ] Passkeys are not exposed (their private keys are on the users' devices); nothing to do.

## 7. Afterwards

- [ ] Re-run `kelso audit verify` and confirm the witnesses cosign the new checkpoints.
- [ ] Review the audit log for the time window: admin changes, new brokers, new connections, approvals.
- [ ] Write down what happened and when, and publish an advisory if users other than you are affected.
- [ ] Consider a non-exporting signing backend for the future (ADR-0047 stages): with it, step 3 also ends the
      forgery as soon as step 1 revokes the host's credentials.
