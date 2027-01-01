# ADR-0053: Rotate the MAC and data keys, and re-wrap stored data keys in a background job

- Status: accepted
- Date: 2026-12-09
- Deciders: maintainers
- Related: [ADR-0046](0046-root-key-and-workspace-keys-in-the-database.md),
  [ADR-0047](0047-signing-keys-behind-a-signer.md) (follow-up "rotation commands for the MAC and event cursor keys,
  and the DEK re-wrap job"), [11 Rotation](../design/11-data-model-and-keys.md#rotation),
  [Runbook: gateway host compromised](../security/host-compromise.md)

## Context

ADR-0047 gave the signing keys an overlap, a schedule and `keys rotate-signing --revoke-previous`. The workspace's
symmetric keys had no rotation at all, so the host-compromise runbook could only say "move the workspace to a fresh
deployment" for them. They are workspace keys in the database (`workspace_keys`, wrapped under the root key), and
`keys.Manager` already records versions with `next → active → retiring → disabled`.

Inventory, from the code:

| Purpose | Kind | Uses | Stored output | Carries its version |
|---|---|---|---|---|
| `mac` | HMAC-SHA-256 | list cursors (`opruntime.SealCursor`: the cursor key is a MAC of a label) | cursor, minutes to hours in a client | before: no |
| | | remote sign-in tickets (`tokens.StartRemoteSignIn`) | ticket, 10 min | before: no |
| | | step-up challenges | database row, 120 s | yes (the row names the version) |
| | | DPoP nonces | none (a client retries with a fresh nonce) | n/a |
| | | audit keyed hashes (`audit.query`, file names) | digests in audit entries | before: no |
| `event-cursor` | AEAD | event queue cursors | cursor in a client | yes; the active and retiring keys were already tried |
| `data` | KEK | DEKs of held calls' inputs (`approvals.input_*`), withheld values (`withheld_items.value_*`), the broker CA key (`broker_cas.key_*`), the audit pin file (local, per process) | wrapped DEKs | yes (`key_ref` + version) |
| `event-queue` | KEK | subscription keys (`subscriptions.key_*`) | wrapped DEKs | yes |
| `file-handle` | KEK | file handles (`file_handles.input_sealed`, live 10 min); staged uploads (`file_stages.key_wdek`, `key_kref`; 30 min, or until a held upload's approval ends) | a JSON blob `{k, w, c}`; the stage's wrapped data key and its reference | yes |

Not in the inventory: `oidc_links.idp_refresh_token` (no code seals it yet), `credentials_sealed.wrapped_dek` (sealed
by the broker pool's key, not a workspace key) and pseudonyms (not built before R4).

## Decision

### 1. MAC keys: a version on everything stored and an overlap

- Everything a MAC key produces that outlives a request names the key version: list cursors are
  `version (4 bytes, big-endian) ‖ AEAD` with the version in the AAD (`kelso-cursor-v2`); remote sign-in tickets carry
  `k` (format `v: 2`); audit keyed hashes record `key`. Older cursors and tickets fail closed (the client lists again,
  or signs in again).
- `keys.Manager.MACWith(workspace, version, …)` computes under a named version, and only if it is active or
  retiring inside its overlap (`ErrKeyUnusable` otherwise). `MACKeys` lists the same set.
- `keys.Manager.RotateMAC(workspace, purpose, {Overlap, RevokePrevious})`. Overlap: 24 hours by default for `mac`
  and `event-cursor`, at least 15 minutes. The serve sweep's `ExpireRetired` disables the previous version when the
  overlap ends; `--revoke-previous` disables it at once.
- Command: `kelso-gateway keys rotate-mac --purpose mac|event-cursor|all [--overlap D] [--revoke-previous]
  [--workspace W | --all]`, one `key.rotated` audit entry per purpose. No schedule: MAC keys rotate on demand.
- When pseudonyms are built, their lookup MAC must name its version too; a rotation then re-keys lookups lazily or
  in a job like the one below.

### 2. Data keys: rotate, then re-wrap every stored DEK, then retire

- `keys rotate-workspace --purpose data|event-queue|file-handle|all [--workspace W | --all]` stages and activates a
  new KEK version (`keys.Manager.RotateKEK`): new DEKs are wrapped under it at once. The previous version becomes
  `retiring` with no deadline (it still opens stored DEKs). The command records a re-wrap job and audits
  `key.rotated`.
- **Re-wrap, not re-encrypt.** A step unwraps a DEK with the version it names and wraps it again under the active
  version, with the same AAD (`keys.Manager.RewrapDEKIn`). The DEK and the ciphertext don't change. Re-encrypting
  would not change what a past holder of the old KEK could read (they had the DEKs), and the secrets themselves are
  rotated at their source (runbook step 6).
- **One job per (workspace, purpose, target version)** in `key_rewrap_jobs`. States: `rewrapping`, `rewrapped`,
  `retired`, plus `superseded` (a newer rotation took over; its job covers every older version) and `stuck`.
- **Steps are transactions.** A step locks the job row (`FOR UPDATE SKIP LOCKED`), re-wraps one batch (200) of one
  source past the job's cursor (`source`, `after_key`) with a compare-and-set swap (the row still holds the wrapped
  key that was read), and saves the progress in the same transaction. A crash loses at most the batch in flight,
  which the next step redoes; a row already moved is not under an older version and isn't scanned again
  (idempotent). Several gateway instances run the same jobs: one holds a job's row per step, and the others skip it
  and try the next job.
- **Sources** are the packages that own the tables (`approvals.InputKeys`, `content.ValueKeys`,
  `tunnelhub.CAKeys`, `events.SubscriptionKeys`, `files.HandleKeys`). A test checks that every wrapped-key column
  (`*_wdek`, `*_kref`, `*_sealed`, `wrapped_dek`), in the migrations' text and in the migrated schema, has a source or
  a recorded reason not to, and that a column excused because nothing writes it is named by no query.
- **Local copies.** The audit pin is a file each gateway process seals under the data key. Only a runner that owns
  it (the serving gateway) reseals it, on every sweep while a job of its purpose is live (so an instance whose steps
  another instance's lock skips still moves its copy); a runner in a host command leaves a `data` job at
  `rewrapped` until the gateway has done so.
- **Retire.** When a pass finds nothing left, the job goes to `rewrapped` and waits a grace period (10 minutes) for
  writes that read the old version before the rotation and commit after the pass. Then it counts again under the
  purpose's lock; anything found starts another pass. With nothing left, `keys.Manager.RetireKEKIn` disables every
  retiring version below the target (in the same transaction), the job becomes `retired` and the gateway audits
  `key.retired` with the versions.
- **Stuck.** A pass that moved nothing while some rows still don't open under the version they name puts the job in
  `stuck` with the error (table and row). Nothing is retired. `keys rewrap run` resumes it after the row is fixed or
  deleted. Passes are capped at 1000.
- **Where it runs.** The serving gateway's sweep (every minute) runs its workspace's jobs for at most 20 seconds.
  `keys rewrap run [--workspace W | --all]` runs them to the end in the command (a stopped gateway, or workspaces no
  running gateway serves) and resumes stuck jobs.
- **Observability.** `keys rewrap status [--workspace W | --all] [--json]` prints each job's state, pass, moved count,
  last error and the keys left per source; the sweep logs progress and stuck jobs at warn; the audit log has
  `key.rotated` and `key.retired`.
- Retiring disables the version's `workspace_keys` record; the root-wrapped material row stays. A per-version
  destroy of material is not possible today: a workspace whose material is not active reads as shredded.

### 3. Signing keys: review fixes on ADR-0047

- `log-sign` has no overlap: the previous key's `retire_after` is the activation time, so it stops being a verifier
  at once and the sweep disables it. `--overlap` with `--purpose log-sign` is refused; with `--purpose all` it applies
  to the others and the command says so.
- The scheduled rotation's audit entry uses the gateway's injected clock.
- `signer.Remote` caches at most 4096 public keys.
- `/.well-known/jwks.json` is cacheable for 5 minutes (`Cache-Control: public, max-age=300`); a verifier that meets an
  unknown `kid` refetches.
- After a `grant-sign --revoke-previous`, brokers run `kelso-broker trust revoke-key <kid>` first and then re-join
  (`--rejoin`), so the re-join can't bring a revoked key back.

## Consequences

- The host-compromise runbook can rotate every workspace key, not only the signing keys.
- A `data` rotation's previous version stays usable until every stored DEK has moved and the grace has passed. A
  stuck job keeps it usable indefinitely, visibly in `keys rewrap status` and the logs.
- Cursors, remote tickets and audit keyed hashes changed format; cursors and tickets in flight during the upgrade
  fail once. Audit verification is unaffected (the entries' commitments don't depend on the key).
- DPoP nonces aren't versioned: after a rotation a client's nonce fails once and it retries. Each replica makes the
  nonce MAC again under the current key at least every 30 seconds, so after `--revoke-previous` no replica issues or
  accepts a nonce under the revoked key for longer than that.
- Retired material stays in the database wrapped under the root key until the workspace is shredded; rotating the
  root key and pruning it after the backup retention is what makes old database copies useless.

## Alternatives considered

- **Re-encrypt the data under new DEKs:** more writes and more code per table for no gain against a past key
  holder; rotating the secrets at their source is what helps.
- **Re-wrap inside `rotate-workspace`, synchronously:** a long transaction on large tables, no progress, and a
  second instance would block or race; a resumable job is needed anyway for crashes.
- **An advisory lock per job:** works, but `FOR UPDATE SKIP LOCKED` on the job row ties the lock to the transaction
  that saves the progress, so there is no lock to leak.
- **Rotate MAC keys with no overlap:** breaks every list cursor and remote sign-in in flight at each rotation;
  `--revoke-previous` remains for incidents.

## Open questions

- An admin API endpoint (and web admin view) for the re-wrap progress, instead of only the command and logs.
- A per-version destroy of retired material, which needs the shredding check to tell a retired version from a
  shredded workspace.
- Several gateway instances with separate state directories each hold an audit pin. Each running instance reseals
  its own within a minute, well inside the 10-minute grace, but the job checks only the pin of the instance that
  retires it: an instance stopped for the whole grace finds its pin under a disabled version when it starts. Should
  the pin move to the database, or the job wait for a heartbeat from every instance? Today such an instance fails
  closed: its pin no longer opens (`ErrBadPin`), it raises the pin alarm and signs no checkpoint until an operator
  re-adopts the pin (`kelso-gateway admin audit-pin --adopt`, with that instance's state directory). This must be settled before
  instances with separate state directories are supported; one instance, or instances sharing a state directory, are
  covered.
