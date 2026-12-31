# 12. Audit log

Each workspace has its own append-only log of everything kelso decided and did. It is **hash-chained**: each entry
commits to its predecessor. It is also **Merkle-checkpointed**: signed tree heads can be cosigned by independent
witnesses. Anyone with read access can therefore check that history was neither rewritten nor forked
([ADR-0013](../adr/0013-audit-log-chain-merkle-witness.md)).

## What is logged

One entry per event. No content bodies, ever.

Content **hashes** are not content, but they are not anonymous either: a receipt's `respd`, and the `sha256` of a
file download (proposal, [25](25-files.md#audit-and-receipts)), let anyone who can read the log confirm whether a
**known** document or response passed through kelso. People who read the audit log are trusted with that; an agent or
app that reads its own entries is shown a file's digest only where it is of what was delivered
([redacted entries](#verification)).

| Kind | Examples |
|---|---|
| `call` | op/mcp/http/graphql call: decision, outcome, status, latency, bytes, grant id, broker receipt hash, screening summary; `call.read`, a declared read made for a call (its read op, purpose, grant, receipt, outcome; [09](09-connectors.md#declared-reads)) |
| `refusal` | refused before execution: authn failure (rate-capped), policy deny, broker refusal; `call.read_refused`, a declared read the gateway refused before signing it (a broker's refusal of a declared read is a `call.read` entry, so reconciliation matches its receipt) |
| `approval` | created, decided (with the signed statement `st` and the passkey evidence, [06](06-broker-protocol-and-grants.md#approval-statement)), expired, executed, failed, unknown |
| `content` | release of withheld items, detokenisation, filter-unavailable events |
| `admin` | any change: policy versions, connections, members, brokers, apps, tokens minted/revoked, ceilings, step-ups (with the summary the user saw); a ceiling changed at the broker (`kelso-broker ceiling apply`, a clip) is `connection.ceiling_changed` with the ceiling before and after (its `file_hosts` included), recorded when the broker's state report brings it; a record the broker answered with after the outcome of a change was lost is `connection.record_changed` (status `answered`), with both digests and every field that changed; a disabling the broker made later than the gateway, and every one that follows a removal, is `connection.disabled_at_broker`; a broker's word that it has no such connection, because its host deleted it, is `connection.deleted_at_broker`, once for each deletion; a broker's store from before disablings it had confirmed is `broker.store_restored`, with how many connections it is told to disable again; an enabling on the broker's host is `connection.enabled_at_broker`, and a change there that has the connection active but enabled nothing, because the gateway had disabled it and the broker hadn't confirmed that yet, is `connection.kept_disabled`, once per disabling; what became of the drafts kelso kept with a connection that was removed, or whose owner left, is `connection.drafts_ended`, with how many were deleted at the service and the ids, times and codes of those that are left |
| `auth` | sign-ins, failed assertions (rate-capped), device approvals, token family revocations, `passkey.registered` (with the public key) and removed |
| `config` | applied config bundles (source, hash, signer) |
| `system` | `audit.entries_lost`, entries that could not be written ([below](#entries-that-could-not-be-written)); key rotations, checkpoint publications, witness cosignatures received, log key changes |

### Entry shape

```json
{
  "v": 1,
  "seq": 18234,
  "time": "2026-12-05T10:41:07.123Z",
  "kind": "call",
  "tenant": "wsp_7x…",
  "chain": { "root": "usr_2k9…", "leaf": "agt_5q2…", "hash": "…" },
  "client_id": "https://client.example/metadata.json",
  "session": "ws_9q…",
  "call": "call_4d…",
  "connection": "con_…", "connector": "github@1.4.0",
  "tier": "op", "op": "github.issue.comment.create@1",
  "summary": "Comment on acme/api#412: \"Thanks, the fix looks good to me and…\"",
  "args_hash": "…",
  "decision": { "outcome": "ask", "rules": ["other-writes-ask"], "policy": "…", "floor": false, "taint": "base" },
  "approval": "apr_…",
  "grant": "…", "broker": "brk_…", "receipt": "…",
  "result": { "status": "ok", "http": 201, "bytes_out": 1832, "ms": 412 },
  "screening": { "fields": 1, "withheld": 0, "markers": 0, "pipeline": "…" }
}
```

- **Summaries** are rendered from summary-safe fields only, and after masking. A `sensitive` field never reaches an
  entry: it is replaced by `‹redacted:len›` before hashing. The log is never more revealing than the response.
- **Read calls** log identifiers, the GraphQL operation name and roots, and the **shape** of query text. Query text
  itself (search terms, JQL, mail search strings such as `from:alice@…`) is content, so it is `sensitive` by default:
  the entry stores its length and a keyed hash (workspace MAC key), never the text. An op may mark a query field
  `summary_safe` when its values are not content (a Jira project key filter, a fixed status list), and an admin may
  opt a connection into logging query text, as an audit entry of its own. "No content bodies, ever" therefore holds
  for query text too.

## Structure

```mermaid
flowchart LR
  E1[entry n-1] --> E2[entry n] --> E3[entry n+1]
  E1 -.leaf.-> T[(Merkle tree per workspace<br/>RFC 6962 hashing)]
  E2 -.leaf.-> T
  E3 -.leaf.-> T
  T --> C[Checkpoint: origin, size, root<br/>signed note, Ed25519]
  C --> W1[Witness A cosigns]
  C --> W2[Witness B cosigns]
```

- **Commitment:** `commit = SHA-256(salt ‖ JCS(entry))` with a random 16-byte `salt` per entry.
- **Chain:** `prev_hash(n) = SHA-256("kelso-chain-v1" ‖ prev_hash(n-1) ‖ commit(n))`. Detects edits, deletions and
  reordering with a linear scan. Cheap local verification.
- **Merkle leaf:** `leaf(n) = SHA-256(0x00 ‖ commit(n))` in an RFC 6962 tree. It gives logarithmic inclusion and
  consistency proofs, which witnesses and auditors need. A linear chain alone can't give these, and checkpoints
  signed with an HMAC could be verified only by the key holder.
- **Checkpoints** in the C2SP `tlog-checkpoint` format (a signed note):

  ```
  kelso.example.org/t/ten_7x…
  18235
  qvjB2Yd…base64 root…=

  — kelso.example.org/t/ten_7x… Az3G…signature…
  ```

  Issued every 1 000 entries or 60 s (whichever comes first, only if the log grew), signed with the workspace's
  audit-log key through `KeyWrapper.Sign`.
- **Witnesses** speak C2SP `tlog-witness`: the gateway submits the new checkpoint and a consistency proof from the
  witness's last cosigned size. The witness checks it and returns a cosignature (`tlog-cosignature`). The gateway
  stores the cosignatures and serves them with checkpoints.
- **Witness configuration** is per workspace, in the policy document's `audit:` section:

  ```yaml
  audit:
    witnesses:
      - name: team-laptop-witness           # C2SP vkey: <name>+<key hash>+<base64 Ed25519 public key>
        vkey: "team-laptop-witness+3c1a9f02+AXk…"
        url: https://witness.example.net/   # where the gateway submits checkpoints
    quorum: 1                               # cosignatures a checkpoint needs to count as witnessed
  ```

  - A checkpoint is **witnessed** when it carries at least `quorum` valid cosignatures from listed witnesses.
    `kelso audit verify` and the public checkpoint endpoint report the count. Verifiers choose their own quorum and
    their own witness list, and can require more than the workspace does.
  - Adding or removing a witness, or lowering `quorum`, is a policy widening (step-up). It is logged as a `system`
    entry.
  - Defaults: no witnesses in a fresh solo install (`kelso-witness` is planned), and `quorum: 1` once one is
    added. When too few witnesses respond within 10 minutes, a `witness_lag` alarm fires. The log keeps working
    either way.
  - A witness keeps its signing key in a local file or a hardware key and stores only the last cosigned size and
    root per log origin.
- **Entries are written in the same database transaction** as the state change they describe (approval transitions,
  policy versions). Entries for calls are written once the outcome is known, in one transaction with what ends with the
  call: its approval, the outcome under its `Idempotency-Key`, and for a fetch the file handle's attempt. A step of a call
  (a declared read, a file step) has an entry of its own, which ends nothing of the call. A gateway
  that stops in between leaves [the record of the call](#before-a-call), which becomes an entry with outcome `unknown`.

### Write path

1. **Inside the caller's transaction**, the entry row is inserted with its content, salt and leaf hash, but without a
   sequence number. That makes the entry durable exactly when the state change is.
2. **The sequencer** is part of the gateway's [background work](16-operations.md#background-work) and runs for a
   workspace when that has new entries. In one short transaction it assigns `seq` in insertion order, computes
   `prev_hash` and updates the head row. This is a group commit: callers never wait on the head-row lock, and the chain
   order is the sequencer's order. The lock on the head row also keeps several gateways on one database apart: each
   entry gets one number, whichever of them comes first.
   - **An entry the gateway writes itself** is picked up ≤ 50 ms after its commit: the commit wakes the sequencer in
     the same process.
   - **Any other entry** is picked up after about 5 s: one that the `kelso-gateway` command or another gateway wrote,
     or whose process ended between the commit and the wake-up. Every 5 s, one query asks which workspaces have
     entries without a number, or numbered ones whose checkpoint is due, because the gateway that would have signed it is
     gone.

   A database notification (`NOTIFY`) for each entry would cover both, but Postgres holds one lock for the whole
   server while a notifying transaction commits, so commits could no longer share a flush to disk.
3. The tree is maintained incrementally from sequenced entries (stored as tiles per C2SP `tlog-tiles`, so proofs are
   cheap reads). Checkpoints cover sequenced entries only, and the API reports unsequenced entries as "pending".
4. Self-hosted single-instance installs use the same path, with the same delays.

### Before a call

Before a request of a call leaves the gateway, a record says so in the database (table `call_starts`): the call, who asks,
the connection, the op and its decision, the broker, and the ids of the grants that may run. Arguments, their hash, paths,
the summary and the `Idempotency-Key` are not in it. The first request inserts it and each further one adds its grant, each
in a commit of its own before the request leaves. Without a database that can be written, no request of a call leaves: a
record that isn't written within 5 s is given up, and so is the count of an approval's grant.

- **It says what may have run, not that it did.** A request that is recorded and then never sent gets an entry with outcome
  `unknown` too, never one that is missing.
- **The end of the call deletes it,** in the transaction of the call's entry and of what ends with the call. Whoever deletes
  it owns the end. The entry has the record's id, so the log can't hold two for one call.
- **A gateway that is gone leaves it.** Another one, or the same after its restart, then ends the call as `unknown`: the
  entry `call.failed` with the code `gateway_restart`, all recorded grants and the time the call began (`started`); the
  approval; and the outcome under the key, so a retry gets `unknown_outcome` and sends nothing. While the record exists no
  gateway lets the key expire. What the call used of a limit stays used. This is
  [background work](16-operations.md#background-work). A gateway does the same for a call of its own whose end it couldn't record.
- **Every gateway holds a lease,** and a request is recorded only while the lease lives, by the database's clock. If a call
  was ended as `unknown` while it still ran, its result comes too late: the caller hears `unknown_outcome`, of a read too, and
  nothing else is written. One request that was recorded before may still leave after that. The entry already names it.
- **A first record may be committed after all** when the gateway has given it up, sent nothing and ended the call. The
  gateway removes it. If that gateway is gone too, another one finds this very call's entry under the record's id, removes
  the record without a second entry, and says so in its own log.

**What this covers** so far: the calls of ops, raw requests, a connected service's MCP tools, and uploads, with every request
such a call sends for itself. **Not yet:** reads that an op declares, downloads, and what a broker does with a credential or
with held mail. If the gateway stops while one of these runs, its entry is missing, and reconciliation finds the receipt
without one. The gateway starting and renewing sources, polls, notifications and sign-ins have no such record; they are
repeated or have entries of their own.

### Entries that could not be written

A change and its entry share a transaction, so neither exists without the other. Two sorts of entries have no such
transaction: those of something that already ran (a call at the broker, a file step), and those of refusals. They are
written after the fact, also when the caller has gone, within 30 s including the wait for a turn. That is the limit for
all such entries of one request together: only the time spent on writing them counts, and an entry for which nothing is
left is lost. The entry of the call itself has 10 s more, which the request's reads, file steps and refusals can't use
up. Two writes run at a time for what ran, and one at a time for refusals, of which at most 1000 wait. Refusals, which
anyone can cause, never take the turns of what ran, and together the writes leave a connection of the smallest default
pool to everyone else.

Some changes are made by the broker first and stored by the gateway after: a connection that is created, refreshed or
narrowed, and narrowed broker settings. The gateway stores them and their entry in one transaction, also when the caller
has gone. The entry then says more than that the change was made:

- `outcome: unknown`: the broker's answer never came, so it may or may not have made the change;
- `outcome: unfinished`: the broker made the change, and the gateway could not store it;
- `superseded: true`: by then the broker had reported a newer change of the connection, which the gateway kept. The
  digests in the broker's reports decide which one is newer.

If the log takes no entry at all, nothing is stored either. Whenever the gateway could not store or log what the broker
did, the caller gets `unknown_outcome`, whichever step failed, and should look at the connection or the broker before
trying again. A call that fails after the service answered follows the same rule
([02](02-architecture.md#the-call-path)).

If the database doesn't answer in that time, such an entry is lost, unless it is that of a call [with a
record](#before-a-call): that is written later, with outcome `unknown`. The chain is valid without it, so verification can't
show it; reconciliation finds a call that has a broker receipt and no entry, but not a refusal. So the gateway says it:

- its own log has an error line for each lost entry (`audit: an entry was lost`), with the workspace, the kind, the
  function and how many were lost since the start, and no content;
- `/readyz` shows `audit_losses` failing until the loss is on record ([16](16-operations.md#observability));
- once the log can be written again, `audit.entries_lost` (kind `system`) records how many entries of each kind were lost
  (`lost`) and between which times (`from`, `to`). An entry whose write ended without an answer counts as lost, though it
  may be there.

The gateway keeps these counts in memory until the entry is written. If it stops or restarts before that, the audit log
never mentions the loss, and only the lines in the gateway's own log remain.

## Verification

| Check | Who | How |
|---|---|---|
| Chain integrity | anyone with `audit:read` | `kelso audit verify --since …` recomputes commitments and the chain |
| Inclusion of an entry | auditor, user disputing an action | `GET /v1/audit/proofs/inclusion?seq=…&size=…` + checkpoint |
| Append-only between two checkpoints | witness, auditor | `GET /v1/audit/proofs/consistency?from=…&to=…` |
| No split view | users of different witnesses | compare cosigned checkpoints; a fork shows as two signed roots for one size |
| Gateway vs broker | admin | [reconciliation](#reconciliation) |
| An approval decision | the approver, an auditor | `kelso audit verify-approval <apr>`: checkpoint, inclusion, statement, passkey assertion. For a personal connection, its owner; an auditor with `--export` |

**Redacted entries.** The API shows some readers less than the committed body: an entry on another member's personal
connection is metadata only ([14 Shared and personal connections](14-team-mode.md#shared-and-personal-connections)),
and no view carries the `evidence` of a decision confirmed at the identity provider, which holds the approver's ID
token. The evidence is one signed encoding, so it is left out whole; an export and the approval's evidence
(`GET /v1/audit/approvals/{approval}`) carry it, the latter for a person with `audit:read` only: an agent, or
an app even when it acts as a person, gets that decision without it. Evidence made of passkeys alone is shown.
A file's digests ([25](25-files.md#audit-and-receipts)) are shown whole to a person who reads the audit log. An agent or
app, even one acting as a person, sees neither `sha256` nor `sha256_source` of an inline download, whatever the entry's
age, and of another download `sha256_source` only where it equals `sha256`.
The statement of an approval that binds a repository file's blob sha (`github.file.download`, `gitlab.file.download`) is
shown to a person who reads the audit log and to whoever may decide that approval. For anyone else, its requester
included, a decision's entry and its evidence leave out the `statement` and what is signed over it (`evidence`,
`client_decision`), whole, whatever the entry's age; a batch's statement when one of its items is such an approval.
The personal-connection rule holds for the approval's evidence too: for anyone but the connection's owner a decision
about it has a metadata-only entry, no statement, evidence or credential, and no passkey or app-key entries.
In each of these cases `verify-approval` reports `audit_withheld` (exit 4), not `audit_invalid`, and points to an export. When the
gateway can't look up whose connection an entry is on, the request fails; it never marks such an entry redacted.

Such an entry has `"redacted": true` and no salt, because the salt would let a reader test guesses of what is hidden.
`kelso audit verify` still proves for it what it proves for any entry without a body: its commitment gives its leaf
and the chain, and the recomputed root is the signed checkpoint's, so it can't have been changed, moved, dropped or
swapped since it was signed. What it can't prove is that the shown metadata is what was committed. So a redacted entry
isn't a problem, and isn't silently fine either: the report counts and lists it (`n_redacted`, `redacted`) and a note
says so. The mark excuses only the unseen body:

- a run that resumes after redacted entries keeps saying so: the state holds their number, the result reports it as
  `redacted_before`, and `kelso audit verify --full` lists them;
- an entry without a body and without the mark is still `body_missing`, and every mismatch of a redacted entry's
  commitment, leaf, chain or root still fails;
- a redacted entry accounts for no erased or pruned entry: what it says of itself is the gateway's word;
- an export holds every body, so there a redacted line is `body_missing`. An operator checks the bodies with
  `kelso-gateway admin audit-export` and `kelso audit verify --export FILE`.

**Whose keys.** Every check runs against log keys the client pinned, never against keys fetched with the data. The
CLI pins the first keys at `kelso login` through the gateway identity's signed `audit-keys` statement
([06](06-broker-protocol-and-grants.md#gateway-identity-and-tls)); later keys join only through a rotation checkpoint
a pinned key co-signed. Without a statement it asks, showing each key's id (the note key hash) and where to compare
it: the web admin's Audit page lists the same ids under "Log keys". When the gateway had no checkpoint at login, the
first audit command pins the keys; it checks them against the statement too, but pins them only once the user
confirms them, with `--expect` or `yes` on a terminal: off a terminal without `--expect` it refuses
(`audit_keys_unconfirmed`, naming the key ids) and pins nothing.

Pins belong to one workspace's log (its origin, `<host>/t/<workspace>`). When the gateway's workspace changes, a
profile signed in before keeps the old log's pins while every checkpoint the gateway serves is the new log's:
`kelso audit verify` then answers `audit_origin_changed`, naming both origins and key ids, instead of a bare
`audit_invalid`. A new sign-in to the new workspace (`kelso login`) pins its log as at first use once the owner
confirms the new key id (`--audit-key`, or `yes` on a terminal after the change is shown); without a new sign-in,
`kelso audit verify --repin` does the same (`--expect`, or the terminal). The identity statement alone never
replaces pins: the gateway names the workspace and holds the identity key, so a compromised gateway could otherwise
swap the pins at any sign-in. Unconfirmed, the old pins stay. The old log's stored checkpoint stays in `audit.json`,
ignored for the new origin. A new origin of the same workspace is still refused, `--repin` included: keys of one log
change only by rotation.

An approval decided after the latest checkpoint has no inclusion proof yet. `verify-approval` then reports
`audit_pending` (exit 7, retry later), not `audit_invalid`: nothing is wrong, and the next checkpoint (about a minute)
covers it. Saved evidence (`--save`) of such an approval is fetched again once a checkpoint covers it.

`kelso-witness` is an open, small binary anyone can run: a team member, the customer's security team, a partner. It
needs only network access to the checkpoint endpoint and stores its last cosigned checkpoint per origin.

## Broker receipt log

Each broker keeps its own hash-chained log of the receipts it signed ([06](06-broker-protocol-and-grants.md#receipts)),
in its local store, with checkpoints signed by its identity key. On laptop brokers the log rotates by size (default 64
MiB, keeping 8 segments). The newest checkpoint of each rotated segment is kept, so the chain stays verifiable. The size
is stored beside the log, so a start doesn't read the log; the chain is checked by an export's verifier, not at the
start. Stateless `gateway-sealed` pool brokers have no local log. They ship receipts to a sink the workspace chooses,
and without one, reconciliation for them is marked "not independent" ([06](06-broker-protocol-and-grants.md#receipts)).
`kelso-broker receipts export --since …` produces a signed bundle.

Formats are in `api/cddl/receipt.cddl` (`receipt-log-entry`, `refusal-tally`, `log-checkpoint`, `log-export`). An
entry holds either one receipt or a refusal tally, and its hash covers its `prev`, so each entry commits to the whole
chain before it. Refusals that execute nothing and that anyone holding an old grant can repeat (an expired or
replayed grant, and refusals before the rate limiter beyond a broker-wide budget) don't get a receipt each. They are
counted per refusal code into a tally that carries a running hash over the grant ids, and at most one tally is
appended per minute. A gateway resending grants therefore can't rotate real receipts out of the log. The broker's
change log uses the same structure, with its own domain tag and checkpoint content type
(`api/cddl/broker-local.cddl`).

### Reconciliation

On the broker host, `kelso-broker receipts export --out receipts.cbor [--since 24h]` writes the signed export
(`log-export`, with the broker identity key). The running broker builds it in memory (up to 512 MiB of entries,
about 1.3 times that while encoding); on a small host, export a long log in parts with `--from N` or `--since`. Then
`kelso audit reconcile --broker brk_… --receipts receipts.cbor [--since 24h]` matches broker receipts to gateway
entries by grant id, and checks that each matched receipt names the entry's call id (the `call` every grant of a
call carries, retries included) and, for a receipt `v: 2`, the op and connection the entry describes. It matches the
broker's poll receipts with the gateway's `watch.batch` and `watch.polls` entries
([23](23-events-and-watches.md#audit)). It runs in the CLI, not at the gateway, since the gateway is the party it
checks. Both sides are verified first, each against keys the user holds: the export against the broker identity key,
whose broker id must be the one named (`pkg/brokerlog`), and the gateway's log in full against the pinned log keys
(`kelso audit verify --full`). A log that doesn't verify is reported and not compared. The window ends when the
export was taken: the time in its signed head checkpoint, which the broker reads just before it reads its log, so no
receipt the export lacks was appended before then, however long the reading takes. A call entry without its receipt in
the export is judged by its own time:

- logged after the export's end (and not dated past the present): counted as `after_export`, not compared, however short
  the time between them. A receipt that is really missing there is found with the next export, if the two overlap (below);
- logged within the grace before the end: counted as `undecided`, with its sequence number in `undecided_entries`, and the
  result is `incomplete`. A gateway clock behind the broker's puts a call from after the export there, so the logs can't
  tell it from a missing receipt. A new export taken later than the grace decides it, if it overlaps (below); the same
  file gives the same answer each time. If every new export has other undecided entries, compare the two hosts' clocks;
- logged earlier: `entry_without_receipt`. Shortly before the end this can also come from a broker older than this rule,
  which dated the end after reading its log: a call that finished while it read looks like a loss. Update the broker, or
  compare a newer export, or use a `--grace` longer than the export took. An entry that a later export reaching back before
  it still lacks is a real one.

**Successive exports overlap by at least the grace.** Each must begin with a receipt logged at least the grace before the
previous export's end. If the next one starts later (`--from` the next receipt, or a daily `--since 24h`), an entry at the
seam whose receipt is missing is `undecided` or `after_export` in the first comparison and `not_in_export` in the second,
which is then `ok`. The result's `next_since` is the latest `--since` that leaves nothing out, for the export and for
`reconcile`: the time of a receipt at least the grace before the export's end and before every undecided entry, and not
after a receipt that still waits for its entry. It is a receipt's time because an export begins with the first receipt
after its `--since`, on a quiet broker much later. After an undecided `watch.batch` entry it is the export's first entry,
since a partial export doesn't compare batches without a receipt; compare a whole export now and then for the same
reason. An export without entries has none: the next must be a whole one.

An export without entries has no signed end, so every entry that needs a receipt is `undecided`: a broker that lost its
log doesn't pass. With `--since`, a receipt in the export from before the window still counts as there: an entry logged
long after it is `not_in_export`, and one right after `--since` without a receipt is a finding. Only where the export
itself starts later than the broker's log is an entry within the grace of its first receipt `not_in_export`.

A vendor MCP tool that ran and answered with an error (the entry's status `tool_error`) reconciles as `ok`, which is
what the broker's receipt records: the call ran and the service answered. So does a call that failed after the service
answered its last request (status `failed` with the answer's `http` status and no broker code: the service refused
it, a 400 or a 413 for a file too large, or the gateway refused the answer): the broker executed the request. The
receipt's own status (`st`) must then be the entry's `http`, or the pair is `outcome_mismatch`: an entry can't call
an answer the service accepted a refusal. A mail verb's answer has an SMTP reply code, or none for IMAP: a mail call
that failed after the server answered its last verb (a trash of a message that is gone: the server answered the move
`NO`, after the `imap.list` that found the trash folder) says `"answered": true` in its result, with that verb's
SMTP code or 0 as `http`, and reconciles the same way. A mail entry's `http` is always its last verb's: 0 for a send
whose last verb appended the sent copy. A mail call can go on past a verb the broker didn't execute and succeed (a
send whose sent copy the broker refused: the mail is sent): its entry's result then says `"last"` (`refused`,
`failed` or `unknown`), the last grant's outcome whatever the entry's status, and that is what reconcile compares
with the receipt. `last` never claims an execution.

A call that failed in the gateway after the service answered is `failed` too, with the answer's `http`, even when the
caller is told `unknown_outcome`: its `refusal` names the step that failed (`step`) and that step's own code (`cause`).
When the broker refused or failed the call's last request after an earlier write was answered, `refusal` also has the
broker's code (`broker`), and the result's `last` is that grant's outcome, for an HTTP call too.

An entry's `receipt` is the receipt of its last grant (`grant`), and `receipts` lists every receipt the gateway
received for the call, in grant order; a grant whose answer never came back (a timeout, a dropped tunnel) has none.
An earlier grant (a page of a multi-page call, a retry) whose broker receipt is in `receipts` is logged: it is
compared as the entry's claim of that receipt (its call must match, and a v2 receipt's op and connection), and is
not `learned`. One whose receipt the list doesn't name compares as a grant the entry records no receipt for. The
gateway writes an entry for every execution even when the caller has gone meanwhile (a client timeout): it logs
under a context the caller's can't end. Older pre-release gateways wrote the last receipt they received as
`receipt`, which was an earlier request's when the last one got no answer; reconcile reads a `receipt` that is the
broker's receipt of another grant of the same entry as no receipt for the last grant, so such an entry compares as
one that names none (`learned` when its outcome is `unknown`, a finding when it claims an outcome).

Executions are read from call and refusal entries and from the admin entries of credential actions (put, rotate,
`oauth.begin`, `oauth.complete`): every entry that names the broker and a grant (`pkg/tlog`, `CallEntry`). Admin
entries carry the grant's `call` too. Binding receipts to calls is what stops a gateway from accounting for an
execution it wants hidden by listing its grant on another entry, such as an earlier attempt of a harmless read.

| Finding | Meaning |
|---|---|
| `receipt_without_entry` | the broker executed something the gateway didn't log (a compromised gateway hiding actions, or a lost write) |
| `entry_without_receipt` | the gateway claims an execution the broker has no receipt for |
| `receipt_mismatch` | the entry's receipt hash isn't the broker's receipt for that grant |
| `call_mismatch` | the entry that lists the grant is not the call the broker executed it for |
| `outcome_mismatch` | the entry and the receipt disagree on the outcome: tampering or a bug |
| `duplicate_grant` | one single-use grant id on two entries or two receipts |
| `entry_unreadable` | a call entry whose body was pruned or erased in the window, or a watch entry that doesn't parse |
| `op_mismatch` | a receipt `v: 2` names another op than the entry that lists its grant, or the entry names none: an execution described as another op, such as a write logged as a read |
| `con_mismatch` | a receipt `v: 2` (or a poll receipt) names another connection than the entry |
| `poll_unlogged` | a poll receipt that no `watch.batch` entry names and no `watch.polls` range of its source covers: a poll the gateway doesn't account for |
| `batch_without_receipt` | a `watch.batch` entry names a receipt the broker doesn't have |
| `summary_mismatch` | a `watch.polls` entry's poll count or receipts hash isn't the broker's receipts in its range, or another summary covers them already |
| `src_mismatch` | a `watch.batch` entry names another source than its receipt |
| `redacted_not_personal` | the entry is redacted for you although the receipt's connection is shared or your own: the gateway withholds what it has no reason to. |

**What the entry says ran.** A receipt `v: 2` names the grant's op (`github.issue.get@1`; the tier name `http`,
`graphql` or `mcp` for raw and MCP calls; the action for credential grants, `put` … `oauth.complete`) and its
connection. The entry's op is its `op` member (`http.raw` and `graphql.raw` read as their tier; a raw call entry
also has `class`, its whole classification (by, kind, risk, effects, flow, the op or pattern id, and the candidate
ops of a route several share), and `http` or `graphql`, the request's method and path or type, roots and operation
name); an admin entry of a credential action names it by its event (`connection.credential_put` is `put`,
`connection.checked` is `check`, `connection.oauth_begun` and `connection.oauth_completed` are `oauth.begin` and
`oauth.complete`); the connection is its `connection` member. Brokers sign `v: 2`; `v: 1` receipts from older
brokers still verify and reconcile, without this check, and the report counts them (`receipts_v1`).

**Polls.** Every poll of a source has a receipt `v: 2` with `call: "poll"`, a random poll id in `gid` and the source
in `src`. A poll that sent a batch (outcome `ok` and pages: its `respd` isn't the digest of no pages) is named by
the batch's `watch.batch` entry (the receipt's hash), or by a `watch.batch_rejected` entry if the gateway rejected
the batch; either must name the receipt's source and connection. The gateway logs a rejection only for a source the
sending broker holds, or held until a removal less than a day before: a rejection for any other source id (one the
gateway doesn't know, another broker's) is counted and logged as a line, not audited, so a broker can't grow the
audit log with made-up sources. Every other poll (empty, failed or refused, a failed poll with
pages included) is covered by the `watch.polls` entry of its source whose receipt range holds its position. A
summary must account for exactly the receipts it covers: their number and `ReceiptsHash` over them in log order.
It covers at most its poll count (at most 100), never a receipt another summary covers, no receipt signed after the
entry was logged (plus the grace), and its range never starts at position 0 (positions start at 1); otherwise it is
`summary_mismatch`. So a gateway can't claim a poll that returned pages as empty, nor a summary for polls the broker
didn't count. A summary whose range reaches outside the export is checked as far as it can be (the same bounds,
without the hash) and counted in `summaries_outside`.

A poll receipt nothing covers is `poll_unlogged`, except near the end of the logs, where it is pending (the result
is `incomplete`, as for calls) or counted:

- a poll with a batch signed after the gateway log's last entry (less the grace) is pending;
- a poll without a batch whose summary was due (15 minutes plus the grace after the poll) before the export's last
  receipt, but after the gateway log's last entry, is pending: a gateway that stops logging while only quiet
  sources run doesn't pass;
- a poll without a batch whose summary isn't due yet may sit in a summary the broker hasn't sent: counted in
  `open_polls`, not compared.

A `watch.batch` entry whose receipt isn't in the export is judged at the export's end as a call entry is (`after_export`,
`undecided` or `batch_without_receipt`); with a partial export it is not compared (`not_in_export`).

On an honest system these leave poll receipts unmatched, as `poll_unlogged`:

- a batch lost in a broker crash before its ack ([23](23-events-and-watches.md#batches-over-the-tunnel)): at most one
  per source per broker restart;
- summaries the broker dropped beyond its queue of 4096 while no tunnel session took them (the broker logs each
  drop);
- summaries the gateway lost: its queue of 4096 per session was full, the session ended before the intake took
  them, or the intake failed (the gateway logs `poll summary lost` with the range);
- polls whose batches the gateway rejected for a source this broker doesn't hold (counted in the gateway's log,
  not audited): a broker polling a source the gateway removed more than a day before, or never gave it;
- during a tunnel outage longer than 15 minutes plus the grace, while the gateway keeps logging other entries: the
  summaries and unacked batches the broker holds. They reach the log after the broker reconnects: run reconcile
  again then;
- a poll that read pages and was still running when its source was removed: the broker sends no batch for a removed
  source. (A poll without pages that ends after the removal goes in a summary of its own, which the gateway logs.)

Older pre-release brokers and gateways left more on an honest system, which a reconcile over a log from those
releases shows (use `--since` the upgrade to compare only what later releases logged):

- a poll cut short by the broker stopping: its receipt was written but the scheduler didn't wait to count it before
  the store closed. The summary whose range spans it is `summary_mismatch` (one receipt more than its poll count;
  its hash is that of the others), the range's last receipt shows as `poll_unlogged`, and the broker's receipts
  stop there until it restarted;
- a poll without pages that ended after its source's removal (a consent revoked, watches paused or deleted): `poll_unlogged`
  within a second of the source's last summary;
- an execution whose caller went away while it ran (a client timeout as long as the service's): the gateway's write
  of its entry failed on the caller's ended context (logged as `audit append`), leaving its receipt
  `receipt_without_entry`, with a call id no entry names.

Rejected batches of the broker's sources (`watch.batch_rejected`) and the last summary of a removed source (from the
broker that held it, within a day of the removal) are logged, so neither leaves a poll unmatched. Before reading a
`poll_unlogged` as the gateway hiding polls, check whether the broker was disconnected or restarted at that time,
and the source's status (a removal); repeated ones on a connected broker, or after a re-run, are not explained by
these.

Not findings, but counted: refusals the broker tallied without a receipt each; `oauth_state_unknown` refusal
receipts with no entry (the broker executed nothing, and the gateway doesn't log refusals of anonymous requests,
i.e. a forged OAuth callback; any other refusal without an entry is `receipt_without_entry`, since those are the
traces of a gateway probing the broker); and gateway entries older than the export or `--since`. Executions an
entry records with outcome `unknown` and no receipt for (neither its `receipt` nor, for an earlier grant, one in its
`receipts`) that the broker settled as `ok` or `failed` are listed as `learned`, so the report shows every execution
whose result the log doesn't state.

An upload whose gateway stopped has an entry that can't describe the file: `file` holds only `direction` and
`unfinished: true`. Reconciliation has nothing to compare there, so it lists each such step as `files_unfinished`, with
the hosts and the digest of the answer from the broker's receipt. It counts as neither compared nor a finding. The mark is
accepted only in an entry with outcome `unknown` and code `gateway_restart`; anywhere else it is a `file_mismatch`. A
`kelso audit` that doesn't know the mark yet reports `file_mismatch` for all of them. Look at who could have stopped the
gateway when they repeat.

What reconciliation can't see: a receipt names the grant, the call, the op, the connection, the action hash (`rh`),
the outcome and the account, but the CLI doesn't hold the grant to recompute `rh`. A gateway that logs an execution
under its true grant, call, op and connection but describes its arguments falsely (another issue of the same
repository) is not detected, nor is one described before receipt `v: 2` (a `v: 1` receipt names no op or
connection). Reconciliation shows which executions and polls happened, of which op on which connection, and how they
ended; the entry's description of the arguments rests on the gateway. Raw and MCP receipts name only the tier
(`http`, `graphql`, `mcp`), not the request or tool, so an entry that describes a raw write as a raw read, or one
MCP tool as another, is not detected either. An additive receipt member (the grant's class, or the MCP server and
tool) would close this. Likewise for polls, a `watch.batch_rejected` entry covers a poll that sent pages exactly as
a `watch.batch` entry does: the receipt doesn't record the gateway's ack, so a gateway that takes a batch into its
queues (delivering its events) and logs it as rejected is not detected. The gateway had the content either way, so
nothing about the poll is hidden; the log's statement of which events reached the queues rests on the gateway.

Receipts newer than the gateway log's last checkpointed entry are pending and not compared. The result is then
`incomplete` and exits non-zero (`reconcile_incomplete`, exit 7), never `ok`. For `pending` receipts the same command
works again after the next checkpoint; for `undecided` entries only a new export helps. It lists the pending grant ids: which
receipts are pending is judged against the gateway's own log, so a gateway that stops logging or checkpointing must
not pass. The gateway checkpoints within about a minute of its next append; receipts still pending after 10 minutes
are called out, and a result that stays `incomplete` across checkpoints means the gateway does not log what the
broker did: treat it as a compromised gateway ([04](04-threat-model.md#compromised-gateway)). The two clocks and the
logging of one call may be up to `--grace` (default 30 s) apart at those edges. Any finding exits non-zero
(`reconcile_mismatch`).

A receipt whose entry is [redacted](#verification) isn't compared: the entry doesn't say which grant it records. That is
a redacted entry of the receipt's call that can record an execution (a call or refusal, or an admin action at the
broker such as a credential change or a decision on held mail; on the receipt's connection when it names one), or for a
poll a redacted watch entry on its connection; an approval or content entry of the call excuses nothing. The result counts such receipts as `withheld` and lists them in `withheld_receipts` with
the grant, call (or a poll's source), op and connection the broker signed, and is `incomplete`, never `ok`, because
only the gateway says the entry is redacted. Running again doesn't change that; ask the connection's owner whether the
calls are theirs. The CLI compares the connections with those `GET /v1/connections` shows you: one that is shared or
your own makes the receipt a `redacted_not_personal` finding. That list is the gateway's too, so this only catches a
gateway that contradicts itself; what it can't change is the connection in the receipt, so check yourself that you
don't know a listed connection as shared or your own. A `v: 1` receipt names no connection. A receipt without any entry
stays a finding.

Whoever runs the broker can run reconciliation, since the broker log stays on their host.

## Retention, pruning and erasure

- **Retention** is 400 days, for every workspace of the install. The operator sets another number of days, or `keep`, with
  `kelso-gateway serve --audit-retention` (`KELSO_AUDIT_RETENTION`). It is at least 35: an approval may wait for 30 days,
  and whoever decides or checks it needs the entries that led to it; the rest is for the call that follows and for clocks
  that differ. Set all gateways of an install alike: the shortest wins. A setting for each workspace is planned.
- **Pruning** removes entry bodies and salts older than retention but keeps `commit`, `leaf` and the chain. The tree
  and all checkpoints stay verifiable, and pruned entries show as "pruned" in verification. It is done once a day (UTC),
  so an entry can stay a day longer, and only for entries a signed checkpoint covers. Each pruning is recorded
  (`audit.pruned`). The entry's age counts by the earlier of the gateway's clock and the database's.
- **What stays:** `passkey.registered`, because an approval that is still kept is verified with the passkey's public key,
  however old the passkey is; an app's keys as long as a decision may rest on them ([35](35-client-approvals.md#audit));
  and the records of earlier prunings while nothing else is due.
- **An export never ends before the record of a pruning or erasure it shows**, because without the record it would look like a
  log somebody removed entries from. It goes on to a checkpoint that covers the record, waits up to two minutes for one, and
  fails if none comes. The gateway's own verification reads on to the record in the same way.

### Erasure

To erase personal data that leaked into a summary (a data-subject request), an admin erases one entry's body and
salt. The commitment remains, so the chain and tree still verify. The entry shows as "erased" with a reason and the
erasing admin, recorded as a new `admin` entry. Without the salt, the commitment doesn't reveal the erased content,
even for short or guessable summaries.

Planned: after an authorization has ended, only operational data stays that may be kept, and the log stays verifiable
([40](40-oauth-app-use.md#what-may-stay-afterwards)). [How the log does
that](#deleting-content-while-the-evidence-stays) is proposed below. Today an entry that approval evidence rests on can't
be erased.

## Deleting content while the evidence stays

**Proposed, not built** ([ADR-0067](../adr/0067-log-content-apart-from-evidence.md)). The rest of this
document says what kelso does today; besides pruning, [Erasure](#erasure) is the only deletion it has.

### Two ways

When an authorization ends, [what came from the service goes and operational data may
stay](40-oauth-app-use.md#what-may-stay-afterwards). The log can do that in two ways:

| | The small way: the whole entry goes | The split: the content goes, the rest stays |
|---|---|---|
| What the log still says | that there was an entry, and who deleted it | when, who, which operation, on which connection, who approved, how it ended |
| The chain and exports | hold | hold |
| Reconciliation | lost for these calls | everything but the bytes of files |
| A gateway that hides a call behind a deletion | can't be told from an honest one | is still found |
| Entries from before | work the same | can't be split afterwards |
| The broker's receipts | keep hashes of the request and the answer, and the account's id | new ones hold nothing that can be guessed |
| Work | a deletion by connection, and a mark that explains the missing entries | a second part for entries, receipt `v: 4`, sorting the members of every kind of entry |

This was tried with reconciliation's present tests, by taking the members away before they are read:

- **Only the operational part left:** one test fails, the one in which the gateway names other bytes of a file than the
  broker streamed. Every other finding is still made, also the ones about hidden calls, wrong operations and polls.
  For polls the trial still read `respd` to see that one was empty; [a member of the new receipt](#the-receipt) replaces
  that.
- **The whole entries gone:** 27 tests fail. An honest log of three calls shows six findings, one `entry_unreadable` and
  one `receipt_without_entry` for each call, and a hidden call looks the same as a deleted one.

**Recommendation: the split.** The small way loses exactly what may stay. It would also let whoever can end an
authorization remove the traces of what they did with it; for a managed workspace that is the product, which for this
reason [can't shorten the retention](37-managed-workspaces.md) either.

**The small way is enough** where nobody has to delete by connection, so for a standalone install with its own OAuth
apps: erasing one entry and the retention cover that today, and nothing needs to be built. It is also the only way for
entries from before the split.

**Only the format is urgent.** Each entry and receipt written before it can never be split, and stays until its
retention or the broker's rotation ends it. What deletes, and the pages for it, can follow when the first service needs
them.

### The entry

An entry gets a second part, `content`, stored beside the first and committed to by it:

```json
{ "v": 2, "kind": "call", "event": "call.completed", "call": "call_4d…", "op": "github.issue.comment.create@1", "…": "…",
  "content": "<hex of the content's commitment>" }
```

- **Commitment:** `SHA-256("kelso-entry-content-v1" ‖ content_salt ‖ JCS(content))`, with a random 16-byte
  `content_salt` of its own. It is a member of the entry, so `commit`, the chain, the tree and the checkpoints are
  computed as today.
- **Deleting** removes the content **and its salt**, in one statement. Nothing else of the row changes. What is left is
  a random-looking number: without the salt nobody can test a guess, not even a short one.
- **An entry without content has no such member.** Each part may have 16 KiB.
- **What isn't on the list of what stays goes.** A new member that nobody sorted lands in the content. A test holds the
  list against every kind of entry.
- **The copy for the filters** (`entry`, as `jsonb`) holds only the first part, so filters by connection, person and
  kind work after a deletion.

A deletion writes an entry of its own, `audit.content_deleted`: the connection, up to which number, how many entries,
who or what caused it and when. For single entries it lists their numbers. An entry whose content is missing without
such a record after it is a verification problem (`content_unrecorded`), as for [erased](#erasure) ones today.

### The receipt

Today a receipt has three members that depend on content: `rh` and `respd`, plain hashes of the request and of the
answer, and `acct`, the account's id at the service. They sit in a signed, chained log on another host, which may be a
laptop that is offline for weeks. Deleting there would need orders, answers and repeats.

**So the broker never gets anything to delete.** Receipt `v: 4` has one commitment instead of the three:

`c = SHA-256("kelso-receipt-content-v1" ‖ salt ‖ dCBOR({rh, respd, ? acct}))`

- **The broker makes the salt,** sends it with the three values beside the receipt (the *opening*), and keeps neither.
- **The gateway checks the opening** against `c`, and `rh` against the grant, as it checks `rh` today. It stores the
  opening in the content of the call's entry.
- **When the entry's content goes, the opening goes.** What is left at the broker says nothing about the content.
- **`v: 4` is for all receipts:** calls, polls (`src`) and file steps (`hosts`). It also has `empty: true` for a poll
  that returned no pages, which reconciliation reads from `respd` today. The opening of a poll is not kept; nothing
  reads it.
- The gateway names the hash of the signed receipt, as today. That hash covers `c`, so it stays the same after a
  deletion.

The price is paid at once, not only after a deletion: whoever has only the broker's log can no longer read the account's
id there, or compare a known request or document with a receipt. For that they need the gateway's log too. And if the
answer to a request is lost, its opening is lost. The outcome stays; `files_unfinished` then has no digest of the
service's answer.

### What stays and what goes

| Part of the log | Stays | Goes with the content |
|---|---|---|
| Every entry | version, kind, event, time, workspace, connection, connector | |
| Who | ids of the person, app, agent and chain; session; client | |
| Call, refusal, declared read | call id, op, tier, decision with its rules and policy version, approval id, broker, grants, receipt hashes; status, HTTP status, `answered`, `last`, time taken; refusal codes and the step; what a read was for; counts of the screening | `summary`, `args_hash`, size of the answer, keyed hashes of query text, the openings |
| Raw request | method, class | path, GraphQL roots and operation name |
| MCP tool | server, tool, class | hash of the arguments, hash of the definition |
| File | direction, way of delivery, hosts, what bound its link, `unfinished`, taint, handle and stage ids | name's length and hash, extension, types, class, size, `sha256`, `sha256_source`, findings |
| Watch and poll | source, kind, epoch and number, count of items, receipt hash; range, count and hash of the receipts of a summary | hash of the batch |
| Approval | id, call, op, connection, who asked, who decided what and when, with which credential, floor, quorum, expiry, result code | `summary`, the statement, the evidence, the app's signed decision, hashes of the input, the service's part of the result |
| Withheld content | count, reasons, ids of kelso | paths in the answer |
| Connection (admin) | event, ids, ceilings, outcome, order of the changes | label, account's id and name, configuration, the service's ids of drafts, digests of the record |
| Left call ([record](#before-a-call)) | all of `call_starts`: it has no content | |
| Members, policies, keys, the log itself | everything: they belong to no connection | |

Four of these need a word:

- **Hosts stay,** because they say where bytes went, and reconciliation compares them. For a service at one address they
  are the service's own. For a site or a server of the customer's they can carry its name. If an obligation covers that,
  `hosts` belongs into the commitment too, and then that comparison is lost as well. No service that needs a bound use
  is known to be of this kind.
- **The evidence of a decision goes as a whole.** The statement names the targets, and the passkey signs a hash of it.
  After that the log says who decided what, and nobody can prove it from the log any more.
- **A batch has one signature over several approvals,** and each decision's entry holds the whole batch. If one of them
  belongs to the connection, the evidence goes from all entries of the batch. The page says so before.
- **Names in rules** are the workspace's own words and stay. A rule should not carry a customer's name.

### What verification and reconciliation say

- **`kelso audit verify`** counts and lists entries with deleted content (`n_content_deleted`), beside pruned, erased
  and redacted ones. The first part is still proved, with its salt.
- **`verify-approval`** answers `content_deleted`: not valid, and not `audit_invalid`.
- **`kelso audit reconcile`** compares everything of the first part as today. For a file step whose content is gone it
  still compares the hosts, and lists the step under `files_content_deleted` with the hosts and the outcome from the
  receipt. If that is all there is, the status is `content_deleted`: not `ok`, and no finding. The exit code is 0,
  because running it again can't change it.
- **Content that is there must match.** An opening that doesn't fit `c`, or a digest of a file that isn't the opening's,
  is a finding (`content_mismatch`). A missing opening beside content that is there is one too, so a gateway can't leave
  it out quietly.
- **What a gateway that lies can gain:** it can delete content to avoid the comparison of a file, and say so in the log.
  It can't hide the call, its operation, its connection or its outcome.
- **An export** has the second part with its salt as long as it exists, and nothing in its place afterwards.

### Where else content lies

Deletion by connection covers this list. A test plants a word in each place and looks for it afterwards.

| Place | What happens |
|---|---|
| Events waiting for delivery, withheld items, kept items | deleted, after [drafts were ended](40-oauth-app-use.md#the-steps) |
| Approvals: preview, summary, context, input, statements, evidence, comments, result | deleted; id, status, times and people stay as long as the approval's row does |
| Open confirmations of such an approval | ended |
| Files that wait: stages with their pieces, handles with their targets | deleted; an open transfer ends first |
| `idempotency_keys` | the answer holds the decision or the problem's code, not the service's output. The row stays until its time is over, because it stops a second write; its hash of the request goes with it |
| `call_starts` | no content. It stays until the call has its end |
| Watches and sources: arguments, cursors | ended and deleted; the broker forgets a removed source's cursor and the ids it has seen |
| Marks of kelso's own writes, and the last error of a connection | deleted |
| The connection: label, account, configuration, its rules | deleted with it; its id is never used again |
| Change sets that name it | their bodies and differences are deleted |
| The workspace's policy | stays. It may name targets, but the workspace wrote it; the page lists the rules that name this connection |
| The broker: credential, record | [as design 40 says](40-oauth-app-use.md#revoking-at-the-service) |
| The broker's change log | keeps the ids of the objects and digests of the records. A digest covers the account's id, so it could confirm a guess of the whole record. Left as it is in the first version |
| Memory of running gateways and brokers | ends with the calls that the fence ends |

**Order.** Deleting is step 4 of [ending an authorization](40-oauth-app-use.md#the-steps): after the fence and after
open calls have ended or were [recovered](#before-a-call), so nothing writes content behind it. An entry that is written
later all the same is written without content. The deletion runs in batches, goes on after a restart, and each batch
writes its record in its own transaction.

**In the database** a deleted value leaves the files when PostgreSQL has cleaned the table and reused its write-ahead
log, not at the moment of the deletion.

### Old entries, and different versions together

- **Entries `v: 1` can't be split.** Deleting by connection removes them whole, body and salt. The record says how many,
  and the page says before: *"For these calls kelso can no longer compare its log with the broker's receipts."*
  Reconciliation counts receipts of that connection from before the deletion that have no entry as `entries_deleted`,
  and is then `incomplete`: it can't tell a deleted call from a hidden one.
- **Receipts `v: 1` to `3` keep their hashes** until the broker's log rotates them out, which on a quiet broker can take
  years. The deletion's record counts the calls that have such a receipt. Removing them earlier means giving up a whole
  section of the broker's log, with other connections in it; the first version doesn't offer that.
- **A broker writes `v: 4` only for a gateway that says it reads it,** as for [file steps](25-files.md#receipt-v3). A
  gateway says so only while every running gateway of the install reads it. With an older broker nothing breaks, and the
  hashes stay in its receipts.
- **An older gateway beside a new one** writes entries `v: 1`. It prunes and erases without knowing the second part, so
  the database does it: the trigger that guards the entries removes `content` and its salt whenever the body goes. Until
  it is updated it shows no summaries of new entries, and can't show the evidence of new decisions.
- **An older `kelso` CLI** still verifies the log it fetches, but shows no summaries of new entries. It refuses a new
  export as unreadable, skips receipts `v: 4` with an alert, and then reports batches of polls without their receipts
  and downloads without their digest. So the CLI is updated first; brokers and gateways follow in the [usual
  order](16-operations.md#upgrades).

Nothing stable has been released, so there is no conversion of old logs and no switch for the old format.

### What is lost

- **The bytes of a file** can't be compared with the receipt after the deletion.
- **What was approved** can't be proved from the log any more, only that it was, by whom and when.
- **What a call said or touched** is gone for the workspace too: an owner who asks later which issue it was gets no
  answer.
- **Copies are not reached:** earlier exports, what a sink or a webhook received, and what an app or agent stored. An
  earlier export with its salts still proves all it contains, also the deleted content.
- **Backups** hold the content until they run out. The operator states how long that is, as
  [`backup_days`](37-managed-workspaces.md). A restore brings the content back and forgets the deletion. If the mark of
  the ended authorization survived elsewhere, kelso deletes again; a deletion that a person asked for has to be
  repeated, and the steps after a restore say so.
- **What stays is still about people:** who used which operation of which service, and when. It isn't anonymous, and the
  retention ends it.

### Settings

Somebody who doesn't care sets nothing: the log is kept as today, and content that must go goes by itself.

| What | Default | Who changes it |
|---|---|---|
| How long entries are kept | 400 days, at least 35 (as today) | the operator |
| How long their content is kept | as long as the entry; a shorter time is at least 35 days | the operator; for each workspace later |
| Content when an authorization of a [shared app or a product's app](40-oauth-app-use.md#the-app-on-a-credential) ends | deleted | nobody: it is an obligation |
| Content when a connection with the workspace's own app is removed | kept | whoever removes it ticks "also delete the content in the log" (`admin:audit` and a step-up) |
| Content of a connection that stays | kept | an owner or admin with `admin:audit` and a step-up |

An agent never deletes from the log. A product may end what it authorized, and the content goes with that, but it can't
shorten a retention. After an app was removed only the left column of the [table](#what-stays-and-what-goes) remains.

### The first version

1. **The entry's second part:** the sorted members, the commitment, the trigger, the export, `verify` and `reconcile`.
2. **Receipt `v: 4`** and its opening.
3. **Deletion by connection:** the list of places, the record, the order with an ending authorization. Needed before the
   first service with [bound uses](40-oauth-app-use.md#permitted-use) is turned on for a hosted install.

The first two change formats and should come before the first stable release. If a service is needed before they are
done, the small way may stand in for it, with the sentence quoted above.

**Left out:** a retention for each workspace, a shorter time for content than for entries, removing a section of the
broker's log, a commitment for `hosts`, deleting content by person or by target, showing the first part of entries that
are [redacted](#verification) today, and telling sinks about a deletion.

## Export

- **Format:** JSON Lines of entries (with salts) plus checkpoints and cosignatures. Each export file ends with the
  checkpoint covering its last entry, so a receiver can verify it offline with the open verifier.
- **Sinks** behind the `AuditSink` interface: file, S3-compatible object storage and webhook are open. Other
  systems, such as a SIEM, can be fed behind the same interface.
- **On the host:** `kelso-gateway admin audit-export --out FILE` (or `--out -`) writes the workspace's log up to its
  latest checkpoint in this format, from `--from SEQ` if given; `kelso audit verify --export FILE` and
  `kelso audit verify-approval apr_… --export FILE` verify it offline. It is the way to verify a decision confirmed
  through the upstream provider (ADR-0027), and for an auditor one about another member's personal connection. Entries
  after the latest checkpoint wait for the gateway's next one.

```go
// AuditSink receives entries after they are committed. Delivery is at-least-once,
// ordered per workspace; sinks dedupe by (workspace, seq).
type AuditSink interface {
	Deliver(ctx context.Context, batch []CommittedEntry, cp *Checkpoint) error
}
```

## API

| Route | Scope |
|---|---|
| `GET /v1/audit/entries?since_seq=&kind=&connection=&principal=&since=&until=&limit=` (`kelso audit list`) | `audit:read` |
| `GET /v1/audit/checkpoints/latest` (signed note + cosignatures) | `audit:read`, or public per workspace setting |
| `GET /v1/audit/proofs/inclusion`, `/consistency` | `audit:read` |
| Planned, with the witnesses: the tree's tiles (C2SP tlog-tiles, read-only) | `audit:read` |
| `POST /v1/audit/entries/{seq}/erase` | `admin:audit` + step-up |

The list's `since` and `until` keep the entries written in `[since, until)`, by `created_at`: the database clock when
the entry was inserted, which stays when a body is pruned or erased. It is not the `time` inside the entry, which
clients show and which can differ from it slightly, so an entry shown just before midnight can fall in the next
day's range. `until` must be after `since` (`invalid_input`). They combine with every other
filter and with `since_seq` paging. The workspace's `audit_entries_time` index (workspace, time, sequenced entries only)
serves a range with fewer entries than a page; a wider range fills its page sooner from the workspace's sequence index.
Neither reads another workspace's rows.

Who reads what with `audit:read`:

- **A person** (a user's web session or a device token, such as the CLI's) reads the whole workspace log, its proofs
  and any approval's evidence. Only roles holding `audit.read` (owner, admin, auditor) get the scope
  ([14](14-team-mode.md)).
- **An agent** (and an app or service) reads only its own entries, those its chain ends with, and the evidence of
  approvals it may see (its own requests, or ones it may decide), whatever scopes it holds. Asking for another
  principal's entries is `insufficient_scope`.

Members of a team can read entries about their own principals and their own personal connections (a later release;
members hold no `audit:read`).
