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
| `approval` | created, decided (with the evidence and, inside it, the signed statement `st`, [06](06-broker-protocol-and-grants.md#approval-statement)), expired, executed, failed, unknown |
| `content` | release of withheld items, detokenisation, filter-unavailable events |
| `admin` | any change: policy versions, connections, members, brokers, apps, tokens minted/revoked, a new agent with whose it is and who made it (`agent.created`: `owner`, `by`, which names an app by its own id), ceilings, step-ups (with the summary the user saw); a ceiling changed at the broker (`kelso-broker ceiling apply`, a clip) is `connection.ceiling_changed` with the ceiling before and after (its `file_hosts` included), recorded when the broker's state report brings it; a record the broker answered with after the outcome of a change was lost is `connection.record_changed` (status `answered`), with both digests and every field that changed; a disabling the broker made later than the gateway, and every one that follows a removal, is `connection.disabled_at_broker`; a broker's word that it has no such connection, because its host deleted it, is `connection.deleted_at_broker`, once for each deletion; a broker's store from before disablings it had confirmed is `broker.store_restored`, with how many connections it is told to disable again; an enabling on the broker's host is `connection.enabled_at_broker`, and a change there that has the connection active but enabled nothing, because the gateway had disabled it and the broker hadn't confirmed that yet, is `connection.kept_disabled`, once per disabling; what became of the drafts kelso kept with a connection that was removed, or whose owner left, is `connection.drafts_ended`, with how many were deleted at the service and the ids, times and codes of those that are left |
| `auth` | sign-ins, failed assertions (rate-capped), device approvals, token family revocations, `passkey.registered` (with the public key) and removed |
| `config` | applied config bundles (source, hash, signer) |
| `system` | `audit.entries_lost`, entries that could not be written ([below](#entries-that-could-not-be-written)); key rotations, checkpoint publications, witness cosignatures received, log key changes |

### Entry shape

Work stated by a managing app names `acting_user`: the kelso user `id`, the product's `external_id`, and the app
`stated_by`. This identifies the product's statement, not a kelso sign-in. The ids stay in the entry; `external_id` is
deletable content. `token.assertion_issued` records each issued assertion token with the app, key, family and session.

An entry has two parts. The first says who did what, when, on which connection and how it ended, and is what the log
commits to. The second, its **content**, has everything else, and the first commits to it. So the content can be deleted
one day while the log keeps verifying ([why, and what lies where](#deleting-content-while-the-evidence-stays)).

```json
{
  "v": 2,
  "time": "2026-12-05T10:41:07.123Z",
  "kind": "call", "event": "call.completed",
  "tenant": "wsp_7x…",
  "chain": { "root": "usr_2k9…", "leaf": "agt_5q2…", "hash": "…" },
  "access": "fam_…",
  "client_id": "https://client.example/metadata.json",
  "consumer": "programs", "use": "agent", "way": "api",
  "session": "ws_9q…",
  "call": "call_4d…",
  "connection": "con_…", "connector": "github",
  "tier": "op", "op": "github.issue.comment.create@1",
  "decision": { "outcome": "ask" },
  "approval": "apr_…",
  "grant": "…", "broker": "brk_…", "receipt": "…",
  "result": { "status": "ok", "http": 201 },
  "content_commit": "…"
}
```

```json
{
  "chain": { "ids": ["usr_2k9…", "agt_5q2…"] },
  "summary": "Comment on acme/api#412: \"Thanks, the fix looks good to me and…\"",
  "args_hash": "…",
  "decision": { "rules": ["other-writes-ask"], "policy": "…", "floor": false, "taint": "base" },
  "result": { "bytes_out": 1832, "ms": 412 },
  "screening": { "fields": 1, "withheld": 0, "markers": 0, "pipeline": "…" }
}
```

- **`consumer`** says for whom the call was, as its grants do: `kelso`, `programs` or an app's id
  ([40](40-oauth-app-use.md#the-consumer)). It is absent when the gateway doesn't know. A renewal by kelso itself names
  whose item it renews.
- **`use`** says for what the call was, as far as kelso knows: `agent` or `without_agent`
  ([05](05-identity-and-tokens.md#the-use-of-a-caller)). **`way`** is how it went to the service: `api`, or `tool` for a tool of
  the service's MCP server ([09](09-connectors.md#a-providers-rule)). It is absent when certainly nothing was
  sent, and for mail.
- **`access`** is the id of the [access](05-identity-and-tokens.md#the-clock) the caller came with: a sign-in, a connected app or
  an agent's own login. Calls, refusals and approvals name it, so that the log shows what was done with one access, also
  when the same agent had another before. It is absent without one: for a person in the web admin, a request refused before
  anybody was recognised, and a renewal by kelso itself. The entries of an approval name the access of the request, whoever
  decided or ended it; a decision of an app that kelso refused (`approval.client_refused`) names the app's.
- **`read_approval`** is on a page of a long read that went ahead under the approval of the read's first page
  ([39](39-long-reads.md#one-approval-for-a-whole-read)).
- **Summaries** are rendered from summary-safe fields only, and after masking. A `sensitive` field never reaches an
  entry: it is replaced by `‹redacted:len›` before hashing. The log is never more revealing than the response.
- **Read calls** log identifiers, the GraphQL operation name and roots, and the **shape** of query text. Query text
  itself (search terms, JQL, mail search strings such as `from:alice@…`) is content, so it is `sensitive` by default:
  the entry stores its length and a keyed hash (workspace MAC key), never the text. An op may mark a query field
  `summary_safe` when its values are not content (a Jira project key filter, a fixed status list), and an admin may
  opt a connection into logging query text, as an audit entry of its own. "No content bodies, ever" therefore holds
  for query text too.
- **Size.** The first part holds at most 64 KiB of canonical JSON, the content 128 KiB. In a content over 16 KiB the gateway
  replaces the largest values by `‹truncated:len›`, so that an action that already happened is always logged. A member
  that lies in both parts is an object, and is cut inside: a text in its place would contradict the other part. The
  [openings](#the-entry) of receipts are never cut and don't count for the 16 KiB. An approval's decision is the exception,
  because its evidence proves something only while it is whole: it may use the 128 KiB, nothing in it is replaced, and a
  decision that doesn't fit is refused and not taken. Its statement is inside the evidence that signs it, and is a member
  of its own (`statement`) only in a client's decision, which has no such evidence. That leaves room for a
  [batch](08-approvals.md#approval-fatigue) of 20 with both evidences of a floor action.
- **Entries from before the split** (`v: 1`) have one part, which holds everything, and stay readable as they are.
- **Entries from before the rule about decisions** can lack the evidence of a decision: when about 14 or more requests
  were approved with one touch, or fewer large ones, `evidence` is a `‹truncated:len›` mark. The chain is valid, but
  `verify-approval` can't prove these decisions, and nothing can repair the entries.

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

1. **Inside the caller's transaction**, the entry row is inserted with both parts, their salts and the leaf hash, but without a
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

Before a request of a call leaves the gateway, a record says so in the database (table `call_starts`): the call, who asks and with
which access, the connection, the op and its decision, the broker, and the ids of the grants that may run. Arguments, their hash, paths,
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
- **A workspace that is being deleted** still ends its calls. The seal after which nothing is written there
  ([11](11-data-model-and-keys.md#deletion-and-crypto-shredding)) waits until it has no record left.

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

The decision of an approval's entry is `approve`, `answer` or `deny`. `answer` is a person's response to a service's own
question, which may say no. `verify-approval` proves it like an approval, checks that the signed statement says `answer`
too, and lists what was chosen as `service_answers` ("choice 2"). The service's words for it aren't in the log. Entries
from before this word existed say `approve`, and still verify.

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
An entry whose content came for somebody who [withdrew from the connection's credential that brought
it](40-oauth-app-use.md#where-it-is-decided) is shown to nobody with that content, and a decision about such a
call without its statement and evidence. The entry keeps [what stays](#what-stays) and has `withheld` with the `reason`
and, in `detail`, who can change it; it is shown whole again once they agree again.
In each of these cases `verify-approval` reports `audit_withheld` (exit 4), not `audit_invalid`, and points to an export. When the
gateway can't look up whose connection an entry is on, the request fails; it never marks such an entry redacted.

Such an entry has `"redacted": true` and neither salt, whichever part was changed, because the salt would let a reader
test guesses of what is hidden. `kelso audit verify` still proves for it what it proves for any entry without a body:
its commitment gives its leaf and the chain, and the recomputed root is the signed checkpoint's, so it can't have been
changed, moved, dropped or swapped since it was signed. What it can't prove is that the shown metadata is what was
committed. So a redacted entry isn't a problem, and isn't silently fine either: the report counts and lists it
(`n_redacted`, `redacted`) and a note says so. The mark excuses only the unseen body:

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
call carries, retries included), the op and connection the entry describes (receipts from `v: 2`), and for whom it ran
(`v: 4`). It matches the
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

When a limit refused the call, its `refusal` names the deciding rule (`rule`) and the place whose limit it is (`layer`),
as the caller's `decided_by` does ([13](13-public-api-and-integrations.md#errors)). Where the caller isn't told the place,
the entry leaves it out too, because the caller may read their own entries. Both are content.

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
| `consumer_mismatch` | a receipt `v: 4` names another [consumer](40-oauth-app-use.md#the-consumer) than the entry: an execution for one app described as another's. An entry that names the receipt and no consumer is one too. Not compared where the receipt names none, or the entry names neither, as that of a call recovered after a restart |
| `content_missing` | an entry names a receipt `v: 4` and has no [opening](#the-receipt) for it |
| `content_mismatch` | the opening an entry has for a receipt `v: 4` isn't the receipt's |
| `poll_unlogged` | a poll receipt that no `watch.batch` entry names and no `watch.polls` range of its source covers: a poll the gateway doesn't account for |
| `batch_without_receipt` | a `watch.batch` entry names a receipt the broker doesn't have |
| `summary_mismatch` | a `watch.polls` entry's poll count or receipts hash isn't the broker's receipts in its range, or another summary covers them already |
| `src_mismatch` | a `watch.batch` entry names another source than its receipt |
| `redacted_not_personal` | the entry is redacted for you although the receipt's connection is shared or your own: the gateway withholds what it has no reason to. Not for an entry with [`withheld`](#verification) |

**What the entry says ran.** A receipt `v: 2` names the grant's op (`github.issue.get@1`; the tier name `http`,
`graphql` or `mcp` for raw and MCP calls; the action for credential grants, `put` … `oauth.complete`) and its
connection. The entry's op is its `op` member (`http.raw` and `graphql.raw` read as their tier; a raw call entry
also has `class`, its whole classification (by, kind, risk, effects, flow, the op or pattern id, and the candidate
ops of a route several share), and `http` or `graphql`, the request's method and path or type, roots and operation
name); an admin entry of a credential action names it by its event (`connection.credential_put` is `put`,
`connection.credential_destroy` is `destroy`, `connection.checked` is `check`, `connection.oauth_begun` and `connection.oauth_completed` are `oauth.begin` and
`oauth.complete`); the connection is its `connection` member. Later versions name both too; `v: 1` receipts from older
brokers still verify and reconcile, without this check, and the report counts them (`receipts_v1`).

**Polls.** Every poll of a source has a receipt with `call: "poll"`, a random poll id in `gid` and the source in `src`.
A poll that sent a batch (outcome `ok` and pages: its `respd` isn't the digest of no pages, or from `v: 4` it doesn't
say `empty`) is named by the batch's `watch.batch` entry (the receipt's hash), or by a `watch.batch_rejected` entry if
the gateway rejected the batch; either must name the receipt's source and connection. The gateway logs a rejection only
for a source the sending broker holds, or held until a removal less than a day before: a rejection for any other source
id (one the gateway doesn't know, another broker's) is counted and logged as a line, not audited, so a broker can't grow
the audit log with made-up sources. Every other poll (empty, failed or refused, a failed poll with pages included) is
covered by the `watch.polls` entry of its source whose receipt range holds its position. A summary must account for
exactly the receipts it covers: their number and `ReceiptsHash` over them in log order. It covers at most its poll count
(at most 100), never a receipt another summary covers, no receipt signed after the entry was logged (plus the grace),
and its range never starts at position 0 (positions start at 1); otherwise it is `summary_mismatch`. So a gateway can't
claim a poll that returned pages as empty, nor a summary for polls the broker didn't count. A summary whose range
reaches outside the export is checked as far as it can be (the same bounds, without the hash) and counted in
`summaries_outside`.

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
don't know a listed connection as shared or your own. An entry with `withheld` is redacted for everybody, so its receipt
is no such finding, but is listed with the `reason` and leaves the result `incomplete`: that the consent is withdrawn is
the gateway's word too. On the broker's host `kelso-broker consent list` says whether it is, and an export holds the
entry whole. A `v: 1` receipt names no connection. A receipt without any entry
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

### When the gateway can't sign

Before it signs a checkpoint, the gateway compares the log with its pin: the last checkpoint it signed and the log keys it
trusts, in its state directory and not in the database. It signs nothing more, and says `audit: ALARM` or what is missing in
its log, when the stored log is shorter than that checkpoint or doesn't extend it, when no pinned key may sign, or when the
pin is lost or unreadable. Mostly the database and the state directory came from backups of different times
([16](16-operations.md)). It can also be that somebody changed the log in the database.

`kelso-gateway admin audit-pin` on the gateway's host says which of these it is and changes nothing. With `--adopt --by NAME`
an operator takes the log as it is for the true one. The log is first verified in full, against the log keys and checkpoints
that the database has; one that contradicts itself isn't adopted. That its last entries have no checkpoint yet is no reason
against it, since none could be signed; the ordinary verification still reports that. Then the pin is made anew from the
database. That is trust on first use: what the old pin could prove, that the log once was longer or another, is lost with it.
So an entry says it before the pin changes (`audit.pin_adopted`), in this log and in the home workspace's: who decided, what
was wrong, how many entries the log has, the size and the root hash of the checkpoint that the old pin had, if it could be
read, and from which entry on no checkpoint had covered the log (`unsigned_from`), if there is such an entry. A client that
verified a later checkpoint still reports the rollback.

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

**Both formats are built** ([ADR-0067](../adr/0067-log-content-apart-from-evidence.md)): the gateway writes every entry
in two parts, the broker signs [receipts without open hashes](#the-receipt), and `kelso audit`, the Go client and the
packages behind them read these and the earlier ones. In a living log nothing deletes a content alone yet; besides
pruning, [Erasure](#erasure) is the only deletion there is, and both take the content with the entry. From the log of a
[sealed workspace](#contents-of-a-sealed-log) single contents can be taken.

When an authorization ends, [what came from the service goes and operational data may
stay](40-oauth-app-use.md#what-may-stay-afterwards). An entry of version 1 is one body under one commitment, so it can only
go whole. This section decides **two formats, before the first stable release**: an entry in two parts, and a receipt
without open hashes of content. An entry or a receipt can't be split after it was written. The deletion itself comes
later; [what it has to fulfil](#what-the-deletion-has-to-fulfil) is listed, not promised.

### Why not delete whole entries

| | The whole entry goes | The content goes, the rest stays |
|---|---|---|
| What the log still says | that there was an entry, and who deleted it | when, who, which operation, on which connection, how it ended |
| The chain and exports | hold | hold |
| Reconciliation | lost for these calls | everything but the bytes and hosts of files |
| A gateway that hides a call behind a deletion | can't be told from an honest one | is still found |

Deleting whole entries loses exactly what may stay. It remains the only way for entries from before the split. It is no
way round the new receipt: the broker's receipts stay, whatever the gateway deletes.

A trial took members away before reconciliation's present tests read them. With whole entries gone 27 tests failed, and
an honest log of three calls had six findings. With everything taken that isn't operational, one failed, about other
bytes of a file. The hosts were still there in that trial; without them more tests fail. The counts show how much of
today's comparison needs which members. They don't show what the new rules below would find or miss, because today's
code knows no deleted content and takes a missing member for a mismatch.

### The entry

An entry gets a second part, its **content**, stored beside the first. The first part commits to it:

`content_commit = SHA-256("kelso-entry-content-v1" ‖ content_salt ‖ JCS(content))`

- **Every entry of version 2 has a content,** an empty one if there is nothing to say. One without `content_commit` is
  reported (`content_mismatch`).

- `content_commit`, in lower-case hex, is a member of the first part (`v: 2`), which has the commitment, the chain, the tree and the
  checkpoints of today. `content_salt` is random, 16 bytes, and the content's own.
- **The API and an export** give the second part beside the first, as `content` and `content_salt`.
- **The two parts never contradict each other.** An object may lie in both, as `file` with its direction in the first
  part and its hosts in the content. Any other member is in one of them only; in both it is `content_mismatch`.
- **An opening** lies in the content's list `openings`, one per receipt: `receipt` (the hash of the signed receipt),
  `salt`, `rh` and `respd` in lower-case hex, and where the receipt has them `acct` and `hosts`.
- **Deleting** removes the content **and its salt** in one statement. Without the salt nobody can test a guess, not even
  a short one.
- **What isn't listed below is content,** and so is a listed member whose value has another form, such as free text where
  an id belongs. A member can be moved to what stays later, never back.
- **Size.** Each part has a [limit of its own](#entry-shape). The content's fits the largest batch of approvals and the
  openings of all requests a call may send.
- The copy for the filters (`entry`, as `jsonb`) holds only the first part.

### What stays

A list of single members and the form of their values, never a whole object such as a ceiling or a policy. It starts with
the two lists that exist: what others see of an entry on a [personal connection](#verification), and what
[reconciliation](#reconciliation) reads.

| Part of the log | Members that stay |
|---|---|
| Every entry | version, kind, event, time, workspace, connection id, connector, for whom it ran ([consumer](40-oauth-app-use.md#the-consumer)), for what use and by which way |
| Who | ids of the chain's root and leaf and its hash; the [access](#entry-shape), session, client id, the ids of an [app](35-client-approvals.md#audit) and of a [broker pool](37-managed-workspaces.md#pool-and-gateway) |
| Call, refusal, declared read | call, op, tier, broker, approval id, the ids of grants, the hashes of signed receipts; status, outcome, `http`, `answered`, `last`; the refusal codes, the gateway's and the broker's |
| Decision | its outcome; for an approval also who decided and with which passkey (`credential_id`) |
| File step | direction, side, what bound its link, `unfinished` |
| Poll | source, count, range and hash of the receipts |
| Record of a deletion | every member: up to which number, how many, which numbers, who or what caused it |

Everything else goes: summaries, hashes of arguments, paths, statements and evidence, openings, digests, **hosts**,
labels, accounts, configuration. In a ceiling the `file_hosts` and paths are content like any other.

- **Hosts** can carry the name of a customer's own server, and what a broker has signed in the open stays for years. So
  they go into the content on both sides.
- **An entry is found by its connection.** So `step_up` and its denial name the connection the request was about, if any.
- **An app's id and a passkey's id** say nothing of content, and the log is searched for them: for the keys a decision is
  checked against, and for what pruning has to keep.
- **The broker's refusal code** decides which outcome [reconciliation](#reconciliation) expects in the receipt.
- **Labels in policy entries** and in the path of a refused request are content too, but no deletion of a connection's
  content reaches them: those entries belong to no connection. A rule, like a label, should not carry a customer's name.
- **A word is no host and no address.** Codes, states, outcomes, tiers and a connector's id have no dot and no `@`. An op
  has its version (`github.issue.get@1`), or is one of the few without one (`http.raw`, `graphql.raw`, `mcp.tool`). A name
  from outside that doesn't fit is content; the form isn't widened for it.
- **The reason of an erasure stays for good,** because its record does. It should name no person.

### The receipt

Before `v: 4` a receipt holds plain hashes of the request and of the answer (`rh`, `respd`), the account's id (`acct`) and,
for a file step, `hosts`. They lie in a signed, chained log on another host, which may be offline for weeks. Receipt `v: 4`
has one commitment instead:

`c = SHA-256("kelso-receipt-content-v1" ‖ salt ‖ dCBOR({rh, respd, ? acct, ? hosts}))`

- **The broker makes the salt,** 16 random bytes; the gateway refuses another length. The broker sends it with
  the values beside the receipt (the *opening*). It keeps neither.
- **The gateway checks the opening** against `c`, and `rh` against the grant as today, and stores it in the content of
  the call's entry. The hash of the signed receipt covers `c`, so it is the same after a deletion.
- **An account's id has at most 512 bytes and no control characters** in an opening. The broker pins no other either, so no
  accepted account costs a call its receipt. An id pinned before this rule that breaks it is left out of the opening.
  Nothing marks that: the opening then reads like one of a connection without a known account.
- **An opening that doesn't open its receipt isn't stored,** and the gateway reports it. Reconciliation then finds
  `content_missing`.
- **The receipt names the consumer** in the open, as the grant does (`csm`): kelso itself, the workspace's programs or
  an app by its id. So the broker's log alone shows for whom a call ran, and `consumer_mismatch` an entry that says
  something else.
- **A file step's receipt says `file: true`,** because reconciliation has to know that it is one.
- **A poll's receipt has no commitment,** no hashes and no account, only `empty` where the poll returned no pages. Nobody
  could open a commitment there: the gateway never gets the receipt of a poll without pages. Reconciliation still
  reads `empty` together with the outcome.

The price is paid at once, not only after a deletion: the broker's log alone no longer shows the account or where a file
went, and can't confirm a known request or document. That needs the gateway's log too. If the answer to a request is
lost, its opening is lost; the outcome stays.

### What the checks say

- **A receipt with a commitment needs content.** An entry that names one must have `content_commit`, and its content
  with the opening, unless a record of the deletion follows. Otherwise it is a finding (`content_missing`), so a gateway
  can't avoid a comparison by leaving the content out.
- **Content that is there must match:** `content_commit`, the opening against `c`, a file's digest and hosts against the
  opening. If not: `content_mismatch`; for a file object that says something else than the opening, `file_mismatch` as
  today.
- **Missing content without a record of its deletion** is `content_unrecorded`. A living log has no such record yet, so
  there that is every missing content. The log doesn't verify then, and `reconcile` compares nothing.
- **Deleted content is named as that,** neither as fine nor as a mismatch. `verify` counts these entries, `verify-approval`
  answers `content_deleted`, and `reconcile` lists the file steps it couldn't compare. This comes with the deletion.
- **What a gateway that lies can gain:** it can delete content to avoid the comparison of a file, and the log shows the
  deletion. It can also name no receipt, as an honest one does when the answer was lost; `reconcile` lists a file step
  whose receipt the entry doesn't name as not compared (`files_not_compared`). It can't hide the call, its operation, its
  connection or its outcome.

### Versions together

- **A broker writes `v: 4` only for a gateway that says it reads it.** The broker says in its hello that it can, and the
  gateway in its welcome that it reads it, anew in every session; before the first one a broker writes the earlier
  versions. An older broker goes on with the receipt it knows. An update stops all
  gateways of an install, so none asks what another one reads.
- **Going back to an older release** can lose the contents: that release doesn't know them.
- **An older `kelso` CLI** can't read a new export and skips receipts `v: 4` with an alert. The CLI is updated first.
- Nothing stable has been released, so old logs aren't converted and the old format has no switch.

### What the deletion has to fulfil

It is step 4 of [ending an authorization](40-oauth-app-use.md#the-steps), after the fence and after open calls have ended
or were [recovered](#before-a-call).

1. **A record.** Each batch of deletions writes `audit.content_deleted` in its own transaction: the connection, up to
   which number, how many, who or what caused it. It lists the numbers of single entries, and of entries of other
   connections. Missing content without a record is a problem (`content_unrecorded`).
2. **Late entries.** An entry written after the deletion is written with its content as always; the next round deletes
   it, with a record.
3. **Exports and checks follow** deletions of content up to a checkpoint that covers their records, as they do for whole
   entries today. An export that began before a deletion is then no finding.
4. **Batches of approvals.** One signature covers all statements of a batch, and each decision's entry holds the whole
   batch. So a batch with an approval of a connection whose content will have to go (that of a [shared app or a product's
   app](40-oauth-app-use.md#the-app-on-a-credential)) holds approvals of that connection only; `not_groupable`
   otherwise. For other connections the loss is accepted, and the page says before that the evidence of the others in the
   batch goes too. No new signature.
5. **Every copy of a batch.** It also lies in the statement row of each of its approvals, decided or only prepared; in
   their decision rows; in the gateway's memory while it is signed. The challenge holds its hash and the approvals' ids.
   A prepared batch ends with the deletion, and the person confirms the others anew. An approved sibling of another
   connection keeps the copies it needs until it ran or its statement ran out, at most ten minutes later; then they go.
6. **The key against doing things twice.** Once the call is settled, the key's fingerprint of the request goes. The key
   stays used until its time is over and refuses, whatever is sent with it. An unknown outcome stays unknown, and used
   limits stay used.
7. **Every other place:** events waiting for delivery; withheld and kept items; previews, summaries, inputs, comments and
   results of approvals; files that wait and their handles; arguments and cursors of watches; marks of kelso's own
   writes; a connection's last error, label, account and configuration; change sets that name it. A test plants a word
   in each, also in a label and in a path of `file_hosts`, and looks for it afterwards; only the labels that
   [stay](#what-stays) may be found.
8. **When a deletion is complete.** Not while old receipts, or the broker's change log with its digests of accounts and of
   what was watched, still hold hashes of content. Until then kelso says what is left and doesn't call it complete. A
   service that demands such a deletion is not switched on before this is solved.
9. **After a restore** from a backup the content is back and the deletion forgotten. The steps after a restore say to
   repeat it.

Never reached are earlier exports, which still prove all they contain, what a sink, a webhook, an app or an agent stored,
and backups until they run out ([`backup_days`](37-managed-workspaces.md)). What stays is still about people: who used which
operation, and when. The retention ends it.

### Contents of a sealed log

While a workspace is [deleted](11-data-model-and-keys.md#deletion-and-crypto-shredding), its sealed log stays for a time.
Nothing can be written to it any more, so the record of a deletion lies outside, in the home workspace's log. **Built**,
without a command so far (`removal.Remover.RemoveContents`):

- **What goes:** the contents, with their salts, of all entries of one connection or of single entries by number. The first
  part of each entry stays, and with it the commitments, the chain, the tree and the last checkpoint. Entries of other
  connections and those of none aren't touched.
- **The record comes first.** `audit.sealed_content_deleted` names the workspace, the numbers, the connection if it was all of
  one, who asked and why. Only when it has its number in the home workspace's log do the contents go, at most 1000 for each
  record. A gateway that dies in between leaves a record of contents that are still there; the same order again takes them.
  The record can't be erased. Its reason stays, so it should name nobody.
- **The check stays meaningful.** Whoever verifies the sealed log reads the records and gives them to the verifier. A
  recorded entry without its content is counted as `content_deleted`, any other is `content_unrecorded`, and a content that is
  there must match as always. Without the records the log doesn't verify. The home workspace's log is verified for itself.
- **The database** lets a content go alone only from a sealed workspace, and only through the function made for it.
- **Not reached:** copies in the workspace's other rows, which go by themselves after the seal; exports, sinks and backups;
  and of a [batch of approvals](#what-the-deletion-has-to-fulfil), the copies in the entries of other connections, which have to
  be named by number. The hashes in receipts of earlier versions stay with the entry.
- **An export** of a sealed log would have to carry the records. There is none yet.

### Who decides

For somebody who hosts kelso for themselves nothing changes and nothing is asked: the log is kept as today.

| Content in the log | Default | Who changes it |
|---|---|---|
| of an ended authorization of a shared app or a product's app | deleted | nobody: it is an obligation |
| of a removed connection with the workspace's own app | kept | whoever removes it, with `admin:audit` and a step-up |
| of a connection that stays | kept | an owner or admin with `admin:audit` and a step-up |

An agent never deletes from the log. A product can't shorten a [retention](37-managed-workspaces.md).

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
