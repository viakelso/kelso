-- The audit log (12 Audit log, ADR-0013). Entries are inserted in the caller's transaction without seq; the
-- per-workspace sequencer assigns seq and the chain value and stores the Merkle tree hashes in one short transaction
-- under the head row lock. Every query filters by workspace_id explicitly; row-level security is the second line of
-- defence. The app has no DELETE on any audit table and UPDATE on entries only for the sequencer, erasure and pruning
-- columns (0001_init.sql), in the transitions the audit_entries_guard trigger allows.

-- name: InsertAuditEntry :exec
-- created_at is the insert time (clock_timestamp), not the transaction start, so the sequencer's order follows the
-- order entries were written in, also within one transaction.
-- body is the canonical entry (the committed bytes); entry is its jsonb copy for the filters.
INSERT INTO audit_entries (workspace_id, id, kind, body, entry, salt, commit_hash, leaf_hash, created_at)
VALUES (@workspace_id, @id, @kind, @body, @entry, @salt, @commit_hash, @leaf_hash, clock_timestamp());

-- name: EnsureAuditHead :exec
INSERT INTO audit_heads (workspace_id, seq, prev_hash, tree_size)
VALUES (@workspace_id, 0, @genesis, 0)
ON CONFLICT (workspace_id) DO NOTHING;

-- name: LockAuditHead :one
-- The head row, locked until the end of the transaction: one sequencer at a time per workspace.
SELECT * FROM audit_heads WHERE workspace_id = @workspace_id FOR UPDATE;

-- name: GetAuditHead :one
SELECT * FROM audit_heads WHERE workspace_id = @workspace_id;

-- name: ListUnsequencedAuditEntries :many
SELECT id, commit_hash FROM audit_entries
WHERE workspace_id = @workspace_id AND seq IS NULL
ORDER BY created_at, id
LIMIT @max_rows;

-- name: CountUnsequencedAuditEntries :one
SELECT count(*) FROM audit_entries WHERE workspace_id = @workspace_id AND seq IS NULL;

-- name: SequenceAuditEntries :execrows
UPDATE audit_entries e
SET seq = u.seq, prev_hash = u.prev_hash, sequenced_at = @sequenced_at
FROM (SELECT unnest(@ids::text[]) AS id, unnest(@seqs::bigint[]) AS seq, unnest(@prev_hashes::bytea[]) AS prev_hash) AS u
WHERE e.workspace_id = @workspace_id AND e.id = u.id AND e.seq IS NULL;

-- name: UpdateAuditHead :exec
UPDATE audit_heads
SET seq = @seq, prev_hash = @prev_hash, tree_size = @tree_size, updated_at = @updated_at
WHERE workspace_id = @workspace_id;

-- name: InsertAuditTreeHashes :exec
-- Joined through the head row so the statement names the workspace (there is no VALUES form for arrays).
INSERT INTO audit_tree_hashes (workspace_id, idx, hash)
SELECT h.workspace_id, u.idx, u.hash
FROM audit_heads h, (SELECT unnest(@idxs::bigint[]) AS idx, unnest(@hashes::bytea[]) AS hash) AS u
WHERE h.workspace_id = @workspace_id;

-- name: GetAuditTreeHashes :many
SELECT idx, hash FROM audit_tree_hashes WHERE workspace_id = @workspace_id AND idx = ANY(@idxs::bigint[]);

-- name: ListAuditEntryRange :many
-- Sequenced entries with from_seq <= seq <= to_seq, in sequence order.
SELECT * FROM audit_entries
WHERE workspace_id = @workspace_id AND seq >= @from_seq AND seq <= @to_seq
ORDER BY seq
LIMIT @max_rows;

-- name: ListAuditEntries :many
-- Sequenced entries after after_seq, optionally filtered by kind, connection and principal (root or leaf of the
-- chain), and written in [since, until) (audit_entries_time). Pruned and erased entries match only the kind and
-- time filters.
SELECT * FROM audit_entries
WHERE workspace_id = @workspace_id AND seq IS NOT NULL AND seq > @after_seq
  AND (sqlc.narg(since)::timestamptz IS NULL OR created_at >= sqlc.narg(since)::timestamptz)
  AND (sqlc.narg(until)::timestamptz IS NULL OR created_at < sqlc.narg(until)::timestamptz)
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind)::text)
  AND (sqlc.narg(connection)::text IS NULL OR entry ->> 'connection' = sqlc.narg(connection)::text)
  AND (sqlc.narg(principal)::text IS NULL
       OR entry -> 'chain' ->> 'root' = sqlc.narg(principal)::text
       OR entry -> 'chain' ->> 'leaf' = sqlc.narg(principal)::text)
ORDER BY seq
LIMIT @max_rows;

-- name: GetAuditEntryBySeq :one
SELECT * FROM audit_entries WHERE workspace_id = @workspace_id AND seq = @seq;

-- name: EraseAuditEntry :execrows
-- Drops the body and salt of one sequenced entry; the commitment, leaf and chain stay (12 Erasure).
UPDATE audit_entries
SET body = NULL, entry = NULL, salt = NULL, erased_at = @erased_at, erased_by = @erased_by, erase_reason = @erase_reason
WHERE workspace_id = @workspace_id AND seq = @seq AND salt IS NOT NULL;

-- name: PruneAuditEntries :execrows
-- Drops bodies and salts of sequenced entries older than the retention cut-off, up to max_seq (entries a signed
-- checkpoint covers). An app.keys_seen entry goes only once a later app.keys_seen of the same app was written before
-- keys_before: an app's current key set, and one replaced too recently for decisions signed with it to be older than
-- the cut-off, stay (35 Audit).
UPDATE audit_entries a
SET body = NULL, entry = NULL, salt = NULL, pruned_at = @pruned_at
WHERE a.workspace_id = @workspace_id AND a.seq IS NOT NULL AND a.seq <= @max_seq AND a.created_at < @before
  AND a.salt IS NOT NULL
  AND (a.kind <> 'admin' OR a.entry ->> 'event' IS DISTINCT FROM 'app.keys_seen' OR EXISTS (
    SELECT 1 FROM audit_entries n
    WHERE n.workspace_id = a.workspace_id AND n.kind = 'admin' AND n.entry ->> 'event' = 'app.keys_seen'
      AND n.entry ->> 'app' = a.entry ->> 'app' AND n.seq > a.seq AND n.created_at < @keys_before));

-- name: InsertAuditCheckpoint :execrows
INSERT INTO audit_checkpoints (workspace_id, id, tree_size, root_hash, signed_note, created_at)
VALUES (@workspace_id, @id, @tree_size, @root_hash, @signed_note, @created_at)
ON CONFLICT (workspace_id, tree_size) DO NOTHING;

-- name: GetLatestAuditCheckpoint :one
SELECT * FROM audit_checkpoints WHERE workspace_id = @workspace_id ORDER BY tree_size DESC LIMIT 1;

-- name: GetAuditCheckpointCovering :one
-- The smallest checkpoint whose tree contains entry seq.
SELECT * FROM audit_checkpoints WHERE workspace_id = @workspace_id AND tree_size >= @seq ORDER BY tree_size LIMIT 1;

-- name: ListAuditCheckpoints :many
SELECT * FROM audit_checkpoints
WHERE workspace_id = @workspace_id AND tree_size >= @from_size AND tree_size <= @to_size
ORDER BY tree_size
LIMIT @max_rows;

-- name: ListAuditCosignatures :many
SELECT * FROM audit_cosignatures WHERE workspace_id = @workspace_id AND checkpoint_id = @checkpoint_id ORDER BY witness_key_id;

-- name: ListApprovalAuditEntries :many
-- The sequenced approval entries of one approval.
SELECT * FROM audit_entries
WHERE workspace_id = @workspace_id AND kind = 'approval' AND entry ->> 'approval' = @approval::text AND seq IS NOT NULL
ORDER BY seq;

-- name: ListPasskeyAuditEntries :many
-- The sequenced passkey.registered entries of one credential (credential_id as in the entry, base64url).
SELECT * FROM audit_entries
WHERE workspace_id = @workspace_id AND kind = 'auth' AND entry ->> 'credential_id' = @credential_id::text
  AND entry ->> 'event' = 'passkey.registered' AND seq IS NOT NULL
ORDER BY seq;

-- name: ListAppKeysAuditEntries :many
-- The sequenced app.keys_seen entries of one app (35 Audit): the key sets a client decision's key is checked against.
SELECT * FROM audit_entries
WHERE workspace_id = @workspace_id AND kind = 'admin' AND entry ->> 'app' = @app::text
  AND entry ->> 'event' = 'app.keys_seen' AND seq IS NOT NULL
ORDER BY seq;

-- name: ListBrokerCallAuditEntries :many
-- Sequenced call and refusal entries that name a broker, from a sequence number on (reconciliation).
SELECT * FROM audit_entries
WHERE workspace_id = @workspace_id AND kind IN ('call', 'refusal') AND entry ->> 'broker' = @broker::text
  AND seq IS NOT NULL AND seq > @after_seq
ORDER BY seq
LIMIT @max_rows;

-- name: ListBodilessCallAuditEntries :many
-- Sequenced call and refusal entries whose body was erased or pruned, from a sequence number on (reconciliation
-- can't tell their broker or grant, and reports them).
SELECT seq FROM audit_entries
WHERE workspace_id = @workspace_id AND kind IN ('call', 'refusal') AND seq IS NOT NULL AND seq > @after_seq AND salt IS NULL
ORDER BY seq
LIMIT @max_rows;
