-- Taint by provenance (10 Taint, 23 Taint). Session taint itself is the work session's (RaiseWorkSessionTaint in
-- tokens.sql); these are the reader sessions and the read-taint record.

-- name: LockReaderSession :exec
-- Serialises the creation of one family's reader session within the transaction (a row lock on the family).
SELECT id FROM token_families WHERE workspace_id = @workspace_id AND id = @family_id FOR UPDATE;

-- name: GetReaderSession :one
SELECT session_id FROM taint_reader_sessions WHERE workspace_id = @workspace_id AND family_id = @family_id;

-- name: InsertReaderSession :exec
INSERT INTO taint_reader_sessions (workspace_id, family_id, session_id, created_at)
VALUES (@workspace_id, @family_id, @session_id, @created_at);

-- name: RecordReadTaints :execrows
-- Keeps the taint of references read by or delivered to an owner (chain_hash) until @expires_at, in one statement.
-- Within its TTL a reference's taint only rises; an expired record is replaced; a new record extends the TTL. The
-- refs must be distinct (ON CONFLICT can't touch a row twice). Joined through the workspace row so the statement
-- names the workspace (there is no VALUES form for arrays); a workspace row the transaction can't see writes
-- nothing, so it touches one row per ref only when the write landed.
INSERT INTO read_taints (workspace_id, chain_hash, ref, taint, expires_at)
SELECT w.workspace_id, @chain_hash, u.ref, @taint, @expires_at
FROM workspaces w, unnest(@refs::text[]) AS u(ref)
WHERE w.workspace_id = @workspace_id
ON CONFLICT (workspace_id, chain_hash, ref) DO UPDATE SET
  taint = CASE
    WHEN read_taints.expires_at <= @now THEN EXCLUDED.taint
    WHEN EXCLUDED.taint = 'high' OR read_taints.taint = 'high' THEN 'high'
    WHEN EXCLUDED.taint = 'base' OR read_taints.taint = 'base' THEN 'base'
    ELSE 'none' END,
  expires_at = GREATEST(read_taints.expires_at, EXCLUDED.expires_at);

-- name: ReadTaintsOf :many
-- The live read taints of an owner's references.
SELECT ref, taint FROM read_taints
WHERE workspace_id = @workspace_id AND chain_hash = @chain_hash AND ref = ANY(@refs::text[]) AND expires_at > @now;

-- name: SweepReadTaints :execrows
DELETE FROM read_taints WHERE workspace_id = @workspace_id AND expires_at <= @now;

-- name: LockWorkSessionTaint :one
-- The session's taint, with its row locked for the transaction: a raise reads the old value and logs the change
-- once, even when two reads raise the same session concurrently. With it the session this one went on in: a raise goes
-- there too.
SELECT taint, continued_by FROM work_sessions WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;
