-- Agent-driven setup: change sets and setup modes (30 Agent-driven setup; gateway/internal/changeset).

-- name: ChangeSetInsert :exec
INSERT INTO change_sets (workspace_id, id, kind, status, title, notes, proposer_id, proposer_root, proposer_name,
  base, digest, summary, loosens, follow_ups, created_at, expires_at, setup_mode_id)
VALUES (@workspace_id, @id, @kind, @status, @title, @notes, @proposer_id, @proposer_root, @proposer_name,
  @base, @digest, @summary, @loosens, @follow_ups, @created_at, sqlc.narg('expires_at'), sqlc.narg('setup_mode_id'));

-- name: ChangeSetItemInsert :exec
INSERT INTO change_set_items (workspace_id, change_set_id, idx, method, path, route, kind, body, diff, status,
  problem, problem_detail, ref, undo, prior, at)
VALUES (@workspace_id, @change_set_id, @idx, @method, @path, @route, @kind, @body, @diff, @status,
  @problem, @problem_detail, @ref, @undo, @prior, sqlc.narg('at'));

-- name: ChangeSetGet :one
SELECT * FROM change_sets WHERE workspace_id = @workspace_id AND id = @id;

-- name: ChangeSetGetForUpdate :one
SELECT * FROM change_sets WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: ChangeSetItems :many
SELECT * FROM change_set_items WHERE workspace_id = @workspace_id AND change_set_id = @change_set_id ORDER BY idx;

-- name: ChangeSetList :many
-- Newest first, a page of @lim after the set (@after_at, @after_id) when @after_id is not empty; @root, when not
-- empty, keeps the sets that chain proposed; @status, when not empty, one status.
SELECT * FROM change_sets
WHERE workspace_id = @workspace_id
  AND (@root::text = '' OR proposer_root = @root::text)
  AND (@proposer::text = '' OR proposer_id = @proposer::text)
  AND (@status::text = '' OR status = @status::text)
  AND (@after_id::text = '' OR (created_at, id) < (@after_at::timestamptz, @after_id::text))
ORDER BY created_at DESC, id DESC
LIMIT @lim;

-- name: ChangeSetsInterrupted :many
-- Sets still confirmed since before @before: their applying stopped (the gateway went away mid-apply).
SELECT * FROM change_sets
WHERE workspace_id = @workspace_id AND status = 'confirmed' AND decided_at <= @before::timestamptz
ORDER BY created_at
FOR UPDATE;

-- name: ChangeSetSetStatus :exec
UPDATE change_sets SET status = @status, decided_by = COALESCE(sqlc.narg('decided_by'), decided_by),
  decided_at = COALESCE(sqlc.narg('decided_at'), decided_at),
  superseded_by = COALESCE(sqlc.narg('superseded_by'), superseded_by)
WHERE workspace_id = @workspace_id AND id = @id;

-- name: ChangeSetSetPolicy :exec
UPDATE change_sets SET policy_before = COALESCE(policy_before, sqlc.narg('policy_before')),
  policy_after = COALESCE(sqlc.narg('policy_after'), policy_after)
WHERE workspace_id = @workspace_id AND id = @id;

-- name: SetupModeLogPolicy :exec
-- Logs that a policy version became active in the set of the open setup mode, if there is one, and in that of @mode, the
-- mode the activation runs in ('' for none): a change of the mode may still be running when the mode ends.
UPDATE change_sets s SET policy_log = s.policy_log || jsonb_build_array(jsonb_build_object(
  'version', @version::integer, 'previous', @previous::integer, 'by', @by::text,
  'name', coalesce((SELECT coalesce(nullif(u.display_name, ''), u.handle) FROM users u
    WHERE u.workspace_id = s.workspace_id AND u.id = @by::text), ''),
  'at', @at::timestamptz, 'own', s.setup_mode_id = @mode::text))
WHERE s.workspace_id = @workspace_id AND s.kind = 'setup_mode'
  AND (s.status = 'open' OR s.setup_mode_id = @mode::text);

-- name: ChangeSetSetFollowUps :exec
UPDATE change_sets SET follow_ups = @follow_ups WHERE workspace_id = @workspace_id AND id = @id;

-- name: ChangeSetSetLoosens :exec
-- A setup mode's set loosens once any change made in it loosened.
UPDATE change_sets SET loosens = true WHERE workspace_id = @workspace_id AND id = @id;

-- name: ChangeSetExpire :execrows
-- Proposals past their expiry become expired.
UPDATE change_sets SET status = 'expired'
WHERE workspace_id = @workspace_id AND kind = 'proposal' AND status = 'proposed' AND expires_at <= @now::timestamptz;

-- name: ChangeSetItemSet :exec
UPDATE change_set_items SET status = @status, problem = @problem, problem_detail = @problem_detail,
  ref = CASE WHEN @ref::text = '' THEN ref ELSE @ref::text END,
  prior = CASE WHEN @prior::text = '' THEN prior ELSE @prior::text END, at = @at
WHERE workspace_id = @workspace_id AND change_set_id = @change_set_id AND idx = @idx;

-- name: ChangeSetItemDelete :exec
-- A setup mode's change that was logged before it ran and then failed: it made nothing. It may have been reported
-- unfinished already (ChangeSetItemsUnfinished), when the mode ended while it ran.
DELETE FROM change_set_items WHERE workspace_id = @workspace_id AND change_set_id = @change_set_id AND idx = @idx
  AND (status = 'pending' OR (status = 'failed' AND problem_detail = @unfinished::text));

-- name: ChangeSetItemsUnfinished :execrows
-- An ended setup mode's changes whose log was begun but never finished: each may have been made.
UPDATE change_set_items SET status = 'failed', problem = @problem, problem_detail = @problem_detail
WHERE workspace_id = @workspace_id AND change_set_id = @change_set_id AND status = 'pending';

-- name: ChangeSetNextIdx :one
SELECT COALESCE(MAX(idx) + 1, 0)::integer FROM change_set_items WHERE workspace_id = @workspace_id AND change_set_id = @change_set_id;

-- name: SetupModeInsert :exec
INSERT INTO setup_modes (workspace_id, id, agent_id, agent_name, opened_by, opener_session, opener_scopes,
  opener_roles, passkeys_digest, change_set_id, opened_at, expires_at)
VALUES (@workspace_id, @id, @agent_id, @agent_name, @opened_by, @opener_session, @opener_scopes,
  @opener_roles, @passkeys_digest, @change_set_id, @opened_at, @expires_at);

-- name: SetupModeOpen :one
-- The workspace's open mode (at most one).
SELECT * FROM setup_modes WHERE workspace_id = @workspace_id AND ended_at IS NULL;

-- name: SetupModeOpenForUpdate :one
SELECT * FROM setup_modes WHERE workspace_id = @workspace_id AND ended_at IS NULL FOR UPDATE;

-- name: SetupModeGet :one
SELECT * FROM setup_modes WHERE workspace_id = @workspace_id AND id = @id;

-- name: SetupModeExtend :exec
UPDATE setup_modes SET expires_at = @expires_at WHERE workspace_id = @workspace_id AND id = @id AND ended_at IS NULL;

-- name: SetupModeEnd :execrows
UPDATE setup_modes SET ended_at = @now, end_reason = @end_reason
WHERE workspace_id = @workspace_id AND id = @id AND ended_at IS NULL;

-- name: SetupModeAgentActive :one
SELECT EXISTS (SELECT 1 FROM agents WHERE workspace_id = @workspace_id AND id = @id AND status = 'active')::boolean;

-- name: ChangeSetRevokeJoinToken :execrows
-- Undo of a join token a change set or setup mode made: it expires now, unless a broker already used it.
UPDATE broker_join_tokens SET expires_at = LEAST(expires_at, @now::timestamptz)
WHERE workspace_id = @workspace_id AND id = @id AND used_at IS NULL AND used_by_broker_id IS NULL;
