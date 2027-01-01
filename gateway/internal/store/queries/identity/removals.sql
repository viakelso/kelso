-- The records of workspaces that are deleted (11 Deletion and crypto-shredding). Only the schema's functions change them.

-- name: ListWorkspaceRemovals :many
-- The deletions, and the restores, that aren't finished, oldest first, and the time by which their times count.
SELECT r.workspace_id, r.generation, r.state, r.asked_by, r.closed_at, r.rows_after, r.log_after, r.final_at, r.outside_at,
       r.log_kept_at, r.keys_destroyed_at, r.rows_removed_at, coalesce(r.stopped_in = r.generation, false)::boolean AS stopped,
       coalesce(r.settled_in = r.generation, false)::boolean AS settled, coalesce(r.drafts_in = r.generation, false)::boolean AS drafts,
       coalesce(r.unsigned_in = r.generation, false)::boolean AS unsigned, clock_timestamp()::timestamptz AS now
FROM workspace_removals r
WHERE r.state <> 'open' AND r.log_removed_at IS NULL OR r.state = 'open' AND r.reopened_in IS DISTINCT FROM r.generation
ORDER BY r.closed_at, r.workspace_id;

-- name: GetWorkspaceRemoval :one
SELECT * FROM workspace_removals WHERE workspace_id = @workspace_id;

-- name: RemovalStanding :one
-- What beginning a deletion or restoring the workspace starts from. Always one row; generation is 0 without a record, and app_id
-- empty when no app runs the workspace. by_operator: the operator ordered this deletion, first or later. The record says so and
-- not the managed workspace's row, which can still be as an earlier deletion left it. reopening: a restore isn't finished.
SELECT coalesce(r.generation, 0)::bigint AS generation, coalesce(r.state, 'open')::text AS state,
       coalesce(r.operators_in = r.generation OR r.asked_by <> w.app_id, false)::boolean AS by_operator,
       coalesce(r.state = 'closed' AND r.final_at IS NULL AND r.rows_after > clock_timestamp(), false)::boolean AS restorable,
       coalesce(r.state = 'open' AND r.reopened_in IS DISTINCT FROM r.generation, false)::boolean AS reopening,
       coalesce(w.app_id, '')::text AS app_id, coalesce(w.state, '')::text AS managed_state
FROM (SELECT @workspace_id::text AS id) asked
LEFT JOIN workspace_removals r ON r.workspace_id = asked.id
LEFT JOIN managed_workspaces w ON w.workspace_id = asked.id;

-- name: RemovalOrderAlone :exec
-- Two orders for one workspace, a deletion or a restore, come after each other. It is a lock of its own, always taken before the
-- record's: that one must be the first thing its transaction does with the database's rows.
SELECT pg_advisory_xact_lock(hashtextextended('kelso_removal_order:' || @workspace_id::text, 0));

-- name: RestoredFromOperator :one
-- Whether the deletion that a restore at this generation has just lifted was the operator's.
SELECT coalesce(r.operators_in + 1 = @generation OR r.asked_by <> w.app_id, false)::boolean AS by_operator
FROM workspace_removals r LEFT JOIN managed_workspaces w ON w.workspace_id = r.workspace_id
WHERE r.workspace_id = @workspace_id;

-- name: RemovalHold :exec
-- Holds the record as it is until the transaction ends. It comes first: the state of a managed workspace follows the record, and
-- its table has no trigger that would do this.
SELECT pg_advisory_xact_lock_shared(hashtextextended('kelso_fence_identity:' || @workspace_id::text, 0));

-- name: ManagedDeleting :execrows
-- A managed workspace is in deletion as its record says. An app's own deletion becomes the operator's when they order it too,
-- never the other way round: only the operator then restores it. What the row says of an earlier deletion counts for nothing.
UPDATE managed_workspaces w SET
  state_before = CASE WHEN w.state = 'deleting' THEN w.state_before ELSE w.state END, state = 'deleting',
  deleted_by = CASE WHEN r.operators_in = r.generation OR r.asked_by <> w.app_id THEN 'by_operator' ELSE 'by_app' END,
  restorable_until = CASE WHEN r.rows_after > clock_timestamp() THEN r.rows_after END,
  stops = CASE WHEN w.state = 'deleting' THEN w.stops ELSE w.stops + 1 END, changed_at = clock_timestamp()
FROM workspace_removals r
WHERE w.workspace_id = @workspace_id AND w.state <> 'deleted' AND r.workspace_id = w.workspace_id
  AND r.generation = @generation AND r.state = 'closed';

-- name: ManagedRestored :execrows
UPDATE managed_workspaces w SET state = coalesce(w.state_before, 'active'), state_before = NULL, deleted_by = NULL,
  restorable_until = NULL, changed_at = clock_timestamp()
FROM workspace_removals r
WHERE w.workspace_id = @workspace_id AND w.state = 'deleting' AND r.workspace_id = w.workspace_id
  AND r.generation = @generation AND r.state = 'open';

-- name: RemovalClosedAt :one
-- Whether the workspace is closed at the generation. After RemovalHold it stays so until the transaction ends.
SELECT EXISTS (SELECT 1 FROM workspace_removals WHERE workspace_id = @workspace_id AND generation = @generation AND state = 'closed');

-- name: EndWorkspaceGrants :execrows
-- Ends every sign-in to the workspace.
UPDATE session_grants SET ended_at = @now::timestamptz, ended_reason = 'workspace_deleted'
WHERE workspace_id = @workspace_id AND ended_at IS NULL;

-- name: ListKeylessWorkspaces :many
-- Those of the workspaces whose keys a deletion destroyed.
SELECT workspace_id FROM workspace_removals WHERE workspace_id = ANY(@workspaces::text[]) AND keys_destroyed_at IS NOT NULL;

-- name: RemovalSealed :one
-- Whether the workspace is sealed at the generation, which it then stays.
SELECT EXISTS (SELECT 1 FROM workspace_removals WHERE workspace_id = @workspace_id AND generation = @generation AND state = 'sealed');

-- name: RemoveSessionGrants :execrows
DELETE FROM session_grants WHERE workspace_id = @workspace_id;

-- name: RemoveMemberships :execrows
DELETE FROM memberships WHERE workspace_id = @workspace_id;

-- name: RemoveCredentialLocators :execrows
DELETE FROM credential_locators WHERE workspace_id = @workspace_id;

-- name: EndSessionsOfWorkspacePasskeys :execrows
-- The sign-ins with a passkey that RemoveWorkspacePasskeys removes: what they rested on is gone.
UPDATE account_sessions SET passkey_id = NULL, revoked_at = coalesce(revoked_at, now())
WHERE passkey_id IN (SELECT id FROM account_passkeys WHERE idp_workspace = @workspace_id::text);

-- name: RemoveWorkspacePasskeys :execrows
-- The passkeys the workspace's own provider vouched for: they admit to no other workspace.
DELETE FROM account_passkeys WHERE idp_workspace = @workspace_id::text;

-- name: UnverifyWorkspaceEmails :execrows
-- An address is the person's and stays. What only the workspace's provider vouched for counts as unverified.
UPDATE account_emails SET verified_at = NULL, verified_by = NULL WHERE verified_by = 'idp:' || @workspace_id::text;

-- name: RemoveCeremonies :execrows
-- The passkey ceremonies for the invites and enrolment codes, which can name a person.
DELETE FROM webauthn_ceremonies WHERE invite_id = ANY(@codes::text[]) OR enrol_code_id = ANY(@codes::text[]);

-- name: RemovalAccessProofs :many
-- NoteOutside already holds the store rows and pool epochs through the outside note.
SELECT coalesce(s.broker_id,'')::text AS broker_id, s.service_endings,
       coalesce(s.settled_at IS NULL AND s.gone_epoch=p.epoch, false)::boolean AS confirmed
FROM pool_stores s JOIN broker_pools p ON p.id=s.pool_id
WHERE s.workspace_id = @workspace_id AND s.app_id<>'' AND s.enrolment_id IS NOT NULL
UNION ALL
SELECT coalesce(s.broker_id,'')::text AS broker_id, s.service_endings,
       coalesce(s.settled_at IS NULL AND s.gone_epoch=p.epoch, false)::boolean AS confirmed
FROM former_pool_stores s JOIN broker_pools p ON p.id=s.pool_id
WHERE s.workspace_id = @workspace_id AND s.app_id<>'';
