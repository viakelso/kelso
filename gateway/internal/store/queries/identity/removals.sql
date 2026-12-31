-- The records of workspaces that are deleted (11 Deletion and crypto-shredding). Only the schema's functions change them.

-- name: ListWorkspaceRemovals :many
-- The deletions that aren't finished, oldest first, and the time by which their times count.
SELECT r.workspace_id, r.generation, r.state, r.asked_by, r.rows_after, r.log_after, r.final_at, r.outside_at, r.log_kept_at,
       r.keys_destroyed_at, r.rows_removed_at, clock_timestamp()::timestamptz AS now
FROM workspace_removals r
WHERE r.state <> 'open' AND r.log_removed_at IS NULL
ORDER BY r.closed_at, r.workspace_id;

-- name: GetWorkspaceRemoval :one
SELECT * FROM workspace_removals WHERE workspace_id = @workspace_id;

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
