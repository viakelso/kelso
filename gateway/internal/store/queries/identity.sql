-- The workspace side of human authentication (05 Human authentication; 29 The identity schema): enrol codes, the
-- account a membership belongs to, and the owners whose passkeys brokers pin. Passkeys, web sessions and ceremonies are
-- identity-side rows (queries/identity/accounts.sql). Every query filters by workspace_id explicitly; row-level
-- security is the second line of defence. Times come from the caller's clock (@now), so expiry is testable and the same
-- on every gateway instance.

-- name: CreateEnrolCode :one
INSERT INTO enrol_codes (workspace_id, id, secret_hash, user_id, expires_at, created_at)
VALUES (@workspace_id, @id, @secret_hash, @user_id, @expires_at, @now)
RETURNING *;

-- name: RetireEnrolCodes :execrows
-- A new code replaces every unused code of the same user.
UPDATE enrol_codes SET used_at = @now::timestamptz WHERE workspace_id = @workspace_id AND user_id = @user_id::text AND used_at IS NULL;

-- name: ConsumeEnrolCode :one
UPDATE enrol_codes SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND secret_hash = @secret_hash AND used_at IS NULL AND expires_at > @now
RETURNING *;

-- name: SetUserAccount :execrows
-- Attaches the account a membership belongs to (29 Membership): the workspace side of a membership, written before
-- the identity side's index row. Only a users row with no account yet.
UPDATE users SET account_id = @account_id::text
WHERE workspace_id = @workspace_id AND id = @id AND account_id IS NULL;

-- name: GetActiveUserByEmail :many
-- The active users with this e-mail address (case-insensitive), for `kelso-gateway admin enrol-code --account`.
SELECT * FROM users WHERE workspace_id = @workspace_id AND lower(email) = lower(@email::text) AND status = 'active'
ORDER BY id;

-- name: ListOwnerUsers :many
-- The workspace's active owners (26 Pinned approvers): brokers pin their passkeys, read through the PasskeyDirectory.
SELECT u.id FROM users u
WHERE u.workspace_id = @workspace_id AND u.status = 'active'
  AND EXISTS (SELECT 1 FROM role_bindings b JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
              WHERE b.workspace_id = u.workspace_id AND b.user_id = u.id AND r.name = 'owner' AND b.scope = 'workspace')
ORDER BY u.id;

-- name: MarkAuditOutboxDelivered :execrows
-- Claims the delivery of an identity-side audit outbox entry to this workspace's log, in the transaction that appends
-- it: 0 rows when it was delivered before, so it isn't appended twice.
INSERT INTO audit_outbox_delivered (workspace_id, outbox_id, delivered_at) VALUES (@workspace_id, @outbox_id, @now)
ON CONFLICT (workspace_id, outbox_id) DO NOTHING;

-- name: PruneAuditOutboxDelivered :execrows
-- The markers no outbox row can need again: their entry left the outbox (outbox_id below the oldest pending one,
-- @below), delivered before @before.
DELETE FROM audit_outbox_delivered
WHERE workspace_id = @workspace_id AND outbox_id < @below AND delivered_at < @before::timestamptz;
