-- Identity-side basics (29 The identity schema): the instance record, accounts and the
-- membership index. Run only through Identity.WithIdentity, as the install's identity role, with the identity schema as
-- the search path.

-- name: GetInstance :one
SELECT * FROM instance WHERE id = 1;

-- name: InsertInstance :one
INSERT INTO instance (rp_id, origin, operator_workspace) VALUES (@rp_id, @origin, @operator_workspace)
RETURNING *;

-- name: InsertAccount :one
INSERT INTO accounts (id, display_name) VALUES (@id, @display_name)
RETURNING *;

-- name: GetAccount :one
SELECT * FROM accounts WHERE id = @id;

-- name: InsertMembership :one
INSERT INTO memberships (account_id, workspace_id, user_id) VALUES (@account_id, @workspace_id, @user_id)
RETURNING *;

-- name: GetActiveMembership :one
SELECT * FROM memberships
WHERE account_id = @account_id AND workspace_id = @workspace_id AND status = 'active';

-- name: EndMembership :execrows
UPDATE memberships SET status = 'ended', ended_at = @now::timestamptz
WHERE account_id = @account_id AND workspace_id = @workspace_id AND user_id = @user_id AND status = 'active';
