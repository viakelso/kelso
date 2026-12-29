-- Team core, identity side (29 Membership, Leaving): the membership index rows the team
-- writes after the workspace side, and the session grants a leave ends. Run only through Identity.WithIdentity.

-- name: MembershipByUser :many
-- The index row naming a workspace's user, whatever its status.
SELECT * FROM memberships WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: EndSessionGrants :execrows
-- Ends every open grant of the account's sessions for the workspace (a leave or a removal).
UPDATE session_grants g SET ended_at = @now::timestamptz, ended_reason = @reason::text
FROM account_sessions s
WHERE g.session_id = s.id AND s.account_id = @account_id AND g.workspace_id = @workspace_id AND g.ended_at IS NULL;

-- name: ActiveAccount :many
SELECT * FROM accounts WHERE id = @id AND status = 'active';

-- name: ActiveMembershipsOfWorkspace :many
SELECT * FROM memberships WHERE workspace_id = @workspace_id AND status = 'active' ORDER BY user_id;
