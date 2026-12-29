-- The queries of the confirmation settings (ADR-0027 §4, §7): the method switch's invalidation, the floor passkey's two
-- halves on one challenge, and a first passkey held under floor_passkey. Every query filters by workspace_id
-- explicitly; row-level security is the second line of defence. Times come from the caller's clock.

-- name: ConfirmInvalidateOpen :execrows
-- Ends every open challenge at a method or settings switch (ADR-0027 §4): it expires now, so nothing completes,
-- deposits, confirms or spends it afterwards, whichever method it was made in.
UPDATE confirm_challenges SET expires_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND used_at IS NULL AND expires_at > @now::timestamptz;

-- name: ConfirmInvalidateStatements :execrows
-- Ends every built but unsigned approval statement at the same switch: a decision over one is refused as expired,
-- and the approver confirms a new statement in the new method.
UPDATE approval_statements SET exp = @now::timestamptz
WHERE workspace_id = @workspace_id AND consumed_at IS NULL AND exp > @now::timestamptz;

-- name: ConfirmSetFloor :execrows
-- Marks a challenge just created as a floor action's (both halves needed).
UPDATE confirm_challenges SET floor = true WHERE workspace_id = @workspace_id AND id = @id;

-- name: ConfirmMarkUpstreamOK :one
-- Records the upstream half of a floor challenge at its callback, once: who confirmed it at the provider, the token's
-- hash, and for an approval the token itself with its key and client (the passkey half records the decision). The
-- challenge stays unconfirmed and unspent.
UPDATE confirm_challenges SET upstream_ok_at = @now::timestamptz, idt_hash = @idt_hash::bytea,
  upstream_iss = @upstream_iss::text, upstream_sub = @upstream_sub::text,
  upstream_idt = sqlc.narg(upstream_idt)::text, upstream_key = sqlc.narg(upstream_key)::jsonb,
  upstream_client = sqlc.narg(upstream_client)::text, upstream_exp = sqlc.narg(upstream_exp)::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = @purpose AND method = 'upstream' AND floor
  AND used_at IS NULL AND denied_at IS NULL AND confirmed_at IS NULL AND upstream_ok_at IS NULL
  AND expires_at > @now::timestamptz
RETURNING *;

-- name: ConfirmMarkFloorConfirmed :one
-- The passkey half of a floor step-up: confirmed once both halves are on this challenge, the upstream one no older
-- than @since. The repeated request spends it (ConfirmSpendConfirmed).
UPDATE confirm_challenges SET confirmed_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = 'step_up' AND method = 'upstream' AND floor
  AND used_at IS NULL AND denied_at IS NULL AND confirmed_at IS NULL AND upstream_ok_at IS NOT NULL
  AND upstream_ok_at > @since::timestamptz AND expires_at > @now::timestamptz
RETURNING *;

-- name: ConfirmSpendFloor :one
-- The passkey half of a floor approval: spends the challenge once both halves are on it, the upstream one no older
-- than @since; the decision is recorded in the same transaction.
UPDATE confirm_challenges SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = 'approval' AND method = 'upstream' AND floor
  AND used_at IS NULL AND denied_at IS NULL AND confirmed_at IS NULL AND upstream_ok_at IS NOT NULL
  AND upstream_ok_at > @since::timestamptz AND expires_at > @now::timestamptz
RETURNING *;

-- name: ConfirmApprovalFloor :one
-- Whether an approval is a floor action's (approvals.context, the floor set or raised its outcome) and whether its
-- approvers are people only; no row for an unknown approval.
SELECT coalesce((context->>'floor')::boolean, false)::boolean AS floor, status
FROM approvals WHERE workspace_id = @workspace_id AND id = @id;

-- name: PasskeyEnrolmentGet :one
SELECT * FROM passkey_enrolments WHERE workspace_id = @workspace_id AND user_id = @user_id;

-- name: PasskeyEnrolmentHeld :exec
-- Records the approval a user's first passkey waits for, replacing an earlier row of the user.
INSERT INTO passkey_enrolments (workspace_id, user_id, approval_id, held_at)
VALUES (@workspace_id, @user_id, @approval_id, @now)
ON CONFLICT (workspace_id, user_id) DO UPDATE SET approval_id = excluded.approval_id, held_at = excluded.held_at,
  approved_at = NULL, expires_at = NULL, used_at = NULL;

-- name: PasskeyEnrolmentApproved :execrows
-- The approval of a user's first passkey ran: the user may register until @expires_at. No row when the user's row
-- waits for another approval (a later hold replaced it).
UPDATE passkey_enrolments SET approved_at = @now::timestamptz, expires_at = @expires_at::timestamptz
WHERE workspace_id = @workspace_id AND user_id = @user_id AND approval_id = @approval_id AND approved_at IS NULL;

-- name: PasskeyEnrolmentUse :execrows
-- The registration of a user's first passkey uses the approved allowance, once, before it expires.
UPDATE passkey_enrolments SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND user_id = @user_id AND approved_at IS NOT NULL
  AND expires_at > @now::timestamptz AND used_at IS NULL;
