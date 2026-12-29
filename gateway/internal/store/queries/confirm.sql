-- Confirmation challenges (confirm_challenges; ADR-0027 §2). Step-up, approval and connection
-- challenges, by passkey or upstream. Every query filters by workspace_id explicitly; row-level security is the second
-- line of defence. Times come from the caller's clock (@now). A challenge is single use (used_at IS NULL) and a denied
-- one is never spent.

-- name: ConfirmCreate :one
INSERT INTO confirm_challenges (workspace_id, id, purpose, reference, method, challenge, user_id, session_id,
                                principal_id, bound_hash, bound_request, summary, expires_at, created_at)
VALUES (@workspace_id, @id, @purpose, @reference, @method, @challenge, sqlc.narg(user_id), sqlc.narg(session_id),
        sqlc.narg(principal_id), @bound_hash, sqlc.narg(bound_request), sqlc.narg(summary), @expires_at, @now)
RETURNING *;

-- name: ConfirmGet :one
SELECT * FROM confirm_challenges WHERE workspace_id = @workspace_id AND id = @id;

-- name: ConfirmSpend :one
-- Spends a challenge of one purpose and method, once: a second spend, an expired or denied challenge, or one of another
-- purpose or created in another method (a method switch invalidates it) finds no row.
UPDATE confirm_challenges SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = @purpose AND method = @method AND used_at IS NULL
  AND denied_at IS NULL
  AND expires_at > @now
RETURNING *;

-- name: ConfirmDepositHandoff :one
-- Stores the assertion a browser made for a pending challenge the CLI handed off, once, in the challenge's method.
UPDATE confirm_challenges SET handoff = @handoff, handoff_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = @purpose AND method = @method AND used_at IS NULL
  AND denied_at IS NULL
  AND handoff IS NULL AND expires_at > @now
RETURNING id;

-- name: ConfirmDeny :one
-- Ends a pending challenge the user denied in the browser, once, in either method: denied_at is set, so it can't be
-- deposited, confirmed or spent. A challenge completed already (a passkey hand-off deposited, an upstream one
-- confirmed at its callback) is no longer pending.
UPDATE confirm_challenges SET denied_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = @purpose AND used_at IS NULL AND denied_at IS NULL
  AND handoff IS NULL AND confirmed_at IS NULL AND expires_at > @now
RETURNING id;

-- name: ConfirmDeleteExpired :execrows
-- Only the caller's purposes: each owner sweeps its own with its own grace.
DELETE FROM confirm_challenges
WHERE workspace_id = @workspace_id AND expires_at < @before AND purpose = ANY(@purposes::text[]);

-- The confirmation queries (ADR-0027 §2, §3): the workspace's method settings, the upstream callback's single-use
-- rules, and the spend of a challenge confirmed earlier (an upstream step-up, a link).

-- name: ConfirmSetSettings :execrows
-- Replaces the workspace's confirmation settings (the caller appends settings.confirmations_changed in the same
-- transaction).
UPDATE workspaces SET settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{confirmations}', @confirmations::jsonb)
WHERE workspace_id = @workspace_id;

-- name: ConfirmSettings :one
-- The workspace's confirmation settings (workspaces.settings->'confirmations'): '{}' when absent.
SELECT coalesce(settings->'confirmations', '{}'::jsonb)::jsonb AS confirmations
FROM workspaces WHERE workspace_id = @workspace_id;

-- name: ConfirmMarkConfirmed :one
-- Marks a challenge confirmed, once: an upstream step-up the callback confirmed (with the token's hash and its iss
-- and sub), or a link challenge a passkey confirmed (no provider fields). It stays unspent until the request it
-- confirms spends it (ConfirmSpendConfirmed).
UPDATE confirm_challenges SET confirmed_at = @now::timestamptz, idt_hash = sqlc.narg(idt_hash)::bytea,
  upstream_iss = sqlc.narg(upstream_iss)::text, upstream_sub = sqlc.narg(upstream_sub)::text
WHERE workspace_id = @workspace_id AND id = @id AND purpose = @purpose AND method = @method AND used_at IS NULL
  AND denied_at IS NULL AND confirmed_at IS NULL AND expires_at > @now
RETURNING *;

-- name: ConfirmSpendConfirmed :one
-- Spends a challenge that was confirmed earlier, once, in the method it was created in.
UPDATE confirm_challenges SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = @purpose AND method = @method AND used_at IS NULL
  AND denied_at IS NULL AND confirmed_at IS NOT NULL AND expires_at > @now
RETURNING *;

-- name: ConfirmSpendUnconfirmed :one
-- Spends an upstream challenge at its callback, once: an approval is decided in the same transaction.
UPDATE confirm_challenges SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND purpose = @purpose AND method = @method AND used_at IS NULL
  AND denied_at IS NULL AND confirmed_at IS NULL AND expires_at > @now
RETURNING *;

-- name: ConfirmConsumeToken :one
-- Records an accepted ID token (its SHA-256) in the consumed set; no row when it was accepted before, on any
-- challenge.
INSERT INTO upstream_consumed_tokens (workspace_id, token_hash, expires_at, created_at)
VALUES (@workspace_id, @token_hash, @expires_at, @now)
ON CONFLICT (workspace_id, token_hash) DO NOTHING
RETURNING token_hash;

-- name: ConfirmSweepTokens :execrows
-- Forgets consumed tokens past their exp plus the skew (@before): such a token is refused as expired anyway.
DELETE FROM upstream_consumed_tokens WHERE workspace_id = @workspace_id AND expires_at < @before;

-- name: ConfirmLinkAdvance :execrows
-- Moves a link's last_auth_at to an accepted confirmation's auth_time, only forward and strictly: one provider
-- authentication confirms at most one challenge (ADR-0027 §2.4). No row when it isn't later.
UPDATE oidc_links SET last_auth_at = @auth_at::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND (last_auth_at IS NULL OR last_auth_at < @auth_at::timestamptz);

-- name: ConfirmApprovalStatements :many
-- The unconsumed, unexpired statements built for an approval: the upstream callback finds the one its challenge
-- binds (the statement is never taken from the browser).
SELECT statement FROM approval_statements
WHERE workspace_id = @workspace_id AND approval_id = @approval_id AND consumed_at IS NULL AND exp > @now
ORDER BY iat DESC;
