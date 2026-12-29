-- Kept items (gateway/internal/keeper). Every query runs inside store.WithWorkspace and also filters
-- by @workspace_id.

-- name: KeptPut :exec
-- A new item, or a renewed one under the same id: the renew time and input are the call's, the failures cleared.
INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, call_id, chain, family_id,
                        created_at)
VALUES (@workspace_id, @connection_id, @op, @item, @input, @renew_at, @renew_at, @call_id, @chain::text[],
        sqlc.narg(family_id), @now)
ON CONFLICT (workspace_id, connection_id, op, item) DO UPDATE
SET input = EXCLUDED.input, renew_at = EXCLUDED.renew_at, next_try = EXCLUDED.next_try, call_id = EXCLUDED.call_id,
    attempts = 0, last_error = NULL, notified_at = NULL;

-- name: KeptPend :execrows
-- Fields a renewal pends on the item it renews before it asks the service (kit.Tentative): merged into its input,
-- so the next renewal finds what this one made if its answer is lost; only while the input is still the one the
-- renewal read (another renewal that pended meanwhile wins).
UPDATE kept_items SET input = input || @fields::jsonb
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND input = @was::jsonb;

-- name: KeptDelete :execrows
-- Only an item whose recorded input holds @match (an unkeep's bind fields, such as the channel; '{}' for any).
DELETE FROM kept_items
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND input @> @match::jsonb;

-- name: KeptDue :many
-- The items due by now on connections not removed, the earliest first.
SELECT k.* FROM kept_items k
JOIN connections c ON c.workspace_id = k.workspace_id AND c.id = k.connection_id
WHERE k.workspace_id = @workspace_id AND k.next_try <= @now AND c.status <> 'removed'
ORDER BY k.next_try, k.connection_id, k.item
LIMIT @lim;

-- name: KeptClaim :execrows
-- Claims a due item for one run: its next_try moves to the lease's end, only if no one moved it since it was read.
UPDATE kept_items SET next_try = @until
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND next_try = @was;

-- name: KeptFailed :exec
UPDATE kept_items
SET attempts = attempts + 1, last_error = @last_error, next_try = @next_try,
    notified_at = COALESCE(sqlc.narg(notified_at), notified_at)
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item;

-- name: KeptDropRemoved :execrows
-- Items of removed connections: nothing can renew them any more.
DELETE FROM kept_items k USING connections c
WHERE k.workspace_id = @workspace_id AND c.workspace_id = k.workspace_id AND c.id = k.connection_id
  AND c.status = 'removed';

-- name: KeptRecipients :many
-- Who hears about a kept item whose chain root is no user (keeper notify): the connection's owner when it is
-- personal and active, else the workspace's active owners.
SELECT u.id FROM users u
WHERE u.workspace_id = @workspace_id AND u.status = 'active'
  AND u.id = (SELECT c.owner_user_id FROM connections c WHERE c.workspace_id = @workspace_id AND c.id = @connection_id)
UNION
SELECT u.id FROM role_bindings b
JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
JOIN users u ON u.workspace_id = b.workspace_id AND u.id = b.user_id
WHERE b.workspace_id = @workspace_id AND r.name = 'owner' AND b.scope = 'workspace' AND u.status = 'active'
  AND NOT EXISTS (SELECT 1 FROM connections c WHERE c.workspace_id = @workspace_id AND c.id = @connection_id
                  AND c.owner_user_id IS NOT NULL)
ORDER BY 1;
