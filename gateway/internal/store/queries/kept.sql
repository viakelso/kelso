-- Kept items (gateway/internal/keeper). Every query runs inside store.WithWorkspace and also filters
-- by @workspace_id.

-- name: KeptPut :exec
-- A new item, or a renewed one under the same id: the renew time and input are the call's, the failures cleared.
INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, acts_at, call_id, chain,
                        family_id, created_at)
VALUES (@workspace_id, @connection_id, @op, @item, @input, @renew_at, @renew_at, sqlc.narg(acts_at), @call_id,
        @chain::text[], sqlc.narg(family_id), @now)
ON CONFLICT (workspace_id, connection_id, op, item) DO UPDATE
SET input = EXCLUDED.input, renew_at = EXCLUDED.renew_at, next_try = EXCLUDED.next_try, acts_at = EXCLUDED.acts_at,
    call_id = EXCLUDED.call_id,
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
-- The items to renew by now, the earliest first: none that is to be ended (KeptEnd).
SELECT k.* FROM kept_items k
JOIN connections c ON c.workspace_id = k.workspace_id AND c.id = k.connection_id
WHERE k.workspace_id = @workspace_id AND k.next_try <= @now AND k.ending_since IS NULL AND c.status <> 'removed'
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

-- name: KeptEnd :exec
-- From here on the items of these connections are to be ended, not renewed: due now, their failures as renewals
-- forgotten. One that may be in a renewal's hands (@lease ahead at most) waits until the claim is over, so that a renewal
-- doesn't make a copy the ending doesn't see. An item marked before stays as it is.
UPDATE kept_items SET ending_since = @now::timestamptz, attempts = 0, last_error = NULL, notified_at = NULL,
    next_try = CASE WHEN renew_at <= @now::timestamptz AND next_try > @now::timestamptz AND next_try <= @lease::timestamptz
                    THEN next_try ELSE @now::timestamptz END
WHERE workspace_id = @workspace_id AND connection_id = ANY(@connection_ids::text[]) AND ending_since IS NULL;

-- name: KeptEndWaits :exec
-- The broker that would end these items is away: the time to end them starts when it is back.
UPDATE kept_items SET ending_since = @now::timestamptz
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND ending_since IS NOT NULL;

-- name: KeptEnding :many
-- The connections with items to end: marked so, or of a connection that was removed or whose owner has left (an item a
-- call recorded after its connection had ended, or from before items were ended).
SELECT DISTINCT k.connection_id FROM kept_items k
JOIN connections c ON c.workspace_id = k.workspace_id AND c.id = k.connection_id
LEFT JOIN users u ON u.workspace_id = c.workspace_id AND u.id = c.owner_user_id AND c.scope = 'personal'
WHERE k.workspace_id = @workspace_id AND (k.ending_since IS NOT NULL OR c.status = 'removed' OR u.status = 'left')
ORDER BY k.connection_id;

-- name: KeptOf :many
-- Every item of these connections, the first to act by itself first.
SELECT * FROM kept_items
WHERE workspace_id = @workspace_id AND connection_id = ANY(@connection_ids::text[])
ORDER BY acts_at NULLS FIRST, connection_id, item;

-- name: KeptIsEnding :one
SELECT EXISTS (SELECT 1 FROM kept_items
               WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND ending_since IS NOT NULL);

-- name: KeptWaiting :one
-- How many items of a connection the service holds, and when the first of them acts by itself.
SELECT count(*)::bigint AS items, coalesce(min(acts_at), 'epoch'::timestamptz)::timestamptz AS first_acts
FROM kept_items WHERE workspace_id = @workspace_id AND connection_id = @connection_id;

-- name: KeptRecipients :many
-- Who hears about a kept item: its chain's root (@root) when that is an active user, else the connection's owner when it
-- is personal and its owner is active, else the workspace's active owners and admins. Somebody who has left can do
-- nothing about it, so they are never the answer.
WITH root AS (
  SELECT u.id FROM users u WHERE u.workspace_id = @workspace_id AND u.id = @root::text AND u.status = 'active'
), owner AS (
  SELECT u.id FROM connections c JOIN users u ON u.workspace_id = c.workspace_id AND u.id = c.owner_user_id
  WHERE c.workspace_id = @workspace_id AND c.id = @connection_id AND u.status = 'active'
    AND NOT EXISTS (SELECT 1 FROM root)
)
SELECT id FROM root
UNION
SELECT id FROM owner
UNION
SELECT u.id FROM role_bindings b
JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
JOIN users u ON u.workspace_id = b.workspace_id AND u.id = b.user_id
WHERE b.workspace_id = @workspace_id AND r.name IN ('owner', 'admin') AND b.scope = 'workspace' AND u.status = 'active'
  AND NOT EXISTS (SELECT 1 FROM root) AND NOT EXISTS (SELECT 1 FROM owner)
ORDER BY 1;
