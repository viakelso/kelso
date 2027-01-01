-- Kept items (gateway/internal/keeper). Every query runs inside store.WithWorkspace and also filters
-- by @workspace_id.

-- name: KeptPut :exec
-- A new item, or a renewed one under the same id: the renew time and input are the call's, the failures cleared.
INSERT INTO kept_items (workspace_id, connection_id, op, item, input, renew_at, next_try, acts_at, call_id, chain,
                        family_id, consumer, created_at)
VALUES (@workspace_id, @connection_id, @op, @item, @input, @renew_at, @renew_at, sqlc.narg(acts_at), @call_id,
        @chain::text[], sqlc.narg(family_id), @consumer, @now)
ON CONFLICT (workspace_id, connection_id, op, item) DO UPDATE
SET input = EXCLUDED.input, renew_at = EXCLUDED.renew_at, next_try = EXCLUDED.next_try, acts_at = EXCLUDED.acts_at,
    call_id = EXCLUDED.call_id,
    attempts = 0, last_error = NULL, notified_at = NULL, ending_since = NULL, left_code = NULL, told = '{}';

-- name: KeptRenewed :exec
-- The call that renewed an item. Then a closed workspace takes the item the call made, whose id is new (kelso_fence_kept).
UPDATE kept_items SET call_id = @call_id
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item;

-- name: KeptPend :execrows
-- Fields a renewal pends on the item it renews before it asks the service (kit.Tentative): merged into its input,
-- so the next renewal finds what this one made if its answer is lost; only while the input is still the one the
-- renewal read (another renewal that pended meanwhile wins), and never on one that is to be ended: the renewal would make
-- a copy at the service.
UPDATE kept_items SET input = input || @fields::jsonb
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND input = @was::jsonb AND ending_since IS NULL;

-- name: KeptDelete :execrows
-- Only an item whose recorded input holds @match (an unkeep's bind fields, such as the channel; '{}' for any).
DELETE FROM kept_items
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND input @> @match::jsonb;

-- name: KeptTaken :execrows
-- KeptDelete for an item that a caller's call took away at the service, or found gone there. One that a renewal has claimed
-- (KeptClaim moved its next_try) stays: the renewal may have made a copy, and this record is the only trace of it. The
-- renewal, or the keeper's next look, finds the copy or nothing. A given-up item is renewed no more.
DELETE FROM kept_items
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND input @> @match::jsonb AND (next_try = renew_at OR left_code IS NOT NULL);

-- name: KeptDue :many
-- The items to renew by now, the earliest first: none of a connection that ends (ConnectionsEnding), marked or not.
SELECT k.* FROM kept_items k
JOIN connections c ON c.workspace_id = k.workspace_id AND c.id = k.connection_id
WHERE k.workspace_id = @workspace_id AND k.next_try <= @now AND k.ending_since IS NULL AND c.end_stop IS NULL
ORDER BY k.next_try, k.connection_id, k.item
LIMIT @lim;

-- name: KeptClaim :execrows
-- Claims a due item for one run: its next_try moves to the lease's end, only if no one moved it since it was read.
UPDATE kept_items SET next_try = @until
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND next_try = @was;

-- name: KeptFailed :exec
-- Only while the item is still what the caller had in hand, one to renew or one to end: a renewal that fails after the
-- item was marked must not put its ending off.
UPDATE kept_items
SET attempts = attempts + 1, last_error = @last_error, next_try = @next_try,
    notified_at = COALESCE(sqlc.narg(notified_at), notified_at)
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item
  AND (ending_since IS NOT NULL) = @ending::boolean AND left_code IS NULL;

-- name: KeptLeave :one
-- Gives an item up: it is no longer to be ended, only to be told of (@until: by this run until then). Only if no one
-- moved it since it was read (as KeptClaim), so one of several gateways records it: then it returns 1, else 0. acts_at: NULL
-- when it isn't known. In a managed workspace it is recorded for the app too, which asks later than people are told.
WITH given AS (
  UPDATE kept_items k SET left_code = @code::text, acts_at = sqlc.narg(acts_at), attempts = 0, last_error = NULL, next_try = @until
  WHERE k.workspace_id = @workspace_id AND k.connection_id = @connection_id AND k.op = @op AND k.item = @item
    AND k.next_try = @was AND k.left_code IS NULL
  RETURNING k.workspace_id, k.connection_id, k.acts_at
), recorded AS (
  INSERT INTO scheduled_left (workspace_id, connection_id, acts_at)
  SELECT g.workspace_id, g.connection_id, g.acts_at FROM given g JOIN workspace_manager m ON m.workspace_id = g.workspace_id
)
SELECT count(*) FROM given;

-- name: ScheduledLeft :many
-- What these connections left at their services: for each the first @most, the first to act first, and how many there are.
SELECT connection_id, acts_at, total FROM (
  SELECT l.connection_id, l.acts_at, count(*) OVER (PARTITION BY l.connection_id) AS total,
    row_number() OVER (PARTITION BY l.connection_id ORDER BY l.acts_at NULLS LAST, l.id) AS place
  FROM scheduled_left l WHERE l.workspace_id = @workspace_id AND l.connection_id = ANY(@connection_ids::text[])) s
WHERE place <= @most::bigint ORDER BY connection_id, place;

-- name: KeptTold :exec
-- Some of the people who are to hear of a given-up item could not be told: again at next_try, without those in told.
UPDATE kept_items SET told = @told::text[], attempts = attempts + 1, next_try = @next_try
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item AND left_code IS NOT NULL;

-- name: KeptDone :exec
-- A given-up item that was told of; one that was recorded anew meanwhile stays.
DELETE FROM kept_items
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND op = @op AND item = @item AND left_code IS NOT NULL;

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
UPDATE kept_items SET ending_since = @now::timestamptz, attempts = 0
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND ending_since IS NOT NULL AND left_code IS NULL;

-- name: KeptEndRefused :exec
-- As KeptEndWaits, when the live check refused the ending of one item: that one also gets the code and its next try. One
-- statement, so that the refusal never counts as a try at the service, whatever ends the gateway.
UPDATE kept_items SET ending_since = @now::timestamptz, attempts = 0,
    last_error = CASE WHEN op = @op::text AND item = @item::text THEN @code::text ELSE last_error END,
    next_try = CASE WHEN op = @op::text AND item = @item::text THEN @next_try::timestamptz ELSE next_try END
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND ending_since IS NOT NULL AND left_code IS NULL;

-- name: KeptEnding :many
-- The connections that end (ConnectionsEnding) and still have items: to end, or given up and to be told of. An item a call
-- or a renewal recorded after its connection had ended counts too, though nothing marked it.
SELECT DISTINCT k.connection_id FROM kept_items k
JOIN connections c ON c.workspace_id = k.workspace_id AND c.id = k.connection_id
WHERE k.workspace_id = @workspace_id AND c.end_stop IS NOT NULL
ORDER BY k.connection_id;

-- name: KeptOf :many
-- Every item of these connections, the first to act by itself first.
SELECT * FROM kept_items
WHERE workspace_id = @workspace_id AND connection_id = ANY(@connection_ids::text[])
ORDER BY acts_at NULLS FIRST, connection_id, item;

-- name: KeptGivenUp :many
-- What a service acts on by itself, because nobody could end it, the first to act first.
SELECT * FROM kept_items WHERE workspace_id = @workspace_id AND left_code IS NOT NULL
ORDER BY acts_at NULLS FIRST, connection_id, item;

-- name: KeptHoldsStop :one
-- Whether the broker isn't to be told yet that the gateway stopped a connection: items or browsers are still to be ended with
-- its credential, and the stop is the one that ended it. A stop somebody made before or after that one is never held back.
SELECT EXISTS (SELECT 1 FROM connections c
               WHERE c.workspace_id = @workspace_id AND c.id = @connection_id
                 AND c.end_stop = c.stops AND c.stops_confirmed = c.stops - 1
                 AND (EXISTS (SELECT 1 FROM kept_items k
                              WHERE k.workspace_id = c.workspace_id AND k.connection_id = c.id AND k.left_code IS NULL)
                      OR kelso_browsers_left(c.workspace_id, c.id, now())));

-- name: KeptHolding :many
-- The workspace's connections for which KeptHoldsStop says so.
SELECT c.id FROM connections c
WHERE c.workspace_id = @workspace_id AND c.end_stop = c.stops AND c.stops_confirmed = c.stops - 1
  AND (EXISTS (SELECT 1 FROM kept_items k
               WHERE k.workspace_id = c.workspace_id AND k.connection_id = c.id AND k.left_code IS NULL)
       OR kelso_browsers_left(c.workspace_id, c.id, now()));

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

-- name: KeptCount :one
-- The items kelso renews, without those of a connection that ends.
SELECT count(*) FROM kept_items WHERE workspace_id = @workspace_id AND ending_since IS NULL AND left_code IS NULL;

-- name: ScheduledLeftAfter :many
-- What the workspace's connections left at their services that goes out after @since, or nobody knows when: the first @most, the
-- first to act first, and how many there are.
SELECT connection_id, acts_at, count(*) OVER () AS total FROM scheduled_left
WHERE workspace_id = @workspace_id AND (acts_at IS NULL OR acts_at > @since::timestamptz)
ORDER BY acts_at NULLS LAST, id LIMIT @most;
