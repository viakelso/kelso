-- What a broker pool's store and the gateway know of each other (37 Before a store is used). Whoever reads or writes orders holds
-- the lock on the store's row, so that a permit is never given for less than what is known.

-- name: StoreStandingAdd :exec
INSERT INTO store_standings (workspace_id, broker_id, ordinary) VALUES (@workspace_id, @broker_id, @ordinary)
ON CONFLICT (workspace_id) DO NOTHING;

-- name: StoreStandingGet :many
SELECT * FROM store_standings WHERE workspace_id = @workspace_id;

-- name: StoreStandingLock :many
SELECT * FROM store_standings WHERE workspace_id = @workspace_id FOR UPDATE;

-- name: StoreHighest :exec
UPDATE store_standings SET highest = @highest WHERE workspace_id = @workspace_id AND highest < @highest;

-- name: StorePermit :execrows
-- No row when a newer connection of the pool gave one already.
UPDATE store_standings SET permit = @permit::bytea, epoch = @epoch::bigint
WHERE workspace_id = @workspace_id AND (epoch IS NULL OR epoch <= @epoch);

-- name: CredentialOrders :many
SELECT connection_id, slot, up_to, changed_at, confirmed_epoch, confirmed_at FROM credential_orders WHERE workspace_id = @workspace_id ORDER BY connection_id, slot;

-- name: CredentialOrdersPut :exec
-- An order never gets lower, and a higher one isn't confirmed.
INSERT INTO credential_orders (workspace_id, connection_id, slot, up_to, changed_at)
SELECT s.workspace_id, o.connection_id, o.slot, o.up_to, @now::timestamptz
FROM store_standings s, (SELECT unnest(@connection_ids::text[]) AS connection_id, unnest(@slots::text[]) AS slot, unnest(@up_tos::bigint[]) AS up_to) o
WHERE s.workspace_id = @workspace_id
ON CONFLICT (workspace_id, connection_id, slot) DO UPDATE SET up_to = EXCLUDED.up_to, changed_at = EXCLUDED.changed_at,
  confirmed_epoch = NULL, confirmed_at = NULL
WHERE credential_orders.up_to < EXCLUDED.up_to;

-- name: CredentialOrdersConfirm :exec
-- The store carried out every order of the workspace. The first confirmation of an epoch stays.
UPDATE credential_orders SET confirmed_epoch = @epoch::bigint, confirmed_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND confirmed_epoch IS DISTINCT FROM @epoch::bigint;

-- name: CredentialOrderConfirm :execrows
-- The store carried out one order that was sent to it. No row when a higher one came meanwhile.
UPDATE credential_orders SET confirmed_epoch = @epoch::bigint, confirmed_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND slot = @slot AND up_to = @up_to;

-- name: SignInPlaces :many
SELECT connection_id, slot, ordered FROM sign_in_places WHERE workspace_id = @workspace_id;

-- name: SignInPlaceDrop :exec
DELETE FROM sign_in_places WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND slot = @slot;

-- name: SignInPlaceAdd :exec
INSERT INTO sign_in_places (workspace_id, connection_id, slot, ordered) VALUES (@workspace_id, @connection_id, @slot, @ordered);

-- name: StoreReplace :exec
-- The workspace's next store. The numbers go on, so none is given twice.
UPDATE store_standings SET broker_id = @broker_id, ordinary = @ordinary, permit = NULL, epoch = NULL WHERE workspace_id = @workspace_id;

-- name: CredentialOrdersForget :exec
-- With the store that they were for: the next one has none of its credentials.
DELETE FROM credential_orders WHERE workspace_id = @workspace_id;

-- name: SignInPlacesForget :exec
DELETE FROM sign_in_places WHERE workspace_id = @workspace_id;
