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
SELECT connection_id, slot, up_to FROM credential_orders WHERE workspace_id = @workspace_id;

-- name: CredentialOrdersPut :exec
-- An order never gets lower.
INSERT INTO credential_orders (workspace_id, connection_id, slot, up_to, changed_at)
SELECT s.workspace_id, o.connection_id, o.slot, o.up_to, @now::timestamptz
FROM store_standings s, (SELECT unnest(@connection_ids::text[]) AS connection_id, unnest(@slots::text[]) AS slot, unnest(@up_tos::bigint[]) AS up_to) o
WHERE s.workspace_id = @workspace_id
ON CONFLICT (workspace_id, connection_id, slot) DO UPDATE SET up_to = EXCLUDED.up_to, changed_at = EXCLUDED.changed_at
WHERE credential_orders.up_to < EXCLUDED.up_to;
