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
-- stands: somebody ordered this, and the gateway numbered no newer sign-in in the slot since. The others are what a store reported.
SELECT o.connection_id, o.slot, o.up_to, o.changed_at, o.confirmed_epoch, o.confirmed_at, (o.ordered > coalesce(p.after, 0))::boolean AS stands
FROM credential_orders o LEFT JOIN sign_in_places p USING (workspace_id, connection_id, slot)
WHERE o.workspace_id = @workspace_id ORDER BY o.connection_id, o.slot;

-- name: CredentialOrderGet :many
SELECT up_to, ordered FROM credential_orders WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND slot = @slot;

-- name: CredentialOrdersPut :exec
-- An order never gets lower, and a higher one isn't confirmed. times is 1 when somebody ordered this, else 0.
INSERT INTO credential_orders (workspace_id, connection_id, slot, up_to, changed_at, ordered)
SELECT s.workspace_id, o.connection_id, o.slot, o.up_to, @now::timestamptz, @times::bigint
FROM store_standings s, (SELECT unnest(@connection_ids::text[]) AS connection_id, unnest(@slots::text[]) AS slot, unnest(@up_tos::bigint[]) AS up_to) o
WHERE s.workspace_id = @workspace_id
ON CONFLICT (workspace_id, connection_id, slot) DO UPDATE SET up_to = EXCLUDED.up_to, changed_at = EXCLUDED.changed_at,
  confirmed_epoch = NULL, confirmed_at = NULL, ordered = credential_orders.ordered + EXCLUDED.ordered
WHERE credential_orders.up_to < EXCLUDED.up_to;

-- name: CredentialOrdersRaise :execrows
-- Raises what somebody ordered to up_to, in one slot or, without a connection, in all of them. A slot in which the gateway
-- numbered a sign-in since the order stays as it is: that one isn't ordered destroyed. So does one in which a sign-in is under way
-- that began after @open_since and after the order: the number that the store reports may be its.
UPDATE credential_orders o SET up_to = @up_to, changed_at = @now::timestamptz, confirmed_epoch = NULL, confirmed_at = NULL
WHERE o.workspace_id = @workspace_id AND o.ordered > 0 AND o.up_to < @up_to
  AND (@connection_id::text = '' OR o.connection_id = @connection_id AND o.slot = @slot::text)
  AND NOT EXISTS (SELECT 1 FROM sign_in_places p WHERE p.workspace_id = o.workspace_id AND p.connection_id = o.connection_id
    AND p.slot = o.slot AND p.after >= o.ordered)
  AND NOT EXISTS (SELECT 1 FROM sign_ins_under_way u WHERE u.workspace_id = o.workspace_id AND u.connection_id = o.connection_id
    AND u.slot = o.slot AND u.ordered = o.ordered AND u.begun_at > @open_since::timestamptz);

-- name: CredentialOrdersConfirm :exec
-- The store carried out every order of the workspace, except what it wasn't told of: the connections in waiting, NULL for none.
-- The first confirmation of an epoch stays. Where a sign-in is under way (CredentialOrdersRaise), the order stays open: it is sent
-- again until it is known whether what the slot holds is that sign-in's.
UPDATE credential_orders o SET confirmed_epoch = @epoch::bigint, confirmed_at = @now::timestamptz
WHERE o.workspace_id = @workspace_id AND o.confirmed_epoch IS DISTINCT FROM @epoch::bigint
  AND NOT (o.confirmed_at IS NULL AND o.connection_id = ANY(coalesce(@waiting::text[], '{}')))
  AND NOT EXISTS (SELECT 1 FROM sign_in_places p JOIN sign_ins_under_way u USING (workspace_id, connection_id, slot)
    WHERE p.workspace_id = o.workspace_id AND p.connection_id = o.connection_id AND p.slot = o.slot AND p.after < o.ordered
      AND u.ordered = o.ordered AND u.begun_at > @open_since::timestamptz);

-- name: CredentialOrderConfirm :execrows
-- The store carried out one order that was sent to it. No row when a higher one came meanwhile.
UPDATE credential_orders SET confirmed_epoch = @epoch::bigint, confirmed_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND slot = @slot AND up_to = @up_to;

-- name: ConnectionsDestroyed :exec
-- Notes of the ended connections, or the one that is named, that the store has now confirmed everything that is ordered: the first
-- time stays.
INSERT INTO destroyed_connections (workspace_id, connection_id, destroyed_at)
SELECT o.workspace_id, o.connection_id, @now::timestamptz FROM credential_orders o
JOIN connections c ON c.workspace_id = o.workspace_id AND c.id = o.connection_id AND (c.end_stop IS NOT NULL OR c.status = 'removed')
LEFT JOIN sign_in_places p ON p.workspace_id = o.workspace_id AND p.connection_id = o.connection_id AND p.slot = o.slot
WHERE o.workspace_id = @workspace_id AND (@connection_id::text = '' OR o.connection_id = @connection_id) AND o.ordered > coalesce(p.after, 0)
GROUP BY o.workspace_id, o.connection_id HAVING bool_and(o.confirmed_epoch IS NOT DISTINCT FROM @epoch::bigint)
ON CONFLICT (workspace_id, connection_id) DO NOTHING;

-- name: DestroyedConnections :many
SELECT connection_id, destroyed_at FROM destroyed_connections WHERE workspace_id = @workspace_id;

-- name: SignInPlaces :many
SELECT connection_id, slot, after FROM sign_in_places WHERE workspace_id = @workspace_id;

-- name: SignInPlaceAdd :exec
INSERT INTO sign_in_places (workspace_id, connection_id, slot) VALUES (@workspace_id, @connection_id, @slot)
ON CONFLICT (workspace_id, connection_id, slot) DO NOTHING;

-- name: SignInPlaceNumbered :exec
UPDATE sign_in_places SET after = @after WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND slot = @slot;

-- name: SignInUnderWay :exec
INSERT INTO sign_ins_under_way (workspace_id, id, connection_id, slot, ordered, begun_at)
VALUES (@workspace_id, @id, @connection_id, @slot, @ordered, @now::timestamptz);

-- name: SignInSettled :exec
DELETE FROM sign_ins_under_way WHERE workspace_id = @workspace_id AND id = @id;

-- name: SignInsGivenUp :exec
DELETE FROM sign_ins_under_way WHERE workspace_id = @workspace_id AND begun_at <= @open_since::timestamptz;

-- name: SignInsCovered :exec
-- A new order covers the sign-ins that are under way in these slots.
DELETE FROM sign_ins_under_way WHERE workspace_id = @workspace_id
  AND (connection_id, slot) IN (SELECT unnest(@connection_ids::text[]), unnest(@slots::text[]));

-- name: StoreReplace :exec
-- The workspace's next store, which gives numbers of its own.
UPDATE store_standings SET broker_id = @broker_id, ordinary = @ordinary, highest = 0, permit = NULL, epoch = NULL WHERE workspace_id = @workspace_id;

-- name: CredentialOrdersForget :exec
-- With the store that they were for: the next one has none of its credentials.
DELETE FROM credential_orders WHERE workspace_id = @workspace_id;

-- name: SignInPlacesForget :exec
-- The sign-ins under way go with their places.
DELETE FROM sign_in_places WHERE workspace_id = @workspace_id;
