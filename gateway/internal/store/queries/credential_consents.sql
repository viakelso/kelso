-- The consents of the connections' credentials, as their brokers last reported them (40 Where it is decided). Every query runs
-- inside store.WithWorkspace and also filters by @workspace_id.

-- name: ConsentsReported :many
-- Takes the place of a broker's report, if it is later than the last one's. The caller holds the broker's row.
INSERT INTO broker_consents (workspace_id, broker_id, run, number, sign_ins)
VALUES (@workspace_id, @broker_id, @run, @number, sqlc.narg(sign_ins)::jsonb)
ON CONFLICT (workspace_id, broker_id) DO UPDATE SET run = excluded.run, number = excluded.number, sign_ins = excluded.sign_ins
WHERE (broker_consents.run, broker_consents.number) < (excluded.run, excluded.number)
RETURNING broker_id;

-- name: ConsentsDropOthers :exec
-- What the report no longer names: @slots are "<connection> <slot>". Only of connections that the broker still has (@held) and that
-- aren't removed: with the record a broker forgets who withdrew, and that is nobody's new consent.
DELETE FROM credential_consents cc USING connections c
WHERE cc.workspace_id = @workspace_id AND c.workspace_id = cc.workspace_id AND c.id = cc.connection_id
  AND c.broker_id = @broker_id::text AND c.status <> 'removed' AND c.id = ANY (@held::text[])
  AND NOT (cc.connection_id || ' ' || cc.slot = ANY (@slots::text[]));

-- name: ConsentsPut :exec
-- Only for a connection of the broker that says so.
INSERT INTO credential_consents (workspace_id, connection_id, slot, consents)
SELECT c.workspace_id, c.id, @slot::text, @consents::jsonb FROM connections c
WHERE c.workspace_id = @workspace_id AND c.id = @connection_id AND c.broker_id = @broker_id::text
ON CONFLICT (workspace_id, connection_id, slot) DO UPDATE SET consents = excluded.consents;

-- name: ConsentsOf :many
SELECT connection_id, slot, consents FROM credential_consents WHERE workspace_id = @workspace_id AND connection_id = ANY (@connections::text[])
ORDER BY connection_id, slot;

-- name: BrokerSignInOffers :many
-- A new broker run must report before its old availability can be used.
SELECT bc.sign_ins FROM broker_consents bc JOIN brokers b
 ON b.workspace_id = bc.workspace_id AND b.id = bc.broker_id AND b.runs = bc.run
WHERE bc.workspace_id = @workspace_id AND bc.broker_id = @broker_id AND b.status = 'active';
