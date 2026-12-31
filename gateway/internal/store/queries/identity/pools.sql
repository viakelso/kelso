-- Broker pools (37 Broker pool): the pools, and which one holds a workspace's store.

-- name: PoolInvite :exec
INSERT INTO broker_pools (join_token_id, workspace_id, secret_hash, trust_bundle_hash, expires_at, status, created_at)
VALUES (@join_token_id, @workspace_id, @secret_hash, @trust_bundle_hash, @expires_at, 'invited', @now);

-- name: PoolOfToken :many
SELECT * FROM broker_pools WHERE join_token_id = @join_token_id FOR UPDATE;

-- name: PoolRegister :exec
-- Binds the token to the first who uses it.
UPDATE broker_pools SET status = 'pending', id = @id::text, identity_pub = @identity_pub::bytea, sealing_pub = @sealing_pub::bytea,
                        sas = @sas::text, version = @version, registered_from = @registered_from
WHERE join_token_id = @join_token_id AND status = 'invited';

-- name: PoolWithdraw :exec
UPDATE broker_pools SET status = 'revoked' WHERE join_token_id = @join_token_id AND status = 'invited';

-- name: PoolTokenUsed :exec
UPDATE broker_pools SET used_at = @now::timestamptz WHERE join_token_id = @join_token_id;

-- name: PoolCertificateIssued :exec
UPDATE broker_pools SET cert_not_after = @cert_not_after::timestamptz WHERE id = @id::text;

-- name: PoolGet :many
SELECT * FROM broker_pools WHERE id = @id::text;

-- name: PoolLock :many
SELECT * FROM broker_pools WHERE id = @id::text FOR UPDATE;

-- name: PoolList :many
SELECT * FROM broker_pools ORDER BY created_at, join_token_id;

-- name: PoolApprove :execrows
UPDATE broker_pools SET status = 'active' WHERE id = @id::text AND status = 'pending';

-- name: PoolRevoke :execrows
UPDATE broker_pools SET status = 'revoked' WHERE id = @id::text AND status <> 'revoked';

-- name: PoolConnected :many
-- Begins a connection: the next epoch, or no row for a pool that isn't active.
UPDATE broker_pools SET epoch = epoch + 1, run = @run, version = @version, connected_at = @now::timestamptz
WHERE id = @id::text AND status = 'active' RETURNING epoch;

-- name: PoolStoresOpen :many
-- What the pool is still to be asked for.
SELECT * FROM pool_stores WHERE pool_id = @pool_id AND state IN ('wanted', 'removing') ORDER BY created_at, workspace_id;

-- name: PoolStoreWant :exec
INSERT INTO pool_stores (workspace_id, pool_id, app_id, state, created_at, changed_at)
VALUES (@workspace_id, @pool_id, @app_id, 'wanted', @now, @now)
ON CONFLICT (workspace_id) DO NOTHING;

-- name: PoolStoreGet :many
SELECT * FROM pool_stores WHERE workspace_id = @workspace_id;

-- name: PoolStoreLock :many
SELECT * FROM pool_stores WHERE workspace_id = @workspace_id FOR UPDATE;

-- name: PoolStoreBind :exec
UPDATE pool_stores SET state = 'active', enrolment_id = @enrolment_id::text, broker_id = @broker_id::text, sealing_pub = @sealing_pub::bytea,
                       changed_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND state = 'wanted';

-- name: PoolStoreState :exec
UPDATE pool_stores SET state = @state, changed_at = @now::timestamptz WHERE workspace_id = @workspace_id AND state <> @state;

-- name: PoolStoreAdmission :many
-- What a store's tunnel is admitted by on this side.
SELECT s.state, s.broker_id, p.status AS pool_status, p.epoch FROM pool_stores s JOIN broker_pools p ON p.id = s.pool_id
WHERE s.workspace_id = @workspace_id;
