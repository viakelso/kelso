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
INSERT INTO pool_stores (workspace_id, pool_id, app_id, state, follows, created_at, changed_at)
SELECT @workspace_id, @pool_id, @app_id, 'wanted', (SELECT f.enrolment_id FROM former_pool_stores f
  WHERE f.workspace_id = @workspace_id AND f.pool_id = @pool_id ORDER BY f.replaced_at DESC LIMIT 1), @now, @now
ON CONFLICT (workspace_id) DO NOTHING;

-- name: PoolStoreKeepFormer :exec
-- Before PoolStoreForget. A store that was never offered leaves nothing.
INSERT INTO former_pool_stores (enrolment_id, workspace_id, pool_id, app_id, broker_id, state, replaced_at)
SELECT s.enrolment_id, s.workspace_id, s.pool_id, s.app_id, s.broker_id, s.state, @now::timestamptz FROM pool_stores s
WHERE s.workspace_id = @workspace_id AND s.enrolment_id IS NOT NULL;

-- name: PoolStoreForget :exec
-- The next one is inserted: in a closed workspace only an insert is refused.
DELETE FROM pool_stores WHERE workspace_id = @workspace_id;

-- name: FormerPoolStore :many
SELECT * FROM former_pool_stores WHERE enrolment_id = @enrolment_id OR broker_id = @broker_id;

-- name: FormerPoolStoreGone :exec
UPDATE former_pool_stores SET state = 'removed' WHERE enrolment_id = @enrolment_id AND state <> 'removed';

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

-- name: PoolStoreGone :exec
-- The pool said it at this epoch. Said again there, it keeps its time.
UPDATE pool_stores SET state = 'removed', missing_epoch = NULL, missing_at = NULL, gone_epoch = @epoch::bigint,
                       gone_at = CASE WHEN gone_epoch = @epoch::bigint THEN gone_at ELSE @now::timestamptz END,
                       changed_at = CASE WHEN state = 'removed' THEN changed_at ELSE @now::timestamptz END
WHERE workspace_id = @workspace_id;

-- name: PoolStoreMissing :exec
-- Said again at the same epoch, it keeps its time. A late word of an older connection changes nothing.
UPDATE pool_stores SET missing_epoch = @epoch::bigint, missing_at = CASE WHEN missing_epoch = @epoch::bigint THEN missing_at ELSE @now::timestamptz END
WHERE workspace_id = @workspace_id AND state = 'removing' AND (missing_epoch IS NULL OR missing_epoch <= @epoch::bigint);

-- name: PoolStoreRemoveAgain :exec
-- A store that is there after all, or that the pool hasn't called gone at its present connection.
UPDATE pool_stores SET state = 'removing', missing_epoch = NULL, missing_at = NULL, gone_epoch = NULL, gone_at = NULL, settled_at = NULL,
                       changed_at = CASE WHEN state = 'removing' THEN changed_at ELSE @now::timestamptz END
WHERE workspace_id = @workspace_id AND state IN ('removing', 'removed') AND enrolment_id IS NOT NULL;

-- name: PoolStoreSettle :exec
UPDATE pool_stores SET state = 'removed', missing_epoch = NULL, missing_at = NULL, settled_at = @now::timestamptz, changed_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND state = 'removing';

-- name: PoolStoresWaiting :many
-- The stores that their pool still has to make or remove.
SELECT sqlc.embed(s), p.status AS pool_status, p.epoch AS pool_epoch FROM pool_stores s JOIN broker_pools p ON p.id = s.pool_id
WHERE s.state IN ('wanted', 'removing') ORDER BY s.changed_at, s.workspace_id;

-- name: PoolStoreAdmission :many
-- What a store's tunnel is admitted by on this side.
SELECT s.state, s.broker_id, p.status AS pool_status, p.epoch, p.run, p.connected_at FROM pool_stores s JOIN broker_pools p ON p.id = s.pool_id
WHERE s.workspace_id = @workspace_id;
