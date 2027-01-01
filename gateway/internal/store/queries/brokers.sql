-- Brokers, broker groups, join tokens, the broker CA and grant keysets (gateway/internal/{tunnelhub, routing,admin};
-- docs/design/06-broker-protocol-and-grants.md Registration, Gateway keys). Every query runs inside store.WithWorkspace
-- and also filters by @workspace_id. Lookups that may find nothing are :many (zero or one row).

-- name: BrokerGroupInsert :one
INSERT INTO broker_groups (workspace_id, id, name, labels, auto_approve, required_assurance, created_at)
VALUES (@workspace_id, @id, @name, @labels, @auto_approve, @required_assurance, @now)
RETURNING *;

-- name: BrokerGroupGet :many
SELECT * FROM broker_groups WHERE workspace_id = @workspace_id AND (id = @ref OR name = @ref);

-- name: BrokerGroupList :many
SELECT * FROM broker_groups WHERE workspace_id = @workspace_id ORDER BY name, id LIMIT 1000;

-- name: JoinTokenInsert :exec
INSERT INTO broker_join_tokens (workspace_id, id, group_id, secret_hash, trust_bundle_hash, created_by, expires_at,
                                created_at)
VALUES (@workspace_id, @id, @group_id, @secret_hash, @trust_bundle_hash, @created_by, @expires_at, @now);

-- name: HostJoinTokenInsert :exec
-- A join token for a browser host (38 Enrolment).
INSERT INTO broker_join_tokens (workspace_id, id, kind, host_name, host_scope, host_owner, local_machine, local_key,
                                secret_hash, trust_bundle_hash, created_by, expires_at, created_at)
VALUES (@workspace_id, @id, 'browser_host', @host_name, @host_scope, sqlc.narg(host_owner), sqlc.narg(local_machine),
        sqlc.narg(local_key), @secret_hash, @trust_bundle_hash, @created_by, @expires_at, @now);

-- name: JoinTokenMaker :many
-- Who made a token, read before its lock, so that the maker's row is held first (UserHoldForReading): created_by never
-- changes.
SELECT created_by FROM broker_join_tokens WHERE workspace_id = @workspace_id AND id = @id;

-- name: JoinTokenGetForUpdate :many
-- Locks the token: registrations with one token are serialised (the first binds it to its identity key).
SELECT * FROM broker_join_tokens WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: JoinTokensInUse :many
-- The tokens a broker can still join with: unused ones until they expire, and one that is bound to a broker waiting for
-- its approval for as long as that takes.
SELECT id, used_by_broker_id, expires_at FROM broker_join_tokens WHERE workspace_id = @workspace_id AND used_at IS NULL
  AND (used_by_broker_id IS NOT NULL OR expires_at > @now::timestamptz)
ORDER BY id;

-- name: JoinTokenBind :exec
-- The first Register binds the token to its broker (identity key); used_at is set when the broker becomes active.
UPDATE broker_join_tokens SET used_by_broker_id = @broker_id::text
WHERE workspace_id = @workspace_id AND id = @id AND used_by_broker_id IS NULL;

-- name: JoinTokenUse :execrows
-- Uses a token up once: of two that ask at once, one gets a row.
UPDATE broker_join_tokens SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND used_at IS NULL;

-- name: JoinTokenConsume :exec
UPDATE broker_join_tokens SET used_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND used_at IS NULL;

-- name: BrokerInsert :one
INSERT INTO brokers (workspace_id, id, group_id, identity_pub, sealing_pub, sealing_pub_sig, status, assurance, version,
                     sas, host_claims, join_token_id, join_gid, registered_from, created_at)
VALUES (@workspace_id, @id, @group_id, @identity_pub, @sealing_pub, @sealing_pub_sig, @status, @assurance, @version,
        @sas, @host_claims, @join_token_id, @join_gid, @registered_from, @now)
RETURNING *;

-- name: BrokerGet :many
SELECT * FROM brokers WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerGetForUpdate :many
SELECT * FROM brokers WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: BrokerLockReport :many
-- Holds a broker's row while one of its reports is stored: before its connections (11 Workspace isolation, Order of locks),
-- and one report at a time, since two that add the same new connections would wait for each other too.
SELECT * FROM brokers WHERE workspace_id = @workspace_id AND id = @id FOR NO KEY UPDATE;

-- name: BrokerList :many
-- Brokers by id after the cursor (empty: from the start), optionally of one group.
SELECT * FROM brokers
WHERE workspace_id = @workspace_id AND id > @after AND (sqlc.narg(group_id)::text IS NULL OR group_id = sqlc.narg(group_id))
ORDER BY id
LIMIT @lim;

-- name: BrokerListActiveInGroup :many
SELECT * FROM brokers WHERE workspace_id = @workspace_id AND group_id = @group_id AND status = 'active' ORDER BY id;

-- name: BrokerApprove :exec
UPDATE brokers SET status = 'active', approved_by = @approved_by::text, approved_at = @now::timestamptz
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending';

-- name: BrokerRejoin :many
-- An active broker joined again with a new token: its short authentication string depends on the token and on the gateway's
-- identity. It stays in its group (zero rows: it isn't active any more).
UPDATE brokers SET join_token_id = @join_token_id, join_gid = @join_gid, sas = @sas
WHERE workspace_id = @workspace_id AND id = @id AND status = 'active'
RETURNING *;

-- name: BrokerRevoke :exec
UPDATE brokers SET status = 'revoked' WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerCertificateIssued :exec
UPDATE brokers SET cert_not_after = @cert_not_after::timestamptz WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerHello :exec
-- A tunnel session opened: what the broker reported in Hello (06 Messages). It locks the broker's row for the queries of
-- its run that follow in the same transaction.
UPDATE brokers SET version = @version, state_digest = @state_digest::bytea, manifests = @manifests, store_mode = @store_mode,
                   last_seen = @now::timestamptz, disconnected_at = NULL
WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerRunKnown :many
-- The number of a run that connected before (zero or one row). Runs after BrokerHello. seen_at is always the database's
-- time, here and in the queries below: gateways whose clocks differ would drop each other's connected runs.
UPDATE broker_runs SET seen_at = clock_timestamp()
WHERE workspace_id = @workspace_id AND broker_id = @broker_id AND run_id = @run_id
RETURNING run;

-- name: BrokerRunNew :one
-- Gives a run the next number. Runs after BrokerHello and BrokerRunKnown, under their lock on the broker's row.
WITH b AS (UPDATE brokers SET runs = runs + 1 WHERE workspace_id = @workspace_id AND id = @broker_id RETURNING runs)
INSERT INTO broker_runs (workspace_id, broker_id, run_id, run, seen_at)
SELECT @workspace_id, @broker_id, @run_id, b.runs, clock_timestamp() FROM b
RETURNING run;

-- name: BrokerRunsPrune :exec
-- Keeps the newest runs of a broker (keep), and an older one until its tunnel has been silent for silent_secs. One that
-- was dropped counts as a new run if it ever connects again.
DELETE FROM broker_runs r USING brokers b
WHERE b.workspace_id = @workspace_id AND b.id = @broker_id AND r.workspace_id = b.workspace_id AND r.broker_id = b.id
  AND r.run <= b.runs - @keep::bigint AND r.seen_at < clock_timestamp() - make_interval(secs => @silent_secs::float8);

-- name: BrokerRunSeen :exec
-- A tunnel of the run was heard of, so it isn't pruned.
UPDATE broker_runs SET seen_at = clock_timestamp() WHERE workspace_id = @workspace_id AND broker_id = @broker_id AND run = @run;

-- name: BrokerStateDigest :exec
UPDATE brokers SET state_digest = @state_digest::bytea, last_seen = @now::timestamptz WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerSeen :exec
UPDATE brokers SET last_seen = @now::timestamptz WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerDisconnected :exec
UPDATE brokers SET disconnected_at = @now::timestamptz WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerCAGet :many
SELECT * FROM broker_cas WHERE workspace_id = @workspace_id;

-- name: BrokerCAInsert :exec
INSERT INTO broker_cas (workspace_id, cert_der, key_enc, key_wdek, key_kref, not_after, created_at)
VALUES (@workspace_id, @cert_der, @key_enc, @key_wdek, @key_kref, @not_after, @now)
ON CONFLICT (workspace_id) DO NOTHING;

-- name: KeysetLatest :many
SELECT * FROM broker_keysets WHERE workspace_id = @workspace_id ORDER BY seq DESC LIMIT 1;

-- name: KeysetsAfter :many
-- The keysets a broker that has seq missed, in the order it can accept them. One request brings a part of a very long chain.
SELECT document FROM broker_keysets WHERE workspace_id = @workspace_id AND seq > @seq ORDER BY seq LIMIT 64;

-- name: KeysetInsert :exec
INSERT INTO broker_keysets (workspace_id, seq, document, doc_hash, created_at)
VALUES (@workspace_id, @seq, @document, @doc_hash, @now);

-- name: BrokerGroupGetForUpdate :many
SELECT * FROM broker_groups WHERE workspace_id = @workspace_id AND (id = @ref OR name = @ref) FOR UPDATE;

-- name: BrokerGroupHold :many
-- Holds a group's row as an insert that refers to it does, but before the connections (11 Workspace isolation, Order of locks).
SELECT id FROM broker_groups WHERE workspace_id = @workspace_id AND id = @id FOR KEY SHARE;

-- name: BrokerGroupUpdate :one
-- Change a group's name, labels or required assurance (brokers group-set).
UPDATE broker_groups SET name = @name, labels = @labels, required_assurance = @required_assurance
WHERE workspace_id = @workspace_id AND id = @id
RETURNING *;

-- name: BrokerRename :exec
UPDATE brokers SET name = @name WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerMove :exec
UPDATE brokers SET group_id = @group_id WHERE workspace_id = @workspace_id AND id = @id;

-- name: BrokerLockShare :many
-- Holds a broker's row while a connection is bound to it (CreateConnection), so a move can't run in between; the
-- caller re-checks the group it reads here.
SELECT * FROM brokers WHERE workspace_id = @workspace_id AND id = @id FOR SHARE;

-- name: BrokerListLiveInGroup :many
-- Pending and active brokers of a group: every one must meet the group's required assurance.
SELECT * FROM brokers WHERE workspace_id = @workspace_id AND group_id = @group_id AND status <> 'revoked' ORDER BY id;
