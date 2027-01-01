-- Connections (gateway/internal/{catalog,routing,admin}; docs/design/06-broker-protocol-and-grants.md Broker-local
-- state, 11 Tables). Every query runs inside store.WithWorkspace and also filters by @workspace_id. Lookups that may
-- find nothing are :many (zero or one row).

-- name: ConnectionList :many
-- Every connection that isn't removed, by label (a workspace has a bounded number of connections).
SELECT * FROM connections WHERE workspace_id = @workspace_id AND status <> 'removed' ORDER BY label, id LIMIT 5000;

-- name: ConnectionListWithRemoved :many
-- Connections, removed ones too, except abandoned proposals that never became accounts (the state sweep too).
SELECT * FROM connections WHERE workspace_id = @workspace_id AND NOT (status = 'removed' AND label = id)
ORDER BY label, id LIMIT 5000;

-- name: ConnectionsOfUser :many
-- A user's own connections after one, by id: as ConnectionListWithRemoved, or without removed ones.
SELECT * FROM connections WHERE workspace_id = @workspace_id AND scope = 'personal' AND owner_user_id = @user_id::text
  AND (status <> 'removed' OR @removed::bool AND label <> id) AND id > @after::text
ORDER BY id LIMIT @lim;

-- name: ConnectionSetAppState :execrows
-- Records the state announced to client apps, only when it is still prev (NULL included): the instance whose update
-- lands announces the change; another that read the same prev changes nothing.
UPDATE connections SET app_state = @state::text
WHERE workspace_id = @workspace_id AND id = @id AND app_state IS NOT DISTINCT FROM sqlc.narg(prev)::text;

-- name: ConnectionGet :many
-- A connection by id or label.
SELECT * FROM connections WHERE workspace_id = @workspace_id AND (id = @ref OR label = @ref);

-- name: ConnectionGetForUpdate :many
SELECT * FROM connections WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: ConnectionLockAll :many
-- Locks connections before a transaction that writes more than one of them does so. All in one statement and by id: this is
-- the one order for them (11 Workspace isolation, Order of locks).
SELECT id FROM connections WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) ORDER BY id FOR UPDATE;

-- name: ConnectionInsert :one
INSERT INTO connections (workspace_id, id, label, connector, connector_major, connector_version, scope, owner_user_id,
                         broker_group_id, browser_host_id, browser_provider_id, broker_id, config, env, status, health, origin, requested_ceiling,
                         account_id, account_label, app_client_id, preset_hint, created_at, updated_at)
VALUES (@workspace_id, @id, @label, @connector, @connector_major, @connector_version, @scope, sqlc.narg(owner_user_id),
        sqlc.narg(broker_group_id), sqlc.narg(browser_host_id), sqlc.narg(browser_provider_id), sqlc.narg(broker_id), @config,
        sqlc.narg(env), @status, @health, @origin, sqlc.narg(requested_ceiling), sqlc.narg(account_id), sqlc.narg(account_label), sqlc.narg(app_client_id),
        sqlc.narg(preset_hint), @now, @now)
RETURNING *;

-- name: ConnectionSetStatus :exec
-- One that becomes active forgets where its last stop was confirmed: that stop is over, and a store from before it owes
-- nothing (ConnectionsStopLost), also when the host disables the connection later.
UPDATE connections SET status = @status::text, updated_at = @now,
                       confirmed_run = CASE WHEN @status::text = 'active' THEN 0 ELSE confirmed_run END
WHERE workspace_id = @workspace_id AND id = @id;

-- name: ConnectionStop :one
-- The gateway disables a connection, which stays disabled until its broker has confirmed that (ConnectionStopConfirmed).
-- Returns the number of this disabling. A removed one stays removed: this stop only tells its broker at once.
UPDATE connections SET status = CASE WHEN status = 'removed' THEN status ELSE 'disabled' END, stops = stops + 1, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id
RETURNING stops;

-- name: ConnectionEnd :many
-- Removes a connection: its last stop, and what kelso keeps with it is to be ended (end_stop); no row when it is removed
-- already. One that is ending already (its owner left) and whose broker waits for that isn't stopped anew. It keeps its
-- label for good: policy entries name connections by label, so a new connection under the same
-- label would inherit them.
UPDATE connections SET status = 'removed', updated_at = @now,
  stops = CASE WHEN end_stop = stops AND stops_confirmed < stops THEN stops ELSE stops + 1 END,
  end_stop = CASE WHEN end_stop = stops AND stops_confirmed < stops THEN stops ELSE stops + 1 END
WHERE workspace_id = @workspace_id AND id = @id AND status <> 'removed'
RETURNING *;

-- name: ConnectionsEnding :exec
-- What kelso keeps with these connections is to be ended, also what is recorded later: they have been stopped for good. 0:
-- by a stop that isn't the ending's own, so that nothing holds it back from the broker (KeptHoldsStop).
UPDATE connections SET end_stop = 0
WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]) AND end_stop IS NULL;

-- name: ConnectionEndsAtOnce :exec
-- Nothing holds the end of a connection back any more: who ended it doesn't wait for what is kept with it.
UPDATE connections SET end_stop = 0 WHERE workspace_id = @workspace_id AND id = @id AND end_stop IS NOT NULL;

-- name: ManagedConnections :many
-- The connections of a managed workspace's users as its app sees them, removed ones included: never one without an account.
SELECT sqlc.embed(c), u.external_id::text AS external_id, (u.status IN ('left', 'deleted'))::bool AS user_removed
FROM connections c JOIN users u ON u.workspace_id = c.workspace_id AND u.id = c.owner_user_id
WHERE c.workspace_id = @workspace_id AND c.scope = 'personal' AND c.status <> 'pending' AND c.account_id IS NOT NULL AND u.external_id IS NOT NULL
  AND (@external_id::text = '' OR u.external_id = @external_id) AND (@id::text = '' OR c.id = @id)
  AND c.id > @after::text
ORDER BY c.id LIMIT @lim;

-- name: ConnectionsOwnedBy :many
-- A user's personal connections, removed ones included.
SELECT * FROM connections WHERE workspace_id = @workspace_id AND scope = 'personal' AND owner_user_id = @user_id::text ORDER BY id;

-- name: ConnectionKeeps :many
-- The connection if something may still be kept with it (zero or one row). Locked, so that a removal comes before the
-- check or after what the caller records.
SELECT id FROM connections WHERE workspace_id = @workspace_id AND id = @id AND status = 'active' AND end_stop IS NULL
FOR SHARE;

-- name: ConnectionsOwed :many
-- The connections whose brokers are still to be told of the gateway's last stop, one by @before at the latest (whoever made
-- a newer one is telling the broker): disabled or removed, not confirmed, not deleted at the broker, and not held back
-- (KeptHoldsStop). In pages by id
-- (@after), and only of @brokers, those that can be told: however many wait for another broker, they hide none of these.
SELECT c.id, b.id AS broker_id FROM connections c
JOIN brokers b ON b.workspace_id = c.workspace_id AND b.id = c.broker_id AND b.status <> 'revoked'
WHERE c.workspace_id = @workspace_id AND c.status IN ('disabled', 'removed') AND c.stops_confirmed < c.stops
  AND NOT kelso_deleted_at_broker(c.absent_run, c.absent_revision, c.record_run, c.record_revision)
  AND c.updated_at <= @before AND b.id = ANY(@brokers::text[]) AND c.id > @after::text
  AND NOT (c.end_stop IS NOT NULL AND c.end_stop = c.stops AND c.stops_confirmed = c.stops - 1
           AND (EXISTS (SELECT 1 FROM kept_items k
                        WHERE k.workspace_id = c.workspace_id AND k.connection_id = c.id AND k.left_code IS NULL)
                OR kelso_browsers_left(c.workspace_id, c.id, now())))
ORDER BY c.id LIMIT @lim;

-- name: ConnectionGoesOn :many
-- A connection that hasn't ended for good. A disabled or pending one hasn't.
SELECT id FROM connections WHERE workspace_id = @workspace_id AND id = @id AND status <> 'removed' AND end_stop IS NULL;

-- name: ConnectionStopConfirmed :execrows
-- The broker made the gateway's disabling stop, read before it was proposed: from here on an enabling on its host counts,
-- unless the gateway has disabled the connection again since. No row when that was confirmed before, or by a run of the
-- broker before the one the gateway knows: the store may have been restored since. run and revision are the outcome's place.
UPDATE connections SET stops_confirmed = least(@stop::bigint, stops), confirmed_stop = least(@stop::bigint, stops),
                       confirmed_run = @run::bigint, confirmed_revision = @revision::bigint
WHERE workspace_id = @workspace_id AND id = @id AND broker_id = @broker_id::text AND stops_confirmed < least(@stop::bigint, stops)
  AND (@run::bigint = 0 OR @run::bigint >= record_run);

-- name: ConnectionsStopLost :many
-- The connections whose last stop a broker confirmed in an earlier run than @run, at a later place than the one its store
-- started that run from: the store was restored from before the stop. One that is active here was enabled since.
SELECT id FROM connections
WHERE workspace_id = @workspace_id AND broker_id = @broker_id::text AND status IN ('disabled', 'removed')
  AND stops_confirmed = stops AND confirmed_stop = stops AND confirmed_run > 0 AND confirmed_run < @run::bigint
  AND confirmed_revision > @started::bigint;

-- name: ConnectionsStopAgain :execrows
-- Stops those of ConnectionsStopLost again, which the caller has locked. By a new number: a late confirmation of the old
-- stop doesn't count, and nothing kept holds it back (KeptHoldsStop), since that was ended before the old one was confirmed.
UPDATE connections SET stops = stops + 1, updated_at = @now
WHERE workspace_id = @workspace_id AND broker_id = @broker_id::text AND status IN ('disabled', 'removed')
  AND stops_confirmed = stops AND confirmed_stop = stops AND confirmed_run > 0 AND confirmed_run < @run::bigint
  AND confirmed_revision > @started::bigint;

-- name: ConnectionDeletedAtBroker :exec
-- The connection's broker has no such connection, as of that place in its order. That confirms no stop: a restored store or
-- a creation still on its way can bring the record, and the broker is then owed the stop as before.
UPDATE connections SET absent_run = @run::bigint, absent_revision = @revision::bigint, record_run = @run::bigint,
                       record_revision = @revision::bigint, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND broker_id = @broker_id::text;

-- name: ConnectionStopNoted :exec
UPDATE connections SET stops_noted = stops WHERE workspace_id = @workspace_id AND id = @id;

-- name: ConnectionSetConnectorVersion :exec
-- A refresh (admin.RefreshConnection) moved the connection to its connector's current version's fence and slots.
UPDATE connections SET connector_version = @connector_version, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id;

-- name: ConnectionHasForeignMembers :one
-- Whether a connection has a member other than owner (any role member counts): such a connection can't be made
-- personal for owner (the trigger function kelso_connection_scope_fixed refuses it).
SELECT EXISTS (SELECT 1 FROM connection_members
  WHERE workspace_id = @workspace_id AND connection_id = @connection_id
    AND (role_id IS NOT NULL OR principal_id IS DISTINCT FROM @owner::text))::bool;

-- name: ConnectionAdopt :execrows
-- An applied_locally connection becomes active under the label, scope and owner the admin chose.
UPDATE connections SET status = 'active', label = @label, scope = @scope, owner_user_id = sqlc.narg(owner_user_id),
                       adopted_by = @adopted_by::text, adopted_at = @now::timestamptz, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending';

-- name: ConnectionReported :exec
-- A record a broker reported in a change outcome, or one it applied: who holds it, the record and its digest, its
-- config when given (a setting the local operator changed reaches op code), its connector's major when given (an upgrade
-- on the broker's host; connector_version stays the old major's, so a refresh sees that the sign-in may ask for more
-- scopes now), the stored ceiling and the pinned account (a changed account drops the stored account label). The connection is bound to its broker's group (03 Broker groups and
-- binding), so the group follows the broker's, which also repairs a creation that raced a move. Only a broker that
-- already held the connection moves it: a broker claiming an unheld (legacy) row takes the broker_id, never the group.
-- run and revision are the record's place in the broker's order; NULL keeps what the connection has.
-- When it is another account than before, nobody knows who set its credential; the first account of a connection tells nothing.
WITH old AS (
  SELECT c.id, c.account_id FROM connections c WHERE c.workspace_id = @workspace_id AND c.id = @id FOR NO KEY UPDATE
), moved AS (
UPDATE connections SET broker_id = @broker_id::text, record = @record::bytea, record_digest = @record_digest::bytea,
                       record_run = COALESCE(sqlc.narg(run)::bigint,
                         CASE WHEN connections.broker_id = @broker_id::text THEN connections.record_run ELSE 0 END),
                       record_revision = COALESCE(sqlc.narg(revision)::bigint,
                         CASE WHEN connections.broker_id = @broker_id::text THEN connections.record_revision ELSE 0 END),
                       config = COALESCE(sqlc.narg(config)::jsonb, connections.config),
                       connector_major = COALESCE(sqlc.narg(connector_major)::int, connections.connector_major),
                       stored_ceiling = sqlc.narg(stored_ceiling),
                       account_id = CASE WHEN NOT (connections.status = 'removed' AND connections.label = connections.id)
                         THEN sqlc.narg(account_id)::text ELSE NULL::text END, updated_at = @now,
                       -- A label describes the account it came with: another account drops it until its own arrives. So does the same id
                       -- at another server (moved), where it can be another person's.
                       account_label = CASE WHEN connections.account_id IS NOT DISTINCT FROM sqlc.narg(account_id) AND NOT @moved::boolean
                         THEN connections.account_label END,
                       account_kind = CASE WHEN connections.account_id IS NOT DISTINCT FROM sqlc.narg(account_id) AND NOT @moved::boolean
                         THEN connections.account_kind END,
                       account_context = CASE WHEN connections.account_id IS NOT DISTINCT FROM sqlc.narg(account_id) AND NOT @moved::boolean
                         THEN connections.account_context END,
                       account_acts_as = CASE WHEN connections.status = 'removed' AND connections.label = connections.id THEN NULL
                         WHEN sqlc.narg(account_acts_as)::text IS NOT NULL THEN sqlc.narg(account_acts_as)::text
                         WHEN connections.account_id IS NOT DISTINCT FROM sqlc.narg(account_id) AND NOT @moved::boolean THEN connections.account_acts_as END,
                       account_admin = CASE WHEN connections.account_id IS NOT DISTINCT FROM sqlc.narg(account_id) AND NOT @moved::boolean
                         THEN connections.account_admin ELSE false END,
                       broker_group_id = CASE WHEN connections.broker_id = @broker_id::text
                         THEN COALESCE((SELECT b.group_id FROM brokers b WHERE b.workspace_id = @workspace_id AND b.id = @broker_id::text), connections.broker_group_id)
                         ELSE connections.broker_group_id END
FROM old WHERE connections.workspace_id = @workspace_id AND connections.id = old.id
RETURNING (old.account_id IS NOT NULL AND old.account_id IS DISTINCT FROM connections.account_id)::bool AS another
)
UPDATE connection_activity SET credential_set_by = NULL
WHERE connection_activity.workspace_id = @workspace_id AND connection_activity.connection_id = @id
  AND connection_activity.credential_set_by IS NOT NULL AND (SELECT m.another FROM moved m);

-- name: ConnectionSetAccountLabel :exec
-- The display label of the account a broker-local credential change pinned, from the broker's change outcome
-- (cleaned by the caller): stored only while the connection still holds that account, so a label never describes
-- another account. Display only: never matched or authorized on. The probe's kind and context come with it: a label,
-- kind or context the outcome doesn't carry keeps the stored one. A report never turns a person into a bot (a bot skips
-- "Send as you"): the same account changing kind should never happen, so the stricter kind stays until an admin's
-- credential action (Check now: ConnectionSetAccount) records the new one. The admin mark is the probe's answer as it
-- is now (a warning only). The id the service's answers use belongs to the credential, so only one of the stored
-- credential or a newer one replaces it (as ConnectionSetScopes).
UPDATE connections SET account_label = coalesce(sqlc.narg(account_label), account_label),
                       account_kind = CASE WHEN account_kind = 'person' THEN 'person'
                         ELSE coalesce(sqlc.narg(account_kind), account_kind) END,
                       account_context = coalesce(sqlc.narg(account_context), account_context),
                       account_acts_as = CASE WHEN sqlc.narg(account_acts_as)::text IS NOT NULL AND (acts_as_run, acts_as_revision) <= (@run::bigint, @revision::bigint)
                         THEN sqlc.narg(account_acts_as)::text ELSE account_acts_as END,
                       acts_as_run = CASE WHEN sqlc.narg(account_acts_as)::text IS NOT NULL AND (acts_as_run, acts_as_revision) <= (@run::bigint, @revision::bigint)
                         THEN @run::bigint ELSE acts_as_run END,
                       acts_as_revision = CASE WHEN sqlc.narg(account_acts_as)::text IS NOT NULL AND (acts_as_run, acts_as_revision) <= (@run::bigint, @revision::bigint)
                         THEN @revision::bigint ELSE acts_as_revision END,
                       account_admin = @account_admin::boolean, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND NOT (status = 'removed' AND label = id) AND account_id = @account_id::text;

-- name: ConnectionSetAccount :execrows
-- The account a credential action pinned (put, rotate, oauth.complete, check), as the broker returned it, until its
-- next report carries the record. A label the broker didn't return keeps the stored one. The broker probed the
-- account to get it, so the connection's health is ok as of now.
-- A kind or context the broker didn't return keeps the stored one only for the same account: a kind describes the
-- account it came with, and a stale bot kind would skip the person's stricter defaults. The id the service's answers use
-- is replaced as in ConnectionSetAccountLabel.
-- The answer can be overtaken by a report of a changed record, whose server the account need not belong to: it is stored
-- only while the record is the one the action was sent for (seen_digest), or names this account by now. And the stored
-- record, which the server shown is read from, must be the one the broker reported last: of a change made while the broker
-- was stopped the gateway first gets the digest alone.
-- As in ConnectionReported, another account than before forgets who set the credential; a sign-in names its person after this.
WITH old AS (
  SELECT c.id AS connection, c.account_id AS was FROM connections c
  WHERE c.workspace_id = @workspace_id AND c.id = @id AND NOT (c.status = 'removed' AND c.label = c.id) AND sha256(c.record) = c.record_digest
    AND (c.record_digest = sqlc.narg(seen_digest)::bytea OR c.account_id = @account_id::text)
  FOR NO KEY UPDATE
), forgotten AS (
  UPDATE connection_activity SET credential_set_by = NULL FROM old
  WHERE connection_activity.workspace_id = @workspace_id AND connection_activity.connection_id = old.connection
    AND connection_activity.credential_set_by IS NOT NULL AND old.was <> @account_id::text
)
UPDATE connections SET account_label = coalesce(sqlc.narg(account_label), account_label),
                       account_kind = CASE WHEN account_id IS NOT DISTINCT FROM @account_id::text
                         THEN coalesce(sqlc.narg(account_kind), account_kind) ELSE sqlc.narg(account_kind) END,
                       account_context = CASE WHEN account_id IS NOT DISTINCT FROM @account_id::text
                         THEN coalesce(sqlc.narg(account_context), account_context) ELSE sqlc.narg(account_context) END,
                       account_acts_as = CASE WHEN sqlc.narg(account_acts_as)::text IS NOT NULL AND (acts_as_run, acts_as_revision) <= (@run::bigint, @revision::bigint)
                         THEN sqlc.narg(account_acts_as)::text
                         WHEN account_id IS NOT DISTINCT FROM @account_id::text THEN account_acts_as END,
                       acts_as_run = CASE WHEN sqlc.narg(account_acts_as)::text IS NOT NULL AND (acts_as_run, acts_as_revision) <= (@run::bigint, @revision::bigint)
                         THEN @run::bigint ELSE acts_as_run END,
                       acts_as_revision = CASE WHEN sqlc.narg(account_acts_as)::text IS NOT NULL AND (acts_as_run, acts_as_revision) <= (@run::bigint, @revision::bigint)
                         THEN @revision::bigint ELSE acts_as_revision END,
                       account_admin = @account_admin::boolean,
                       account_id = @account_id::text,
                       health = 'ok', health_checked_at = @now::timestamptz, health_code = '', updated_at = @now
FROM old WHERE connections.workspace_id = @workspace_id AND connections.id = old.connection;

-- name: ConnectionSetScopes :exec
-- The scopes of the default slot's credential, as the broker returned them: NULL when they aren't known (a pasted
-- token), empty when the service granted none. An answer can be stored after the report of a newer credential: only
-- a later run of the broker, or a higher revision in the same one, replaces the stored scopes. Run 0 or revision 0 can't
-- be ordered and changes nothing.
UPDATE connections SET credential_scopes = sqlc.narg(scopes)::text[],
                       scopes_run = @run::bigint, scopes_revision = @revision::bigint,
                       updated_at = CASE WHEN credential_scopes IS NOT DISTINCT FROM sqlc.narg(scopes)::text[]
                         THEN updated_at ELSE @now::timestamptz END
WHERE workspace_id = @workspace_id AND id = @id AND NOT (status = 'removed' AND label = id)
  AND @run::bigint > 0 AND @revision::bigint > 0
  AND (scopes_run, scopes_revision) < (@run::bigint, @revision::bigint);

-- name: ConnectionReportScopes :exec
-- The same from a state report, which the broker sends after a renewal or a change on its host too: only for its own
-- connections.
UPDATE connections SET credential_scopes = sqlc.narg(scopes)::text[],
                       scopes_run = @run::bigint, scopes_revision = @revision::bigint,
                       updated_at = CASE WHEN credential_scopes IS NOT DISTINCT FROM sqlc.narg(scopes)::text[]
                         THEN updated_at ELSE @now::timestamptz END
WHERE workspace_id = @workspace_id AND id = @id AND NOT (status = 'removed' AND label = id) AND broker_id = @broker_id::text
  AND @run::bigint > 0 AND @revision::bigint > 0
  AND (scopes_run, scopes_revision) < (@run::bigint, @revision::bigint);

-- name: ConnectionSetSteady :exec
-- Whether an account id is the account's own, in the broker's word, with the id it speaks of. It can depend on the
-- credential, so one of an older credential than the scopes' changes nothing.
UPDATE connections SET account_id_steady = sqlc.narg(steady)::boolean, steady_account_id = @account_id::text
WHERE workspace_id = @workspace_id AND id = @id AND NOT (status = 'removed' AND label = id)
  AND @run::bigint > 0 AND @revision::bigint > 0
  AND (scopes_run, scopes_revision) <= (@run::bigint, @revision::bigint);

-- name: ConnectionSetAppClient :exec
-- The OAuth app client id a credential put for slot app stored, as the broker returned it (not secret).
UPDATE connections SET app_client_id = @app_client_id::text, updated_at = @now WHERE workspace_id = @workspace_id AND id = @id AND NOT (status = 'removed' AND label = id);

-- name: ConnectionSetHealth :exec
-- The outcome of a probe that did not return an account: failing (the broker's refusal code) or offline (the
-- broker could not be reached). seen is health_checked_at from before the probe: an outcome that was stored since is of a newer
-- credential or probe, and stays.
UPDATE connections SET health = @health, health_checked_at = @now::timestamptz, health_code = @code::text, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND health_checked_at IS NOT DISTINCT FROM sqlc.narg(seen)::timestamptz;

-- name: ConnectionsOfBroker :many
SELECT * FROM connections WHERE workspace_id = @workspace_id AND broker_id = @broker_id::text AND status <> 'removed' ORDER BY id;

-- name: ConnectionLabelRetired :many
-- The connection that held a label before a rename (zero or one row).
SELECT * FROM connections WHERE workspace_id = @workspace_id AND @label::text = ANY(former_labels) LIMIT 1;

-- name: ConnectionRename :execrows
-- A connection's new label; the old one is kept in former_labels, reserved to it (a label it takes back leaves the
-- list).
UPDATE connections SET label = @label::text,
                       former_labels = array_append(array_remove(former_labels, @label::text), @old_label::text), updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND label = @old_label::text;

-- name: ConnectionAccountHolders :many
-- The connections of a broker and connector that hold an account, removed ones too: what an account_pinned_elsewhere
-- refusal names (a connection removed while the broker was offline may still hold its account there).
SELECT * FROM connections WHERE workspace_id = @workspace_id AND broker_id = @broker_id::text AND connector = @connector
  AND account_id IS NOT NULL ORDER BY label, id LIMIT 100;

-- name: ConnectionRecordDigest :exec
-- A StateReport's digest of a record the broker holds (no record body); the group follows the broker's when that
-- broker already held the connection (as ConnectionReported).
UPDATE connections SET broker_id = @broker_id::text, record_digest = @record_digest::bytea, updated_at = @now,
                       record_run = @run::bigint, record_revision = @revision::bigint,
                       broker_group_id = CASE WHEN connections.broker_id = @broker_id::text
                         THEN COALESCE((SELECT b.group_id FROM brokers b WHERE b.workspace_id = @workspace_id AND b.id = @broker_id::text), connections.broker_group_id)
                         ELSE connections.broker_group_id END
WHERE connections.workspace_id = @workspace_id AND connections.id = @id;

-- name: ConnectionAbandon :exec
-- A creation the broker refused: the pending row never became a connection (no policy entry, never callable), so
-- its label is free again.
UPDATE connections SET status = 'removed', label = id, updated_at = @now
WHERE workspace_id = @workspace_id AND id = @id AND status = 'pending';

-- name: ConnectionMoveWithBroker :many
-- A moved broker's connections go with it (brokers move): every connection it holds is bound to its new group. An UPDATE
-- alone would lock them in the order it finds them, so they are locked by id first (ConnectionLockAll).
WITH held AS MATERIALIZED (
  SELECT c.id FROM connections c
  WHERE c.workspace_id = @workspace_id AND c.broker_id = @broker_id::text AND c.status <> 'removed'
  ORDER BY c.id FOR UPDATE)
UPDATE connections SET broker_group_id = @broker_group_id, updated_at = @now::timestamptz
FROM held WHERE connections.workspace_id = @workspace_id AND connections.id = held.id
RETURNING connections.id;

-- name: ConnectionsAtBroker :one
-- Removed ones too, whose access at the service nobody ended; pending and abandoned proposals never became accounts.
SELECT count(*) FROM connections WHERE workspace_id = @workspace_id AND broker_id = @broker_id::text AND status <> 'pending' AND NOT (status = 'removed' AND label = id);

-- name: ConnectionAbandonedPolicies :many
-- Only never-published proposals carry this marker. Policy reconciliation holds the policy lock first;
-- then holds their owners and locks the rows by id before reading them again.
SELECT id, owner_user_id FROM connections
WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[])
  AND status = 'removed' AND label = id AND account_id IS NULL
ORDER BY id;

-- name: ConnectionAbandonedPolicyExists :one
-- Whether the active policy still has an entry of such a proposal: a plain read, without any lock. From the document's
-- entries to their rows: the rows of proposals given up long ago stay, and every round asks.
SELECT EXISTS (
  SELECT 1 FROM policy_active a
  JOIN policy_versions v ON v.workspace_id = a.workspace_id AND v.id = a.version_id
  CROSS JOIN LATERAL jsonb_object_keys(CASE WHEN jsonb_typeof(v.document->'connections') = 'object' THEN v.document->'connections' END) AS k(id)
  JOIN connections c ON c.workspace_id = a.workspace_id AND c.id = k.id
  WHERE a.workspace_id = @workspace_id AND c.status = 'removed' AND c.label = c.id AND c.account_id IS NULL)::boolean;
