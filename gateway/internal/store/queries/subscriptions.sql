-- Subscriptions and the event queue (gateway/internal/events; docs/design/23-events-and-watches.md, Subscriptions and
-- delivery). Every query runs inside store.WithWorkspace: row-level security limits it to the transaction's workspace,
-- and each query also filters by @workspace_id. Times come from the caller's clock (@now). Lookups that may find
-- nothing are :many (zero or one row), so callers outside store need no driver error types.

-- name: SubLockWorkspace :exec
-- Serialises subscription creation per workspace for the rest of the transaction, so the per-principal and per-workspace
-- limits can't be overshot by a burst.
SELECT pg_advisory_xact_lock(hashtextextended('kelso.subscriptions:' || t.workspace_id, 0))
FROM workspaces t WHERE t.workspace_id = @workspace_id;

-- name: SubCountOwner :one
SELECT count(*)::integer AS n FROM subscriptions
WHERE workspace_id = @workspace_id AND root_principal_id = @root_principal_id AND client = @client;

-- name: SubCountWorkspace :one
SELECT count(*)::integer AS n FROM subscriptions WHERE workspace_id = @workspace_id;

-- name: SubInsert :exec
INSERT INTO subscriptions (workspace_id, id, name, root_principal_id, client, reader_session_id, content, system_types,
                           ttl_s, key_wdek, key_kref, created_at, app)
VALUES (@workspace_id, @id, @name, @root_principal_id, @client, sqlc.narg(reader_session_id), @content, @system_types,
        @ttl_s, @key_wdek, @key_kref, @now, @app);

-- name: SubGet :many
-- One subscription with its counts: watches feeding it, events queued (unacked) and dead letters.
SELECT sqlc.embed(s),
  (SELECT count(*) FROM watches w WHERE w.workspace_id = s.workspace_id AND w.subscription_id = s.id)::integer AS watches,
  (SELECT count(*) FROM event_queue q WHERE q.workspace_id = s.workspace_id AND q.subscription_id = s.id)::integer AS unacked,
  (SELECT count(*) FROM event_dead_letters d
   WHERE d.workspace_id = s.workspace_id AND d.subscription_id = s.id)::integer AS dead_letters
FROM subscriptions s WHERE s.workspace_id = @workspace_id AND s.id = @id;

-- name: SubGetForUpdate :many
-- Locks the subscription row: enqueues, reads, acks and stream changes of one subscription are serialised.
SELECT * FROM subscriptions WHERE workspace_id = @workspace_id AND id = @id FOR UPDATE;

-- name: SubListOwner :many
-- A chain's subscriptions, by id, strictly after @after ('' for the first page).
SELECT sqlc.embed(s),
  (SELECT count(*) FROM watches w WHERE w.workspace_id = s.workspace_id AND w.subscription_id = s.id)::integer AS watches,
  (SELECT count(*) FROM event_queue q WHERE q.workspace_id = s.workspace_id AND q.subscription_id = s.id)::integer AS unacked,
  (SELECT count(*) FROM event_dead_letters d
   WHERE d.workspace_id = s.workspace_id AND d.subscription_id = s.id)::integer AS dead_letters
FROM subscriptions s
WHERE s.workspace_id = @workspace_id AND s.root_principal_id = @root_principal_id AND s.client = @client AND s.id > @after
ORDER BY s.id
LIMIT @lim;

-- name: SubListWorkspace :many
-- Every subscription of the workspace (admins: metadata only), by id, strictly after @after.
SELECT sqlc.embed(s),
  (SELECT count(*) FROM watches w WHERE w.workspace_id = s.workspace_id AND w.subscription_id = s.id)::integer AS watches,
  (SELECT count(*) FROM event_queue q WHERE q.workspace_id = s.workspace_id AND q.subscription_id = s.id)::integer AS unacked,
  (SELECT count(*) FROM event_dead_letters d
   WHERE d.workspace_id = s.workspace_id AND d.subscription_id = s.id)::integer AS dead_letters
FROM subscriptions s
WHERE s.workspace_id = @workspace_id AND s.id > @after
ORDER BY s.id
LIMIT @lim;

-- name: SubUpdate :execrows
-- NULL arguments keep the current value.
UPDATE subscriptions SET
  name         = coalesce(sqlc.narg(name)::text, name),
  system_types = coalesce(sqlc.narg(system_types)::text[], system_types),
  ttl_s        = coalesce(sqlc.narg(ttl_s)::integer, ttl_s)
WHERE workspace_id = @workspace_id AND id = @id;

-- name: SubDelete :execrows
-- Deletes the subscription, its wrapped data key with it, and (by cascade) its queued events and dead letters.
DELETE FROM subscriptions WHERE workspace_id = @workspace_id AND id = @id;

-- name: SubIDsForChain :many
-- The subscriptions of a chain: root and top client, or every client of the root when @client is ''.
SELECT id FROM subscriptions
WHERE workspace_id = @workspace_id AND root_principal_id = @root_principal_id AND (@client::text = '' OR client = @client)
ORDER BY id;

-- name: SubDeleteIDs :execrows
DELETE FROM subscriptions WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]);

-- name: SubBumpStream :one
-- A new SSE stream replaces the open one: its epoch is the new value.
UPDATE subscriptions SET stream_epoch = stream_epoch + 1 WHERE workspace_id = @workspace_id AND id = @id
RETURNING stream_epoch;

-- name: SubStreamEpoch :many
SELECT stream_epoch FROM subscriptions WHERE workspace_id = @workspace_id AND id = @id;

-- name: SubReserve :one
-- Reserves @n positions; returns the first. Run under SubGetForUpdate.
UPDATE subscriptions SET next_position = next_position + @n::bigint
WHERE workspace_id = @workspace_id AND id = @id
RETURNING (next_position - @n::bigint)::bigint AS first;

-- name: SubSetReadBy :exec
UPDATE subscriptions SET read_by = @family::text WHERE workspace_id = @workspace_id AND id = @id;

-- name: SubSetAcked :exec
-- The caller checked @pos <= delivered_through under the row lock.
UPDATE subscriptions SET acked_through = GREATEST(acked_through, @pos::bigint)
WHERE workspace_id = @workspace_id AND id = @id;

-- name: SubsForSystemType :many
-- The subscriptions that added a system event type; the caller filters them by the event's audience.
SELECT id, root_principal_id, client FROM subscriptions
WHERE workspace_id = @workspace_id AND @type::text = ANY(system_types)
ORDER BY id;

-- name: EventExisting :many
-- Which of @ids are already queued on the subscription (the per-event-id dedupe).
SELECT event_id FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND event_id = ANY(@ids::text[]);

-- name: EventInsert :exec
INSERT INTO event_queue (workspace_id, subscription_id, position, event_id, type, source_id, taint, body_enc, body_bytes,
                         created_at, expires_at, visibility_scope)
VALUES (@workspace_id, @subscription_id, @position, @event_id, @type, sqlc.narg(source_id), @taint, @body_enc,
        @body_bytes, @now, @expires_at, sqlc.narg(visibility_scope));

-- name: EventStats :one
-- Events queued on one subscription and their plaintext bytes (the per-subscription caps).
SELECT count(*)::integer AS n, coalesce(sum(body_bytes), 0)::bigint AS bytes FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id;

-- name: EventWorkspaceBytes :one
SELECT coalesce(sum(body_bytes), 0)::bigint AS bytes FROM event_queue WHERE workspace_id = @workspace_id;

-- name: EventLargestBacklog :many
-- The subscription with the most queued bytes (the workspace cap drops its oldest events first), but none of @but.
SELECT subscription_id, sum(body_bytes)::bigint AS bytes FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id <> ALL(coalesce(@but::text[], '{}'))
GROUP BY subscription_id
ORDER BY bytes DESC, subscription_id
LIMIT 1;

-- name: EventDropOldest :many
-- Deletes the subscription's @n oldest events and says what was lost (for the gap event). A gap event no reader has
-- been given comes back with its id and sealed body, so the new gap carries what it reported.
DELETE FROM event_queue e
WHERE e.workspace_id = @workspace_id AND e.subscription_id = @subscription_id AND e.position IN (
  SELECT q.position FROM event_queue q
  WHERE q.workspace_id = @workspace_id AND q.subscription_id = @subscription_id
  ORDER BY q.position LIMIT @n)
RETURNING e.type, e.source_id, e.created_at, e.body_bytes, e.event_id,
  (CASE WHEN e.type = 'subscription.gap' AND e.deliveries = 0 THEN e.body_enc END)::bytea AS gap_body_enc;

-- name: EventPendingGap :one
-- The subscription's newest subscription.gap event that no reader has been given yet (an overflow merges into it).
SELECT position, event_id, body_enc FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND type = 'subscription.gap' AND deliveries = 0
ORDER BY position DESC
LIMIT 1;

-- name: EventPage :many
-- Up to @lim deliverable events after position @after, oldest first, cut where the plaintext bytes before an event
-- reach @max_bytes (so the first event always comes, however large). @system_only skips source events (no delivery
-- policy is wired: they stay queued, and don't hold back the system events behind them). Events scoped to a scope
-- the reader lacks (@scopes) are skipped and stay queued for a reader that holds it, and so are those that the policy holds back.
SELECT e.position, e.event_id, e.type, e.source_id, e.taint, e.body_enc, e.body_bytes, e.deliveries, e.visibility_scope, e.created_at
FROM (
  SELECT q.position, q.event_id, q.type, q.source_id, q.taint, q.body_enc, q.body_bytes, q.deliveries, q.visibility_scope, q.created_at,
         sum(q.body_bytes) OVER (ORDER BY q.position) - q.body_bytes AS bytes_before
  FROM event_queue q
  WHERE q.workspace_id = @workspace_id AND q.subscription_id = @subscription_id AND q.position > @after::bigint
    AND q.expires_at > @now AND NOT q.held AND (NOT @system_only::boolean OR q.source_id IS NULL)
    AND (q.visibility_scope IS NULL OR q.visibility_scope = ANY(@scopes::text[]))
  ORDER BY q.position
  LIMIT @lim
) e
WHERE e.bytes_before < @max_bytes::bigint
ORDER BY e.position;

-- name: EventCountAfter :one
SELECT count(*)::integer AS n FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND position > @after::bigint
  AND expires_at > @now AND NOT held AND (NOT @system_only::boolean OR source_id IS NULL)
  AND (visibility_scope IS NULL OR visibility_scope = ANY(@scopes::text[]));

-- name: EventHandOut :many
-- Counts a delivery of each of @positions (ascending) and returns those that may go out: not one that was acked or dropped
-- since it was read, nor one that other readers got the last of its @max deliveries of. None once a newer stream replaced
-- @epoch (0: no stream). The subscription's row comes first, as everywhere, so two readers don't deadlock.
WITH s AS (
  UPDATE subscriptions SET delivered_through = GREATEST(delivered_through, (@positions::bigint[])[cardinality(@positions::bigint[])])
  WHERE workspace_id = @workspace_id AND id = @subscription_id AND (@epoch::bigint = 0 OR stream_epoch = @epoch::bigint)
  RETURNING id
)
UPDATE event_queue q SET deliveries = q.deliveries + 1
FROM s
WHERE q.workspace_id = @workspace_id AND q.subscription_id = s.id AND q.position = ANY(@positions::bigint[])
  AND q.deliveries < @max::integer
RETURNING q.position;

-- name: EventTakeBack :exec
-- Undoes what EventHandOut counted for @events, by their ids: another reader may have moved them since. The subscription's row
-- comes first here too.
WITH s AS (
  SELECT id FROM subscriptions WHERE workspace_id = @workspace_id AND id = @subscription_id FOR UPDATE
)
UPDATE event_queue q SET deliveries = q.deliveries - 1
FROM s
WHERE q.workspace_id = @workspace_id AND q.subscription_id = s.id AND q.event_id = ANY(@events::text[]);

-- name: EventDeletePositions :exec
DELETE FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND position = ANY(@positions::bigint[]);

-- name: EventHeldSources :many
-- The sources of a subscription's events that are held back.
SELECT source_id::text AS source_id, count(*)::integer AS n, min(created_at)::timestamptz AS first_at, max(created_at)::timestamptz AS last_at
FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND held AND source_id IS NOT NULL
GROUP BY source_id ORDER BY source_id;

-- name: EventHold :exec
UPDATE event_queue SET held = true
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND position = ANY(@positions::bigint[]);

-- name: EventRelease :exec
-- The events of these sources that were held back go to the end of the queue, in their order, from the given position on
-- (SubReserve), where every reader comes to them.
UPDATE event_queue e SET held = false, position = sqlc.arg(first)::bigint + h.n
FROM (
  SELECT q.position AS at, row_number() OVER (ORDER BY q.position) - 1 AS n FROM event_queue q
  WHERE q.workspace_id = @workspace_id AND q.subscription_id = @subscription_id AND q.held AND q.source_id = ANY(@sources::text[])
) h
WHERE e.workspace_id = @workspace_id AND e.subscription_id = @subscription_id AND e.position = h.at;

-- name: EventDropHeld :exec
DELETE FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND held AND source_id = ANY(@sources::text[]);

-- name: EventsToNewSource :exec
-- The waiting events of a watch that goes on with another source, since its old one went while it was paused. Not while
-- another watch of the subscription has the old one.
UPDATE event_queue e SET source_id = @source_id::text
WHERE e.workspace_id = @workspace_id AND e.subscription_id = @subscription_id AND e.source_id = @was::text
  AND NOT EXISTS (SELECT 1 FROM watches w WHERE w.workspace_id = e.workspace_id AND w.subscription_id = e.subscription_id
                  AND w.source_id = @was::text);

-- name: SubWake :exec
-- Wakes whoever waits on a subscription, with the commit, as a new event does.
SELECT pg_notify('kelso_events', workspace_id || ':' || id) FROM subscriptions
WHERE workspace_id = @workspace_id AND id = @id;

-- name: EventAck :execrows
-- Cumulative ack: every event up to @pos goes, except those scoped to a scope the acking reader lacks (@scopes):
-- they stay queued for a reader that holds it. So does one that is held back, unless a reader had it before.
DELETE FROM event_queue
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND position <= @pos::bigint
  AND (NOT held OR deliveries > 0)
  AND (visibility_scope IS NULL OR visibility_scope = ANY(@scopes::text[]));

-- name: EventExpiredSubs :many
-- Subscriptions with events whose time is up (the sweeper then expires each under its row lock). A gap event no
-- reader has been given doesn't expire on its own (it is carried into the next gap when other events expire), so it
-- doesn't name its subscription here. From an id on, so that those that can't be expired aren't read again and again.
SELECT DISTINCT subscription_id FROM event_queue
WHERE workspace_id = @workspace_id AND expires_at <= @now AND NOT (type = 'subscription.gap' AND deliveries = 0)
  AND subscription_id > @after
ORDER BY subscription_id
LIMIT @lim;

-- name: EventExpireSub :many
-- Deletes a subscription's expired events and says what was lost (subscription.gap). Run under SubGetForUpdate. A gap
-- event no reader has been given expires only with other events (then it comes back with its id and sealed body, as
-- in EventDropOldest, and is carried into the new gap): alone it stays, so an unread subscription's gap doesn't renew
-- itself (a new gap and an audit entry) every TTL.
DELETE FROM event_queue e
WHERE e.workspace_id = @workspace_id AND e.subscription_id = @subscription_id AND e.expires_at <= @now
  AND (NOT (e.type = 'subscription.gap' AND e.deliveries = 0) OR EXISTS (
    SELECT 1 FROM event_queue o
    WHERE o.workspace_id = e.workspace_id AND o.subscription_id = e.subscription_id AND o.expires_at <= @now
      AND NOT (o.type = 'subscription.gap' AND o.deliveries = 0)))
RETURNING e.type, e.source_id, e.created_at, e.event_id,
  (CASE WHEN e.type = 'subscription.gap' AND e.deliveries = 0 THEN e.body_enc END)::bytea AS gap_body_enc;

-- name: DeadLetterInsert :exec
INSERT INTO event_dead_letters (workspace_id, subscription_id, event_id, type, source_id, deliveries, dead_at, expires_at)
VALUES (@workspace_id, @subscription_id, @event_id, @type, sqlc.narg(source_id), @deliveries, @now, @expires_at)
ON CONFLICT (workspace_id, subscription_id, event_id) DO NOTHING;

-- name: DeadLetterList :many
SELECT * FROM event_dead_letters
WHERE workspace_id = @workspace_id AND subscription_id = @subscription_id AND event_id > @after AND expires_at > @now
ORDER BY event_id
LIMIT @lim;

-- name: DeadLetterExpire :execrows
DELETE FROM event_dead_letters WHERE workspace_id = @workspace_id AND expires_at <= @now;

-- name: SourceKinds :many
-- The kinds of sources, for the gap event's description.
SELECT id, kind FROM sources WHERE workspace_id = @workspace_id AND id = ANY(@ids::text[]);

-- name: SubOwnersTop :many
-- The 20 principals (chain root and client) holding the most subscriptions: the admin's highlight of those near the
-- subscriptions_per_principal setting. root, when not empty, keeps that chain root's alone: a caller who isn't a workspace
-- admin sees only their own.
SELECT root_principal_id, client, count(*)::int AS subscriptions FROM subscriptions WHERE workspace_id = @workspace_id
    AND (@root::text = '' OR root_principal_id = @root)
GROUP BY root_principal_id, client
ORDER BY subscriptions DESC, root_principal_id, client LIMIT 20;

-- name: SubRootsOfEndedWorkspaceAgents :many
-- Revocation is the durable cleanup work: a failed deletion leaves the subscriptions here for the next sweep. The agent row
-- stays after its end, so this also covers a process stopping immediately after revocation commits.
SELECT DISTINCT s.root_principal_id FROM subscriptions s JOIN agents a
  ON a.workspace_id = s.workspace_id AND a.id = s.root_principal_id
WHERE s.workspace_id = @workspace_id AND a.owner_user_id IS NULL AND a.parent_id = s.workspace_id AND a.status = 'revoked'
  AND s.root_principal_id > @after
ORDER BY s.root_principal_id LIMIT @lim;
