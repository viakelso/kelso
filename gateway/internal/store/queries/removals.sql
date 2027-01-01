-- What the beginning of a workspace's deletion ends on the workspace side (11 Deletion and crypto-shredding). Each can be
-- repeated.

-- name: FenceHold :exec
-- Holds the workspace's mark as it is until the transaction ends. It comes before FenceClosed and FenceClosedAt.
SELECT pg_advisory_xact_lock_shared(hashtextextended('kelso_fence:' || workspace_id, 0)) FROM workspaces WHERE workspace_id = @workspace_id;

-- name: FenceClosed :one
SELECT EXISTS (SELECT 1 FROM workspace_fences WHERE workspace_id = @workspace_id AND state <> 'open');

-- name: FenceClosedAt :one
SELECT EXISTS (SELECT 1 FROM workspace_fences WHERE workspace_id = @workspace_id AND generation = @generation AND state = 'closed');

-- name: FenceSealedAt :one
SELECT EXISTS (SELECT 1 FROM workspace_fences WHERE workspace_id = @workspace_id AND generation = @generation AND state = 'sealed');

-- name: FenceLogAfter :one
-- Until when this side keeps the audit log, and the time by which that counts.
SELECT log_after, clock_timestamp()::timestamptz AS now FROM workspace_fences WHERE workspace_id = @workspace_id;

-- name: RemovalRevokeFamilies :execrows
UPDATE token_families tf SET revoked_at = @now::timestamptz, revoked_reason = 'workspace_deleted'
WHERE tf.workspace_id = @workspace_id AND tf.id IN (
  SELECT f.id FROM token_families f
  WHERE f.workspace_id = @workspace_id AND f.revoked_at IS NULL
  ORDER BY f.depth, f.id
  FOR NO KEY UPDATE);

-- name: RemovalRevokePATs :execrows
UPDATE pats SET revoked_at = @now::timestamptz WHERE workspace_id = @workspace_id AND revoked_at IS NULL;

-- name: RemovalStopConnections :many
-- Stops every connection for good, as MemberDisableConnection does: its broker is told once what kelso keeps with it is ended.
-- One that was stopped before keeps its stop, which nothing holds back (as ConnectionsEnding). Those in but are left out.
UPDATE connections SET
  status = CASE WHEN status IN ('active', 'pending') THEN 'disabled' ELSE status END,
  stops = CASE WHEN status IN ('active', 'pending') THEN stops + 1 ELSE stops END,
  end_stop = CASE WHEN status IN ('active', 'pending') THEN stops + 1 ELSE coalesce(end_stop, 0) END,
  updated_at = CASE WHEN status IN ('active', 'pending') THEN @now::timestamptz ELSE updated_at END
WHERE workspace_id = @workspace_id AND (status IN ('active', 'pending') OR end_stop IS NULL) AND id <> ALL (@but::text[])
RETURNING id;

-- name: RemovalBrowsers :many
-- The browsers at a provider that run or may still run, by the rule of the seal (0043), oldest first.
SELECT r.id, r.provider_id FROM browser_runs r WHERE r.workspace_id = @workspace_id
  AND kelso_browser_open(r.state, r.freed_by, r.gone_by, r.over_at, clock_timestamp())
ORDER BY r.sent_at, r.id;

-- name: RemovalLeftOutside :one
-- What people have of the workspace on machines of their own, where kelso can have nothing destroyed. brokers: whether one joined that
-- isn't a pool's store (those have an enrolment in place of a join token). browser_host: a host with profiles that nobody said is gone
-- for good, and profiles how many. given_up: profiles whose host is gone. connections: those that a broker had, also removed ones,
-- but not those that never became one.
SELECT EXISTS (SELECT 1 FROM brokers b WHERE b.workspace_id = @workspace_id AND b.status <> 'pending' AND b.join_token_id NOT LIKE 'enr\_%')::boolean AS brokers,
       (SELECT count(*) FROM connections c WHERE c.workspace_id = @workspace_id AND c.broker_id IS NOT NULL
          AND NOT (c.status = 'removed' AND c.label = c.id))::bigint AS connections,
       coalesce(min(h.id) FILTER (WHERE h.status <> 'gone'), '')::text AS browser_host,
       count(h.id) FILTER (WHERE h.status <> 'gone')::bigint AS profiles, count(h.id) FILTER (WHERE h.status = 'gone')::bigint AS given_up
FROM browser_profiles p
JOIN connections o ON o.workspace_id = p.workspace_id AND o.id = p.connection_id
JOIN browser_hosts h ON h.workspace_id = o.workspace_id AND h.id = o.browser_host_id
WHERE p.workspace_id = @workspace_id;
