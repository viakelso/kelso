-- Connection activity (22 Screens: Connections, Health). Every query runs inside store.WithWorkspace and
-- also filters by @workspace_id. Writes run in the transaction that appends the audit entry they summarise.

-- name: ConnectionActivityOK :exec
-- A call completed. last_ok_at moves when it is older than @ok_before (the caller passes now less a minute), so a
-- busy connection doesn't rewrite its row on every call; a call that completes after a failure always moves it (the
-- view compares the two). This runs in every successful call's audit transaction, so a row it doesn't change must
-- not be locked: a conditional UPDATE skips a row that fails its WHERE without locking it, where INSERT ... ON
-- CONFLICT DO UPDATE ... WHERE would lock it even then and serialise the connection's calls until each commits. The
-- INSERT runs only for a connection without a row. (Columns are qualified: unqualified, they'd be ambiguous here.)
WITH moved AS (
  UPDATE connection_activity SET last_ok_at = @now::timestamptz
  WHERE connection_activity.workspace_id = @workspace_id AND connection_activity.connection_id = @connection_id
    AND (connection_activity.last_ok_at IS NULL
         OR connection_activity.last_ok_at < sqlc.arg(ok_before)::timestamptz
         OR connection_activity.last_ok_at < connection_activity.last_error_at)
  RETURNING 1
)
INSERT INTO connection_activity (workspace_id, connection_id, last_ok_at)
SELECT @workspace_id, @connection_id, @now::timestamptz
WHERE NOT EXISTS (SELECT 1 FROM connection_activity
                  WHERE workspace_id = @workspace_id AND connection_id = @connection_id)
ON CONFLICT (workspace_id, connection_id) DO NOTHING;

-- name: ConnectionActivityError :exec
-- A call failed after the decision. A rate_limited answer also sets rate_limited_until (NULL leaves it). Like
-- ConnectionActivityOK, it locks the row only when it changes it: a failure the same as the one last recorded (code,
-- refusal and detail: the view tells issues apart by all three), recorded after @error_before (the caller passes now
-- less a few seconds) with no success since, changes nothing, so a burst of failures writes the row once. A @benign
-- failure (the caller's input, an item that doesn't exist: it raises no issue) only moves a row whose last failure
-- is older than @error_before (the caller passes now less a minute for one), whatever it was and whatever succeeded
-- since: traffic that alternates successes and benign failures rewrites the row about twice a minute, not on every
-- alternation, and a benign failure doesn't replace a recent one that raises an issue.
WITH moved AS (
  UPDATE connection_activity SET
    last_error_at = @now::timestamptz, last_error_code = @code, last_error_detail = @detail,
    last_error_refusal = @refusal, last_error_op = @op, last_error_call = @call,
    rate_limited_until = coalesce(sqlc.narg(rate_limited_until)::timestamptz, connection_activity.rate_limited_until)
  WHERE connection_activity.workspace_id = @workspace_id AND connection_activity.connection_id = @connection_id
    AND (connection_activity.last_error_at IS NULL
         OR connection_activity.last_error_at < sqlc.arg(error_before)::timestamptz
         OR (NOT sqlc.arg(benign)::boolean
             AND (connection_activity.last_error_code <> @code
                  OR connection_activity.last_error_refusal <> @refusal
                  OR connection_activity.last_error_detail <> @detail
                  OR connection_activity.last_ok_at >= connection_activity.last_error_at)))
  RETURNING 1
)
INSERT INTO connection_activity (workspace_id, connection_id, last_error_at, last_error_code, last_error_detail,
                                 last_error_refusal, last_error_op, last_error_call, rate_limited_until)
SELECT @workspace_id, @connection_id, @now::timestamptz, @code, @detail, @refusal, @op, @call,
       sqlc.narg(rate_limited_until)::timestamptz
WHERE NOT EXISTS (SELECT 1 FROM connection_activity
                  WHERE workspace_id = @workspace_id AND connection_id = @connection_id)
ON CONFLICT (workspace_id, connection_id) DO NOTHING;

-- name: ConnectionActivityCredential :exec
-- A credential was set through the gateway (put, rotate, OAuth completion) or checked: how, and its reported expiry.
-- An empty source (a check) keeps the one recorded, and who set it. @set_by is the principal that set it: a user, or a user's device.
-- Anybody else, such as the broker for a sign-in begun on its host, is recorded as nobody known.
INSERT INTO connection_activity (workspace_id, connection_id, credential_source, credential_expires_at, credential_set_by)
VALUES (@workspace_id, @connection_id, @source, sqlc.narg(expires_at)::timestamptz,
  CASE WHEN @source::text = '' THEN NULL WHEN @set_by::text LIKE 'usr\_%' THEN @set_by::text
       ELSE (SELECT d.user_id FROM devices d WHERE d.workspace_id = @workspace_id AND d.id = @set_by::text) END)
ON CONFLICT (workspace_id, connection_id) DO UPDATE SET
  credential_source = CASE WHEN excluded.credential_source = '' THEN connection_activity.credential_source
                           ELSE excluded.credential_source END,
  credential_set_by = CASE WHEN excluded.credential_source = '' THEN connection_activity.credential_set_by
                           ELSE excluded.credential_set_by END,
  credential_expires_at = excluded.credential_expires_at;

-- name: ConnectionActivityList :many
-- Every connection's row, or those of @connection_ids (NULL for all).
SELECT * FROM connection_activity
WHERE workspace_id = @workspace_id AND (sqlc.narg(connection_ids)::text[] IS NULL OR connection_id = ANY(sqlc.narg(connection_ids)::text[]));

-- name: ConnectionWatchSummary :many
-- Per connection (every one, or @connection_ids alone): its sources by state, the latest batch any of them
-- delivered, since when one has failed and why, and its watches, active and paused (paused by policy counted apart:
-- the fix is a rule), and how many connections share its poll budget (0: a budget of its own) with how many of its
-- sources that budget slows (poll_budget_shared). Times are Unix seconds, 0 for none (an aggregate over no value).
SELECT s.connection_id,
       count(*) FILTER (WHERE s.status = 'active')::int                      AS sources_active,
       count(*) FILTER (WHERE s.status = 'degraded')::int                    AS sources_degraded,
       count(*) FILTER (WHERE s.status = 'failing')::int                     AS sources_failing,
       count(*) FILTER (WHERE s.status = 'pending')::int                     AS sources_pending,
       coalesce(extract(epoch FROM max(s.last_batch_at)), 0)::float8          AS last_event_unix,
       coalesce(extract(epoch FROM min(s.failing_since)), 0)::float8          AS failing_since_unix,
       coalesce(max(s.state_reason) FILTER (WHERE s.status IN ('failing', 'degraded')), '')::text AS state_reason,
       count(*) FILTER (WHERE s.status = 'degraded' AND s.state_reason = 'poll_budget_shared')::int AS sources_budget_shared,
       (SELECT count(*) FROM connection_budget_shares b JOIN connection_budget_shares o
                       ON o.workspace_id = b.workspace_id AND o.share = b.share
         WHERE b.workspace_id = s.workspace_id AND b.connection_id = s.connection_id)::int AS budget_shared_connections,
       (SELECT count(*) FROM watches w WHERE w.workspace_id = s.workspace_id AND w.connection_id = s.connection_id
                                         AND w.status = 'active')::int        AS watches_active,
       (SELECT count(*) FROM watches w WHERE w.workspace_id = s.workspace_id AND w.connection_id = s.connection_id
                                         AND w.status = 'paused')::int        AS watches_paused,
       (SELECT count(*) FROM watches w WHERE w.workspace_id = s.workspace_id AND w.connection_id = s.connection_id
                                         AND w.status = 'paused' AND w.paused_reason = 'policy')::int AS watches_paused_policy
FROM sources s
WHERE s.workspace_id = @workspace_id AND s.status <> 'removed'
  AND (sqlc.narg(connection_ids)::text[] IS NULL OR s.connection_id = ANY(sqlc.narg(connection_ids)::text[]))
GROUP BY s.workspace_id, s.connection_id;
