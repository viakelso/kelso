-- name: NextDue :many
-- The earliest value of each column of @columns ("table.column") in the workspace, over the rows a background job still has
-- something to do for: when that job is due next (16 Background work). Columns not named cost nothing. The job adds what
-- its rule adds, such as how long a tombstone stays. Every column with a time is either here or listed in due_test.go
-- with the reason why it isn't.
SELECT t.name::text AS name, t.at::timestamptz AS at FROM (
  SELECT 'service_question_calls.drop_at' AS name, min(x.drop_at) AS at FROM service_question_calls x
    WHERE 'service_question_calls.drop_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND NOT (x.status = 'executing' AND kelso_lease_live(x.executor))
  UNION ALL
  SELECT 'approvals.expires_at' AS name, min(x.expires_at) AS at FROM approvals x
    WHERE 'approvals.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.status IN ('pending', 'approved')
  UNION ALL
  SELECT 'confirm_challenges.expires_at' AS name, min(x.expires_at) AS at FROM confirm_challenges x
    WHERE 'confirm_challenges.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.purpose = 'approval'
  UNION ALL
  SELECT 'event_queue.expires_at' AS name, min(x.expires_at) AS at FROM event_queue x
    WHERE 'event_queue.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND NOT (x.type = 'subscription.gap' AND x.deliveries = 0)
  UNION ALL
  SELECT 'event_dead_letters.expires_at' AS name, min(x.expires_at) AS at FROM event_dead_letters x
    WHERE 'event_dead_letters.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'idempotency_keys.expires_at' AS name, min(x.expires_at) AS at FROM idempotency_keys x
    WHERE 'idempotency_keys.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'idempotency_keys.created_at' AS name, min(x.created_at) AS at FROM idempotency_keys x
    WHERE 'idempotency_keys.created_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.expires_at IS NULL AND x.response_status IS NULL
  UNION ALL
  SELECT 'withheld_items.expires_at' AS name, min(x.expires_at) AS at FROM withheld_items x
    WHERE 'withheld_items.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.shredded_at IS NULL
  UNION ALL
  SELECT 'withheld_items.shredded_at' AS name, min(x.shredded_at) AS at FROM withheld_items x
    WHERE 'withheld_items.shredded_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'content_session_events.expires_at' AS name, min(x.expires_at) AS at FROM content_session_events x
    WHERE 'content_session_events.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'file_handles.expires_at' AS name, min(x.expires_at) AS at FROM file_handles x
    WHERE 'file_handles.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'file_stages.expires_at' AS name, min(x.expires_at) AS at FROM file_stages x
    WHERE 'file_stages.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  -- Of the family alone, and of the access with all that was exchanged from it.
  SELECT 'token_families.end' AS name, min(e.at) AS at FROM token_families x
    JOIN workspaces w ON w.workspace_id = x.workspace_id,
      LATERAL (VALUES (kelso_family_end(x, w)), (kelso_family_end(x, w, true))) AS e(at)
    WHERE 'token_families.end' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.revoked_at IS NULL AND e.at > @now::timestamptz AND e.at < 'infinity'
  UNION ALL
  SELECT 'oauth_flows.expires_at' AS name, min(x.expires_at) AS at FROM oauth_flows x
    WHERE 'oauth_flows.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'sign_ins_under_way.begun_at' AS name, min(x.begun_at) AS at FROM sign_ins_under_way x
    WHERE 'sign_ins_under_way.begun_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'kept_items.next_try' AS name, min(x.next_try) AS at FROM kept_items x
    WHERE 'kept_items.next_try' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'connections.updated_at' AS name, min(x.updated_at) AS at FROM connections x -- as ConnectionsOwed
    JOIN brokers b ON b.workspace_id = x.workspace_id AND b.id = x.broker_id AND b.status <> 'revoked'
    WHERE 'connections.updated_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.status IN ('disabled', 'removed') AND x.stops_confirmed < x.stops
      AND NOT kelso_deleted_at_broker(x.absent_run, x.absent_revision, x.record_run, x.record_revision)
      AND NOT (x.end_stop IS NOT NULL AND x.end_stop = x.stops AND x.stops_confirmed = x.stops - 1
               AND (EXISTS (SELECT 1 FROM kept_items k
                            WHERE k.workspace_id = x.workspace_id AND k.connection_id = x.id AND k.left_code IS NULL)
                    OR kelso_browsers_left(x.workspace_id, x.id, now())))
  UNION ALL
  SELECT 'browser_runs.over_at' AS name, min(x.over_at) AS at FROM browser_runs x -- then kelso_browsers_left lets go of its connection
    WHERE 'browser_runs.over_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.state = 'freed' AND x.freed_by IS NOT NULL AND x.over_at > now()
  UNION ALL
  -- Once a session is ending its lease has nothing more to end at a provider. On a worker the job takes the lease away.
  SELECT 'browser_profiles.lease_end' AS name, min(x.lease_end) AS at FROM browser_profiles x
    WHERE 'browser_profiles.lease_end' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND (x.provider IS NULL OR NOT EXISTS (SELECT 1 FROM browser_sessions s
             WHERE s.workspace_id = x.workspace_id AND s.id = x.session_id AND s.state = 'ending'))
  UNION ALL
  SELECT 'browser_person_sessions.ends_at' AS name, min(x.ends_at) AS at FROM browser_person_sessions x
    JOIN browser_sessions s ON s.workspace_id = x.workspace_id AND s.id = x.session_id
    WHERE 'browser_person_sessions.ends_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND s.state NOT IN ('ending', 'ended')
  UNION ALL
  SELECT 'browser_sessions.queued_at' AS name, min(x.queued_at) AS at FROM browser_sessions x
    WHERE 'browser_sessions.queued_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.state = 'waiting' AND x.turn_at IS NULL
  UNION ALL
  SELECT 'connection_activity.rate_limited_until' AS name, min(x.rate_limited_until) AS at FROM connection_activity x
    WHERE 'connection_activity.rate_limited_until' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.rate_limited_until > @now::timestamptz
  UNION ALL
  SELECT 'workspace_keys.retire_after' AS name, min(x.retire_after) AS at FROM workspace_keys x
    WHERE 'workspace_keys.retire_after' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.status = 'retiring'
  UNION ALL
  SELECT 'key_rewrap_jobs.retire_after' AS name, min(x.retire_after) AS at FROM key_rewrap_jobs x
    WHERE 'key_rewrap_jobs.retire_after' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.state = 'rewrapped'
  UNION ALL
  SELECT 'read_taints.expires_at' AS name, min(x.expires_at) AS at FROM read_taints x
    WHERE 'read_taints.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'write_marks.expires_at' AS name, min(x.expires_at) AS at FROM write_marks x
    WHERE 'write_marks.expires_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'watch_batches.accepted_at' AS name, min(x.accepted_at) AS at FROM watch_batches x
    WHERE 'watch_batches.accepted_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
  UNION ALL
  SELECT 'sources.exp' AS name, min(x.exp) AS at FROM sources x
    WHERE 'sources.exp' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.status <> 'removed' AND x.sync = 'none' AND x.broker_id IS NOT NULL
  UNION ALL
  SELECT 'sources.updated_at' AS name, min(x.updated_at) AS at FROM sources x
    WHERE 'sources.updated_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.sync <> 'none'
  UNION ALL
  SELECT 'sources.failing_since' AS name, min(x.failing_since) AS at FROM sources x
    WHERE 'sources.failing_since' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.status = 'failing' AND EXISTS (SELECT 1 FROM watches w WHERE w.workspace_id = x.workspace_id
        AND w.source_id = x.id AND w.status = 'active')
  UNION ALL
  SELECT 'notify_settings.reminder_due' AS name, min(x.reminder_due) AS at FROM notify_settings x
    WHERE 'notify_settings.reminder_due' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.enabled AND NOT x.failing
  UNION ALL
  SELECT 'notify_settings.retry_at' AS name, min(x.retry_at) AS at FROM notify_settings x
    WHERE 'notify_settings.retry_at' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.enabled AND NOT x.failing
  UNION ALL
  SELECT 'notify_settings.lease_until' AS name, min(x.lease_until) AS at FROM notify_settings x
    WHERE 'notify_settings.lease_until' = ANY (@columns::text[]) AND x.workspace_id = @workspace_id
      AND x.enabled AND NOT x.failing
) t WHERE t.at IS NOT NULL;
