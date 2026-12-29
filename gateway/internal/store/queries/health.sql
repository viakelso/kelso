-- The readiness checks of /readyz (16 Observability). Reads only.

-- name: AuditSequencerLag :one
-- How long the oldest audit entry of the workspace has waited for the sequencer, in seconds by the database's clock
-- (the clock created_at was taken from), or 0 when none waits. The partial index audit_entries_unsequenced answers
-- it without a scan.
SELECT COALESCE(EXTRACT(EPOCH FROM clock_timestamp() - min(created_at)), 0)::float8 AS lag_seconds
FROM audit_entries
WHERE workspace_id = @workspace_id AND seq IS NULL;
