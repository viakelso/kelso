-- kelso's own writes on watched items, for actor.via (gateway/internal/attribution).

-- name: WriteMarkInsert :exec
INSERT INTO write_marks (workspace_id, connection_id, subject_key, call_id, root_principal_id, client, via_kind, app_id,
                         executed_at, expires_at)
VALUES (@workspace_id, @connection_id, @subject_key, @call_id, @root_principal_id, @client, @via_kind, sqlc.narg(app_id),
        @executed_at, @expires_at)
ON CONFLICT DO NOTHING;

-- name: WriteMarksFor :many
-- The live marks of a connection's items among @keys, of chains rooted at @root, executed in [@from, @to]: newest
-- first, one page of at most @page_size strictly after the (@after_time, @after_call) cursor; pass a time after
-- @to and '' for the first page.
SELECT subject_key, call_id, client, via_kind, app_id, executed_at FROM write_marks
WHERE workspace_id = @workspace_id AND connection_id = @connection_id AND subject_key = ANY(@keys::bytea[])
  AND root_principal_id = @root_principal_id AND executed_at >= @from_time AND executed_at <= @to_time
  AND expires_at > @now AND (executed_at, call_id) < (@after_time::timestamptz, @after_call::text)
ORDER BY executed_at DESC, call_id DESC
LIMIT @page_size;

-- name: WriteMarksSweep :execrows
DELETE FROM write_marks WHERE workspace_id = @workspace_id AND expires_at <= @now;

-- name: ConnectionAccount :many
-- The account the broker pinned for a connection (NULL until reported), its display label (the identity probe's:
-- Mattermost's username, which a mention watch matches), its config (settings a watch's normaliser applies) and the id the
-- service's answers use for it where that is another one (account.acts_as).
SELECT account_id, account_acts_as, account_label, config FROM connections WHERE workspace_id = @workspace_id AND id = @id;
