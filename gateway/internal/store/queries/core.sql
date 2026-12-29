-- name: CurrentWorkspace :one
-- The workspace set for this transaction by WithWorkspace ('' when unset). Owned by Block 0.
SELECT coalesce(current_setting('kelso.workspace', true), '')::text AS workspace;
