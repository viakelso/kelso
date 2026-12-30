-- +goose Up
-- The daily pruning (12 Retention) looks for the oldest entries that still have their content. Without this index it reads
-- every entry pruned before, and there are more of them every day.
CREATE INDEX audit_entries_kept ON audit_entries (workspace_id, created_at, id) WHERE salt IS NOT NULL AND seq IS NOT NULL;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
