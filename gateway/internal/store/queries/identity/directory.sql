-- The workspaces of this install (29 The identity schema, workspace_directory).

-- name: AddDirectoryWorkspace :exec
INSERT INTO workspace_directory (workspace_id) VALUES (@workspace_id) ON CONFLICT (workspace_id) DO NOTHING;

-- name: ListDirectoryWorkspaces :many
-- Without those that are sealed for their deletion on both sides, which is when the end of the log is kept: every write there is
-- refused, and only the deletion still works on them. Sealed on this side alone, a workspace still needs its rounds: they end
-- the calls and browsers that the other side's seal waits for.
SELECT d.workspace_id FROM workspace_directory d
WHERE NOT EXISTS (SELECT 1 FROM workspace_removals r WHERE r.workspace_id = d.workspace_id AND r.log_kept_at IS NOT NULL)
ORDER BY d.workspace_id;

-- name: DropDirectoryWorkspace :execrows
-- Only a row older than age_secs, by the database's time: a younger one may belong to a workspace that is being made. A
-- managed one is being made for as long as that takes.
DELETE FROM workspace_directory d
WHERE d.workspace_id = @workspace_id AND d.created_at < now() - make_interval(secs => @age_secs::float8)
  AND NOT EXISTS (SELECT 1 FROM managed_workspaces m WHERE m.workspace_id = d.workspace_id AND m.unsettled_since IS NOT NULL);
