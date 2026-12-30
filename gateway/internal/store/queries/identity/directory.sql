-- The workspaces of this install (29 The identity schema, workspace_directory).

-- name: AddDirectoryWorkspace :exec
INSERT INTO workspace_directory (workspace_id) VALUES (@workspace_id) ON CONFLICT (workspace_id) DO NOTHING;

-- name: ListDirectoryWorkspaces :many
SELECT workspace_id FROM workspace_directory ORDER BY workspace_id;

-- name: DropDirectoryWorkspace :execrows
-- Only a row older than age_secs, by the database's time: a younger one may belong to a workspace that is being made.
DELETE FROM workspace_directory
WHERE workspace_id = @workspace_id AND created_at < now() - make_interval(secs => @age_secs::float8);
