-- Access bundles (05 Access bundles): a person's saved selections of connections. Every query takes the owner, so that nobody
-- reads, changes or learns of another person's.

-- name: ListAccessBundles :many
SELECT * FROM access_bundles WHERE workspace_id = @workspace_id AND owner_user_id = @owner ORDER BY name, id;

-- name: GetAccessBundle :one
SELECT * FROM access_bundles WHERE workspace_id = @workspace_id AND owner_user_id = @owner AND id = @id;

-- name: InsertAccessBundle :one
INSERT INTO access_bundles (workspace_id, id, owner_user_id, name, description)
VALUES (@workspace_id, @id, @owner, @name, @description) RETURNING *;

-- name: LockBundleOwner :many
-- Holds the row of an active owner, none for one who left. It waits for a leave that has begun (TeamLockUser), which deletes the
-- bundles it finds, so that none is made after it. Two requests at once don't pass the limit on bundles together either.
SELECT id FROM users WHERE workspace_id = @workspace_id AND id = @owner AND status = 'active' FOR NO KEY UPDATE;

-- name: UpdateAccessBundle :one
-- Replaces the version that was read, and no later one (no row then).
UPDATE access_bundles SET name = @name, description = @description, version = version + 1, updated_at = clock_timestamp()
WHERE workspace_id = @workspace_id AND owner_user_id = @owner AND id = @id AND version = @version RETURNING *;

-- name: DeleteAccessBundle :execrows
DELETE FROM access_bundles WHERE workspace_id = @workspace_id AND owner_user_id = @owner AND id = @id;

-- name: MemberDeleteBundles :exec
DELETE FROM access_bundles WHERE workspace_id = @workspace_id AND owner_user_id = @owner;

-- name: ListAccessBundleEntries :many
-- The entries of the owner's bundles, with the status of the connections.
SELECT e.bundle_id, e.connection_id, c.status
FROM access_bundle_entries e
JOIN access_bundles b ON b.workspace_id = e.workspace_id AND b.id = e.bundle_id
JOIN connections c ON c.workspace_id = e.workspace_id AND c.id = e.connection_id
WHERE e.workspace_id = @workspace_id AND b.owner_user_id = @owner
ORDER BY e.bundle_id, e.connection_id;

-- name: SetAccessBundleEntries :exec
WITH gone AS (
  DELETE FROM access_bundle_entries e
  WHERE e.workspace_id = @workspace_id AND e.bundle_id = @bundle_id AND e.connection_id <> ALL(@connections::text[])
)
INSERT INTO access_bundle_entries (workspace_id, bundle_id, connection_id)
SELECT @workspace_id, @bundle_id, unnest(@connections::text[])
ON CONFLICT DO NOTHING;

-- name: NoteAgentBundles :execrows
-- Notes which of the owner's bundles an agent was authorized from; ids that aren't theirs add no row.
INSERT INTO agent_bundles (workspace_id, agent_id, bundle_id)
SELECT b.workspace_id, @agent_id, b.id FROM access_bundles b
WHERE b.workspace_id = @workspace_id AND b.owner_user_id = @owner AND b.id = ANY(@bundles::text[]);

-- name: ListAgentBundles :many
-- The notes of the owner's active agents, with the names of both.
SELECT n.agent_id, a.name AS agent_name, n.bundle_id, b.name AS bundle_name
FROM agent_bundles n
JOIN agents a ON a.workspace_id = n.workspace_id AND a.id = n.agent_id AND a.status = 'active'
JOIN access_bundles b ON b.workspace_id = n.workspace_id AND b.id = n.bundle_id
WHERE n.workspace_id = @workspace_id AND b.owner_user_id = @owner
ORDER BY b.name, a.name, a.id;
