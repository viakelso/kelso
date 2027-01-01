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

-- name: ForgetAgentBundles :exec
-- For an agent whose connections were chosen anew: they are no longer those of the bundles.
DELETE FROM agent_bundles WHERE workspace_id = @workspace_id AND agent_id = @agent_id;

-- name: ListAgentBundles :many
-- The notes of the owner's active agents, with the names of both.
SELECT n.agent_id, a.name AS agent_name, n.bundle_id, b.name AS bundle_name
FROM agent_bundles n
JOIN agents a ON a.workspace_id = n.workspace_id AND a.id = n.agent_id AND a.status = 'active'
JOIN access_bundles b ON b.workspace_id = n.workspace_id AND b.id = n.bundle_id
WHERE n.workspace_id = @workspace_id AND b.owner_user_id = @owner
ORDER BY b.name, a.name, a.id;

-- name: FollowBundles :exec
-- Lets a login follow bundles of its own person; ids that aren't theirs, or are gone, add no row.
INSERT INTO token_family_bundles (workspace_id, family_id, bundle_id)
SELECT f.workspace_id, f.id, b.id FROM token_families f
JOIN access_bundles b ON b.workspace_id = f.workspace_id AND b.owner_user_id = f.root_principal_id
WHERE f.workspace_id = @workspace_id AND f.id = @family_id AND f.reach = 'bundles' AND b.id = ANY(@bundles::text[]);

-- name: CarryBundles :exec
-- The family @id follows what @was does. A bundle that is being deleted is waited for, and then gone from here too.
INSERT INTO token_family_bundles (workspace_id, family_id, bundle_id)
SELECT fb.workspace_id, @id::text, fb.bundle_id FROM token_family_bundles fb
JOIN access_bundles b ON b.workspace_id = fb.workspace_id AND b.id = fb.bundle_id
WHERE fb.workspace_id = @workspace_id AND fb.family_id = @was::text
FOR KEY SHARE OF b;

-- name: ListFollowedBundles :many
-- The bundles that these logins follow, with the connections in each.
SELECT fb.family_id, b.id AS bundle_id, b.name,
       ARRAY(SELECT e.connection_id FROM access_bundle_entries e
             WHERE e.workspace_id = b.workspace_id AND e.bundle_id = b.id ORDER BY 1)::text[] AS connections
FROM token_family_bundles fb
JOIN token_families f ON f.workspace_id = fb.workspace_id AND f.id = fb.family_id
JOIN access_bundles b ON b.workspace_id = fb.workspace_id AND b.id = fb.bundle_id AND b.owner_user_id = f.root_principal_id
WHERE fb.workspace_id = @workspace_id AND fb.family_id = ANY(@families::text[])
ORDER BY fb.family_id, b.name, b.id;

-- name: ListFollowers :many
-- The living logins that follow a bundle of the owner, with whose they are and what else they reach. The word counts, as it does
-- for what they reach: a row that a login left behind when it stopped following names nobody.
SELECT fb.bundle_id, f.id AS family_id, f.parent_family_id, f.principal_id, f.constraints, coalesce(a.name, d.name, '')::text AS name
FROM token_family_bundles fb
JOIN access_bundles b ON b.workspace_id = fb.workspace_id AND b.id = fb.bundle_id
JOIN token_families f ON f.workspace_id = fb.workspace_id AND f.id = fb.family_id AND f.root_principal_id = b.owner_user_id
JOIN workspaces w ON w.workspace_id = f.workspace_id
LEFT JOIN agents a ON a.workspace_id = f.workspace_id AND a.id = f.principal_id
LEFT JOIN devices d ON d.workspace_id = f.workspace_id AND d.id = f.principal_id
WHERE fb.workspace_id = @workspace_id AND b.owner_user_id = @owner AND f.reach = 'bundles' AND f.revoked_at IS NULL
  AND kelso_family_end(f, w, true) > clock_timestamp()
ORDER BY fb.bundle_id, coalesce(a.name, d.name, ''), f.principal_id, f.id;
