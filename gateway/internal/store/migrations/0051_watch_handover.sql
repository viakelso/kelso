-- +goose Up
-- subscriptions.read_by: the token family that read the subscription last. When the access of a watch on it ends, that one's
-- takes the watch over (05 The live check). NULL until somebody reads it.
ALTER TABLE subscriptions ADD COLUMN read_by text;
-- Who read it until now isn't known: of the accesses that may, the one used last. An agent's own is under its id, an app's under
-- the app's, any other under its client's.
ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
ALTER TABLE workspaces NO FORCE ROW LEVEL SECURITY;
ALTER TABLE subscriptions NO FORCE ROW LEVEL SECURITY;
UPDATE subscriptions s SET read_by = (
  SELECT f.id FROM token_families f JOIN workspaces w ON w.workspace_id = f.workspace_id
  WHERE f.workspace_id = s.workspace_id AND f.root_principal_id = s.root_principal_id AND f.parent_family_id IS NULL
    AND s.client = CASE WHEN f.principal_id LIKE 'agt\_%' THEN f.principal_id ELSE coalesce(f.app_id, f.client_id, f.principal_id) END
    AND f.refreshable AND f.revoked_at IS NULL AND kelso_family_end(f, w) > clock_timestamp()
  ORDER BY f.last_used_at DESC NULLS LAST, f.id LIMIT 1);
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;
ALTER TABLE workspaces FORCE ROW LEVEL SECURITY;
ALTER TABLE subscriptions FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
