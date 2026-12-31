-- +goose Up
-- The two-person rule (workspaces.settings, "team": {"two_person": "on" | "off"}) holds only where it was chosen: absent
-- now means "off". It meant "on" from two owners or admins, so it is written down where it was in effect, and no
-- workspace loses it by upgrading. Disabled users count too: enabled again, they would have brought the rule back.
-- FORCE is lifted for the UPDATE only: the owner is under row-level security too.
ALTER TABLE workspaces NO FORCE ROW LEVEL SECURITY;
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
ALTER TABLE role_bindings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE roles NO FORCE ROW LEVEL SECURITY;
UPDATE workspaces w
SET settings = jsonb_set(w.settings, '{team}', coalesce(w.settings->'team', '{}'::jsonb) || '{"two_person": "on"}'::jsonb)
WHERE coalesce(w.settings->'team'->>'two_person', '') NOT IN ('on', 'off')
  AND (SELECT count(DISTINCT u.id) FROM users u
       JOIN role_bindings b ON b.workspace_id = u.workspace_id AND b.user_id = u.id AND b.scope = 'workspace'
       JOIN roles r ON r.workspace_id = b.workspace_id AND r.id = b.role_id
       WHERE u.workspace_id = w.workspace_id AND u.status IN ('active', 'disabled') AND r.name IN ('owner', 'admin')) >= 2;
ALTER TABLE roles FORCE ROW LEVEL SECURITY;
ALTER TABLE role_bindings FORCE ROW LEVEL SECURITY;
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE workspaces FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
