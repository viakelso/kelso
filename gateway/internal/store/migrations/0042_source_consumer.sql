-- +goose Up
-- Whose a source and a kept item are (40 The consumer).
--   sources.consumer     the id of the app whose watches it feeds, '' for the watches of the workspace's people and their
--                        programs. It is part of the key, so that one product's watch never feeds another's.
--   sources.sync         'await': the broker has to be updated before it can be told.
--   kept_items.consumer  whose call made the item, as grant.Action.Consumer names it; '' when nobody knows, as for items from
--                        before.
ALTER TABLE sources ADD COLUMN consumer text NOT NULL DEFAULT '' CHECK (consumer = '' OR consumer LIKE 'app\_%');
ALTER TABLE kept_items ADD COLUMN consumer text NOT NULL DEFAULT ''
  CHECK (consumer IN ('', 'kelso', 'programs') OR consumer LIKE 'app\_%');
ALTER TABLE sources DROP CONSTRAINT sources_sync_check;
ALTER TABLE sources ADD CONSTRAINT sources_sync_check CHECK (sync IN ('none', 'propose', 'await', 'remove'));
DROP INDEX sources_key;

-- A source that feeds one app's watches alone becomes that app's under the id it has, so its poll goes on where it is. Of a
-- shared one the workspace keeps it, or else the first app, and each other app gets a source of its own.
-- FORCE is lifted for this statement only: the owner is under row-level security too.
ALTER TABLE sources NO FORCE ROW LEVEL SECURITY;
ALTER TABLE watches NO FORCE ROW LEVEL SECURITY;
WITH split AS MATERIALIZED (
  SELECT u.*, CASE WHEN u.nth = 1 THEN u.source_id
                   ELSE 'src_' || left(translate(md5(gen_random_uuid()::text), '0189', 'ghij'), 26) END AS becomes
  FROM (SELECT w.workspace_id, w.source_id, coalesce(w.principal->>'app', '') AS app,
               row_number() OVER (PARTITION BY w.workspace_id, w.source_id ORDER BY coalesce(w.principal->>'app', '') COLLATE "C") AS nth
        FROM watches w JOIN sources s ON s.workspace_id = w.workspace_id AND s.id = w.source_id
        WHERE w.status = 'active' AND s.status <> 'removed'
        GROUP BY 1, 2, 3) u
), named AS (
  UPDATE sources s SET consumer = x.app, sync = 'propose', updated_at = now()
  FROM split x WHERE x.workspace_id = s.workspace_id AND x.source_id = s.id AND x.nth = 1 AND x.app <> ''
), own AS (
  INSERT INTO sources (workspace_id, id, connection_id, kind, args, args_hash, root_principal_id, cap_s, min_s, max_s, exp,
                       rate_group, requests_per_poll, consumer)
  SELECT s.workspace_id, x.becomes, s.connection_id, s.kind, s.args, s.args_hash, s.root_principal_id, s.cap_s, s.min_s, s.max_s,
         s.exp, s.rate_group, s.requests_per_poll, x.app
  FROM split x JOIN sources s ON s.workspace_id = x.workspace_id AND s.id = x.source_id WHERE x.nth > 1
)
UPDATE watches w SET source_id = x.becomes
FROM split x WHERE x.workspace_id = w.workspace_id AND x.source_id = w.source_id AND x.nth > 1 AND w.status = 'active'
  AND x.app = coalesce(w.principal->>'app', '');
ALTER TABLE watches FORCE ROW LEVEL SECURITY;
ALTER TABLE sources FORCE ROW LEVEL SECURITY;

CREATE UNIQUE INDEX sources_key ON sources (workspace_id, connection_id, kind, args_hash, root_principal_id, consumer)
  WHERE status <> 'removed';

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
