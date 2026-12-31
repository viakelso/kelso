-- +goose Up
-- A login's list of connections holds ids only (05 Act chains). A label became the id of the connection that has it now. One
-- that no connection has matched nothing before and is dropped. A list that loses all its entries becomes ["!none"], which
-- allows nothing: empty or missing it would allow every connection. A watch keeps its owner's limits, and they change alike.
-- The update names the logins that can still be used and lost an entry (store.MigrateResult.Notes).
-- FORCE is lifted for the statement only: the owner is under row-level security too.
ALTER TABLE connections NO FORCE ROW LEVEL SECURITY;
ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
ALTER TABLE agents NO FORCE ROW LEVEL SECURITY;
ALTER TABLE devices NO FORCE ROW LEVEL SECURITY;
ALTER TABLE watches NO FORCE ROW LEVEL SECURITY;
-- +goose StatementBegin
DO $$
DECLARE
  f record;
  w record;
  kept jsonb;
  lost integer;
BEGIN
  FOR f IN
    SELECT t.workspace_id, t.id, t.principal_id, t.constraints->'connections' AS list,
      t.revoked_at IS NULL AND coalesce(t.not_after > clock_timestamp(), true) AS live,
      coalesce((SELECT a.name FROM agents a WHERE a.workspace_id = t.workspace_id AND a.id = t.principal_id),
        (SELECT d.name FROM devices d WHERE d.workspace_id = t.workspace_id AND d.id = t.principal_id), '') AS name
    FROM token_families t WHERE jsonb_typeof(t.constraints->'connections') = 'array'
    ORDER BY t.workspace_id, t.id
  LOOP
    SELECT coalesce(jsonb_agg(DISTINCT c.id) FILTER (WHERE c.id IS NOT NULL), '["!none"]'), count(*) FILTER (WHERE c.id IS NULL)
    INTO kept, lost
    FROM jsonb_array_elements_text(f.list) e(ref) LEFT JOIN LATERAL (
      SELECT e.ref AS id WHERE e.ref LIKE 'con\_%'
      UNION ALL
      SELECT k.id FROM connections k WHERE k.workspace_id = f.workspace_id AND k.label = e.ref AND k.status <> 'removed'
        AND e.ref NOT LIKE 'con\_%'
    ) c ON true
    WHERE e.ref <> '!none';
    UPDATE token_families t SET constraints = jsonb_set(t.constraints, '{connections}', kept)
    WHERE t.workspace_id = f.workspace_id AND t.id = f.id AND f.list IS DISTINCT FROM kept;
    IF lost > 0 AND f.live THEN
      RAISE WARNING '%', format('login %s of %s%s: dropped %s of %s connection names, as no connection has them%s', f.id,
        f.principal_id, CASE WHEN f.name = '' THEN '' ELSE ' (' || f.name || ')' END, lost, jsonb_array_length(f.list),
        CASE WHEN kept = '["!none"]' THEN '; it reaches no connection now: authorize it again' ELSE '' END);
    END IF;
  END LOOP;
  FOR w IN
    SELECT t.workspace_id, t.id, t.principal->'constraints'->'connections' AS list
    FROM watches t WHERE jsonb_typeof(t.principal->'constraints'->'connections') = 'array'
  LOOP
    SELECT coalesce(jsonb_agg(DISTINCT c.id) FILTER (WHERE c.id IS NOT NULL), '["!none"]') INTO kept
    FROM jsonb_array_elements_text(w.list) e(ref) LEFT JOIN LATERAL (
      SELECT e.ref AS id WHERE e.ref LIKE 'con\_%'
      UNION ALL
      SELECT k.id FROM connections k WHERE k.workspace_id = w.workspace_id AND k.label = e.ref AND k.status <> 'removed'
        AND e.ref NOT LIKE 'con\_%'
    ) c ON true
    WHERE e.ref <> '!none';
    UPDATE watches t SET principal = jsonb_set(t.principal, '{constraints,connections}', kept)
    WHERE t.workspace_id = w.workspace_id AND t.id = w.id AND w.list IS DISTINCT FROM kept;
  END LOOP;
END
$$;
-- +goose StatementEnd
ALTER TABLE watches FORCE ROW LEVEL SECURITY;
ALTER TABLE devices FORCE ROW LEVEL SECURITY;
ALTER TABLE agents FORCE ROW LEVEL SECURITY;
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;
ALTER TABLE connections FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
