-- +goose Up
-- Both at once and in the order of a renewal: else one that runs now could end in a deadlock with this.
LOCK TABLE refresh_tokens, token_families IN ACCESS EXCLUSIVE MODE;

-- When an access was last used (05 The clock). An access is a root token family that can be renewed; every other family
-- names the access that its work counts for.
--   counts_for    the access whose last use the work done with this family moves (05 Whose use it is): the root itself, and
--                 what was exchanged or lent from it. NULL: nobody's, for an agent that a person's sign-in lent and for its
--                 helpers, and for a family under a root that can't be renewed, which has an end of its own. It never
--                 changes, for a family's parent and principal don't;
--   last_used_at  the last use that was recorded, by the database's clock. NULL for all but an access;
--   use_lag_s     how many seconds later the true last use may have been: a use within that time isn't recorded.
ALTER TABLE token_families
  ADD COLUMN counts_for   text,
  ADD COLUMN last_used_at timestamptz,
  ADD COLUMN use_lag_s    integer CHECK (use_lag_s > 0);

-- A trigger and not the gateway sets them, so that a family made by a gateway of the release before has them too while
-- both run. Giving an access is its first use.
-- +goose StatementBegin
CREATE FUNCTION kelso_family_counts_for() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.parent_family_id IS NULL THEN
    IF NEW.refreshable THEN
      NEW.counts_for := NEW.id;
      NEW.last_used_at := clock_timestamp();
      NEW.use_lag_s := 86400;
    END IF;
    RETURN NEW;
  END IF;
  SELECT a.id INTO NEW.counts_for
  FROM token_families p
  JOIN token_families a ON a.workspace_id = p.workspace_id AND a.id = p.counts_for
  WHERE p.workspace_id = NEW.workspace_id AND p.id = NEW.parent_family_id
    AND (NEW.principal_id NOT LIKE 'agt\_%' OR a.principal_id LIKE 'agt\_%' OR a.app_id IS NOT NULL);
  RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER token_families_counts_for BEFORE INSERT ON token_families
  FOR EACH ROW EXECUTE FUNCTION kelso_family_counts_for();

-- The families from before, by the same rule. Of the uses of an access only the renewals are known: its last use is the
-- newest issue of a token in a family that counts for it. FORCE is lifted for the updates only: the owner is under row-level security too.
ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens NO FORCE ROW LEVEL SECURITY;
WITH RECURSIVE known AS (
  SELECT f.workspace_id, f.id, f.id AS access, f.principal_id LIKE 'agt\_%' OR f.app_id IS NOT NULL AS own, 0 AS hop
  FROM token_families f
  WHERE f.parent_family_id IS NULL AND f.refreshable
  UNION ALL
  SELECT f.workspace_id, f.id, k.access, k.own, k.hop + 1
  FROM token_families f
  JOIN known k ON k.workspace_id = f.workspace_id AND k.id = f.parent_family_id
  WHERE (f.principal_id NOT LIKE 'agt\_%' OR k.own) AND k.hop < 16
)
UPDATE token_families f SET counts_for = k.access
FROM known k WHERE k.workspace_id = f.workspace_id AND k.id = f.id;
UPDATE token_families a SET use_lag_s = 86400, last_used_at = greatest(a.created_at, (
  SELECT max(greatest(f.created_at, r.created_at))
  FROM token_families f
  LEFT JOIN refresh_tokens r ON r.workspace_id = f.workspace_id AND r.family_id = f.id
  WHERE f.workspace_id = a.workspace_id AND f.root_principal_id = a.root_principal_id AND f.counts_for = a.id))
WHERE a.counts_for = a.id;
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
