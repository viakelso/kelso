-- +goose Up
-- The limits by which an access ends (05 The clock), those that hold now. Whoever runs kelso sets them, for every workspace.
--   access_idle_default_s  without use, unless its person chose to keep it. NULL: never;
--   access_idle_max_s      without use, whatever its person chose. NULL: no such limit;
--   access_age_max_s       after it was given, used or not. NULL: no such limit;
--   access_limits_asked    those that a gateway was last started with, as {"idle_default_s", "idle_max_s", "age_max_s"}; where
--                          they are stricter they wait for `admin access-limits apply`. NULL: never others than the first.
ALTER TABLE workspaces
  ADD COLUMN access_idle_default_s integer DEFAULT 2592000 CHECK (access_idle_default_s >= 86400),
  ADD COLUMN access_idle_max_s     integer CHECK (access_idle_max_s >= 86400),
  ADD COLUMN access_age_max_s      integer CHECK (access_age_max_s >= 86400),
  ADD COLUMN access_limits_asked   jsonb;

LOCK TABLE refresh_tokens, token_families IN ACCESS EXCLUSIVE MODE;
--   idle_lifted   its person keeps the access until they end it: the default doesn't end it, a maximum does. The families that
--                 were exchanged from it have the same;
--   with_access   an agent's own further family, such as the one for /mcp. An agent can't exchange for a new one, so it ends
--                 with the access and not alone.
ALTER TABLE token_families
  ADD COLUMN idle_lifted boolean NOT NULL DEFAULT false,
  ADD COLUMN with_access boolean NOT NULL DEFAULT false;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_family_counts_for() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.parent_family_id IS NULL THEN
    IF NEW.refreshable THEN
      NEW.counts_for := NEW.id;
      NEW.last_used_at := clock_timestamp();
      NEW.use_lag_s := (SELECT kelso_use_lag(NEW, w) FROM workspaces w WHERE w.workspace_id = NEW.workspace_id);
    END IF;
    RETURN NEW;
  END IF;
  SELECT a.id, a.idle_lifted, a.principal_id = NEW.principal_id AND NEW.principal_id LIKE 'agt\_%'
  INTO NEW.counts_for, NEW.idle_lifted, NEW.with_access
  FROM token_families p
  JOIN token_families a ON a.workspace_id = p.workspace_id AND a.id = p.counts_for
  WHERE p.workspace_id = NEW.workspace_id AND p.id = NEW.parent_family_id
    AND (NEW.principal_id NOT LIKE 'agt\_%' OR a.principal_id LIKE 'agt\_%' OR a.app_id IS NOT NULL);
  NEW.idle_lifted := coalesce(NEW.idle_lifted, false);
  NEW.with_access := coalesce(NEW.with_access, false);
  RETURN NEW;
END
$$;
-- +goose StatementEnd
ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
UPDATE token_families f SET with_access = true
FROM token_families a
WHERE a.workspace_id = f.workspace_id AND a.id = f.counts_for AND f.parent_family_id IS NOT NULL
  AND f.principal_id LIKE 'agt\_%' AND a.principal_id = f.principal_id;
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;

-- The longest time without use, NULL for none. Each of these is one expression without a subquery, so that Postgres puts it into
-- the query of every request instead of calling it.
CREATE FUNCTION kelso_idle_s(f token_families, w workspaces) RETURNS integer LANGUAGE sql STABLE AS $$
  SELECT least(w.access_idle_max_s, CASE WHEN NOT f.idle_lifted THEN w.access_idle_default_s END)
$$;
-- How much later than its record the true last use may be: a use within that time isn't recorded.
CREATE FUNCTION kelso_use_lag(f token_families, w workspaces) RETURNS integer LANGUAGE sql STABLE AS $$
  SELECT least(86400, kelso_idle_s(f, w) / 30)
$$;
-- The end that is fixed, however much the access is used: the chosen one, and for an access the greatest age. NULL for none.
CREATE FUNCTION kelso_fixed_end(f token_families, w workspaces) RETURNS timestamptz LANGUAGE sql STABLE AS $$
  SELECT least(f.not_after, CASE WHEN f.refreshable AND f.parent_family_id IS NULL THEN
    f.created_at + make_interval(secs => w.access_age_max_s) END)
$$;
-- When a family ends if nothing more happens, 'infinity' when never (0035), under the limits of its workspace w.
-- +goose StatementBegin
CREATE FUNCTION kelso_family_end(f token_families, w workspaces, as_access boolean DEFAULT false) RETURNS timestamptz
LANGUAGE sql STABLE AS $$
  SELECT least(
    'infinity'::timestamptz,
    kelso_fixed_end(f, w),
    CASE WHEN f.refreshable AND f.parent_family_id IS NULL AND kelso_idle_s(f, w) IS NOT NULL THEN
      greatest(f.last_used_at + make_interval(secs => f.use_lag_s + kelso_idle_s(f, w)), f.not_before) END,
    CASE WHEN f.refreshable AND NOT as_access AND f.dpop_jkt IS NULL THEN f.renewed_at + interval '24 hours' END,
    CASE WHEN f.refreshable AND NOT as_access AND f.parent_family_id IS NOT NULL AND NOT f.with_access THEN
      f.renewed_at + make_interval(secs => kelso_idle_s(f, w)) END)
$$;
-- +goose StatementEnd
DROP FUNCTION kelso_family_end(token_families, boolean);
DROP FUNCTION kelso_idle_limit();
REVOKE ALL ON FUNCTION kelso_idle_s(token_families, workspaces), kelso_use_lag(token_families, workspaces),
  kelso_fixed_end(token_families, workspaces),
  kelso_family_end(token_families, workspaces, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_idle_s(token_families, workspaces), kelso_use_lag(token_families, workspaces),
  kelso_fixed_end(token_families, workspaces),
  kelso_family_end(token_families, workspaces, boolean) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
