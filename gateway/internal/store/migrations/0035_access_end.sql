-- +goose Up
-- When an access ends (05 The clock), worked out from its last use by the database's clock and stored nowhere.
--   not_before  a date before which lack of use ends nothing. Only this update sets it, for the accesses that live now;
--   renewed_at  the last renewal of a token family, or its making. What a device or an app exchanged for another resource, and
--               what was lent to an agent, ends alone when it isn't renewed. So does what isn't bound to a key.
-- Both at once and in the order of a renewal, as in 0027.
LOCK TABLE refresh_tokens, token_families IN ACCESS EXCLUSIVE MODE;
ALTER TABLE token_families
  ADD COLUMN not_before timestamptz,
  ADD COLUMN renewed_at timestamptz NOT NULL DEFAULT clock_timestamp();

-- The longest time without use, or without a renewal.
CREATE FUNCTION kelso_idle_limit() RETURNS interval LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$ SELECT interval '30 days' $$;
REVOKE ALL ON FUNCTION kelso_idle_limit() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_idle_limit() TO kelso_app;

-- When a family ends if nothing more happens, 'infinity' when never. The only place that says so: the check of a request, the
-- background work and all that is shown read it. least and greatest leave out what is NULL, so an access without a limit would
-- end at its not_before if its use weren't made infinite.
-- as_access leaves out what ends the family alone and not what was exchanged from it: that stands for the use of it.
-- One expression without a subquery, so that Postgres puts it into the query of every request instead of calling it.
-- +goose StatementBegin
CREATE FUNCTION kelso_family_end(f token_families, as_access boolean DEFAULT false) RETURNS timestamptz
LANGUAGE sql STABLE AS $$
  SELECT least(
    'infinity'::timestamptz,
    f.not_after,
    CASE WHEN f.refreshable AND f.parent_family_id IS NULL THEN
      greatest(coalesce(f.last_used_at + make_interval(secs => f.use_lag_s) + kelso_idle_limit(), 'infinity'), f.not_before) END,
    CASE WHEN f.refreshable AND NOT as_access AND f.dpop_jkt IS NULL THEN f.renewed_at + interval '24 hours' END,
    CASE WHEN f.refreshable AND NOT as_access AND f.parent_family_id IS NOT NULL THEN f.renewed_at + kelso_idle_limit() END)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_family_end(token_families, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_family_end(token_families, boolean) TO kelso_app;

ALTER TABLE token_families NO FORCE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens NO FORCE ROW LEVEL SECURITY;
UPDATE token_families f SET renewed_at = greatest(f.created_at, (
  SELECT max(r.created_at) FROM refresh_tokens r WHERE r.workspace_id = f.workspace_id AND r.family_id = f.id));
-- An access lives if some token of it could still be used or renewed by the rule until now, which was expires_at. A family
-- stood for the use of the one it was exchanged from by the same holder, and needed that of every other above it.
WITH RECURSIVE usable AS (
  SELECT f.workspace_id, f.id, f.parent_family_id, f.principal_id, 0 AS hop
  FROM token_families f
  WHERE f.revoked_at IS NULL AND f.expires_at > clock_timestamp() AND (f.not_after IS NULL OR f.not_after > clock_timestamp())
  UNION ALL
  SELECT p.workspace_id, p.id, p.parent_family_id, p.principal_id, u.hop + 1
  FROM token_families p
  JOIN usable u ON p.workspace_id = u.workspace_id AND p.id = u.parent_family_id
  WHERE p.revoked_at IS NULL AND (p.not_after IS NULL OR p.not_after > clock_timestamp())
    AND (p.expires_at > clock_timestamp() OR p.principal_id = u.principal_id) AND u.hop < 16
)
UPDATE token_families a SET not_before = clock_timestamp() + interval '7 days'
FROM (SELECT DISTINCT workspace_id, id FROM usable WHERE parent_family_id IS NULL) u
WHERE a.workspace_id = u.workspace_id AND a.id = u.id AND a.refreshable;
-- Everything else stays ended, whatever the new rule would say of its last use, with all that was exchanged from it or lent:
-- the background work looks only for accesses that aren't marked, so a watch under a marked one would run on.
WITH RECURSIVE over AS (
  SELECT a.workspace_id, a.id, 0 AS hop,
    CASE WHEN a.not_after <= clock_timestamp() THEN 'authorization_expired' ELSE 'authorization_inactive' END AS reason
  FROM token_families a
  WHERE a.revoked_at IS NULL AND a.refreshable AND a.parent_family_id IS NULL AND a.not_before IS NULL
  UNION ALL
  SELECT f.workspace_id, f.id, o.hop + 1, o.reason
  FROM token_families f
  JOIN over o ON f.workspace_id = o.workspace_id AND f.parent_family_id = o.id
  WHERE o.hop < 16
)
UPDATE token_families f SET revoked_at = clock_timestamp(), revoked_reason = o.reason
FROM over o
WHERE f.workspace_id = o.workspace_id AND f.id = o.id AND f.revoked_at IS NULL;
-- A refresh token that is bound to a key lives as long as its family, and so does the locator that finds its workspace. One
-- that ran out under an access which lived on through an exchanged token had lost its locator.
-- +goose StatementBegin
DO $$
BEGIN
  EXECUTE format($sql$
    INSERT INTO %I.credential_locators AS l (kind, public_id, workspace_id)
    SELECT 'refresh_token', r.id, r.workspace_id
    FROM refresh_tokens r
    JOIN token_families f ON f.workspace_id = r.workspace_id AND f.id = r.family_id
    WHERE r.used_at IS NULL AND f.revoked_at IS NULL AND f.dpop_jkt IS NOT NULL AND kelso_family_end(f) > clock_timestamp()
    ON CONFLICT (kind, public_id) DO UPDATE SET expires_at = NULL WHERE l.workspace_id = excluded.workspace_id
  $sql$, current_schema() || '_identity');
END
$$;
-- +goose StatementEnd
ALTER TABLE token_families FORCE ROW LEVEL SECURITY;
ALTER TABLE refresh_tokens FORCE ROW LEVEL SECURITY;

ALTER TABLE token_families DROP COLUMN expires_at;
ALTER TABLE refresh_tokens DROP COLUMN expires_at;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
