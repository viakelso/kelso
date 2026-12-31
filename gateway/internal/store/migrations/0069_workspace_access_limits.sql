-- +goose Up
-- The limits that the admins of a workspace chose for its accesses (05 The clock), in seconds, NULL for none: the longest time
-- without use, also for an access that its person keeps, and the longest time in all. Beside those of 0044, which are the host's:
-- the shortest holds.
ALTER TABLE workspaces
  ADD COLUMN access_own_idle_max_s integer CHECK (access_own_idle_max_s >= 86400),
  ADD COLUMN access_own_age_max_s  integer CHECK (access_own_age_max_s >= 86400);

-- held_since    when a stricter limit of the workspace was set that would have ended the access within the notice, so that it goes on
--               until not_before; its person is told from then on, until they use it.
-- told_idle_s   the workspace's time without use that the person was told with told_end, NULL if none was named: another one is news,
--               even if the end is the same.
-- told_count    how many notices of an end its person got: it tells a notice from an earlier one that said the same, with another
--               in between.
ALTER TABLE token_families
  ADD COLUMN held_since  timestamptz,
  ADD COLUMN told_idle_s integer,
  ADD COLUMN told_count  integer NOT NULL DEFAULT 0;

-- As in 0044, each with the workspace's own.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_idle_s(f token_families, w workspaces) RETURNS integer LANGUAGE sql STABLE AS $$
  SELECT least(w.access_idle_max_s, w.access_own_idle_max_s, CASE WHEN NOT f.idle_lifted THEN w.access_idle_default_s END)
$$;
-- +goose StatementEnd
-- not_before also holds off the workspace's longest time in all, but neither the host's nor a chosen end: a change of the
-- workspace's limits sets it, so that no access ends without a word.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_fixed_end(f token_families, w workspaces) RETURNS timestamptz LANGUAGE sql STABLE AS $$
  SELECT least(f.not_after, CASE WHEN f.refreshable AND f.parent_family_id IS NULL THEN
    least(f.created_at + make_interval(secs => w.access_age_max_s),
      CASE WHEN w.access_own_age_max_s IS NOT NULL THEN
        greatest(f.created_at + make_interval(secs => w.access_own_age_max_s), f.not_before) END) END)
$$;
-- +goose StatementEnd

-- When an access would end if the workspace had chosen these limits.
-- +goose StatementBegin
CREATE FUNCTION kelso_access_end_under(f token_families, w workspaces, own_idle_max_s integer, own_age_max_s integer) RETURNS timestamptz
LANGUAGE sql STABLE AS $$
  SELECT kelso_family_end(f, jsonb_populate_record(w, jsonb_build_object(
    'access_own_idle_max_s', own_idle_max_s, 'access_own_age_max_s', own_age_max_s)), true)
$$;
-- +goose StatementEnd

-- Whose limit ends an access: 'person' (a chosen end), 'operator' (whoever runs kelso, the 30 days that hold when nobody set
-- anything included), 'workspace', or '' if it doesn't end. Of two that end it at the same time, the one that comes first here.
-- +goose StatementBegin
CREATE FUNCTION kelso_access_end_by(f token_families, w workspaces) RETURNS text LANGUAGE sql STABLE AS $$
  SELECT CASE
    WHEN kelso_family_end(f, w, true) = 'infinity' THEN ''
    WHEN kelso_fixed_end(f, w) <= kelso_family_end(f, w, true) THEN CASE
      WHEN f.not_after <= kelso_fixed_end(f, w) THEN 'person'
      WHEN f.created_at + make_interval(secs => w.access_age_max_s) <= kelso_fixed_end(f, w) THEN 'operator'
      ELSE 'workspace' END
    WHEN least(w.access_idle_max_s, CASE WHEN NOT f.idle_lifted THEN w.access_idle_default_s END) <= w.access_own_idle_max_s
      OR w.access_own_idle_max_s IS NULL THEN 'operator'
    ELSE 'workspace' END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_access_end_under(token_families, workspaces, integer, integer),
  kelso_access_end_by(token_families, workspaces) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_access_end_under(token_families, workspaces, integer, integer),
  kelso_access_end_by(token_families, workspaces) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
