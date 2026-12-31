-- +goose Up
-- When kelso last ran for the workspace, written by the gateway about once an hour, by the database's clock. A gap of more than a day
-- is time in which it was off, and doesn't count as time without use (05 The clock).
ALTER TABLE workspaces ADD COLUMN alive_at timestamptz NOT NULL DEFAULT clock_timestamp();

-- The time in which kelso was off and that no round has added to use_lag_s yet: a request may come first when a machine wakes. It is
-- at most five years, for a last use from a database whose clock was wrong. As those of 0044, both are one expression that
-- Postgres puts into the query, for which they may name now() but not clock_timestamp().
CREATE FUNCTION kelso_pause(f token_families, w workspaces) RETURNS interval LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN w.alive_at < now() - interval '1 day' THEN
    least(greatest(now() - greatest(w.alive_at, f.last_used_at), interval '0'), interval '1825 days')
    ELSE interval '0' END
$$;
-- As in 0044, with the pause.
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION kelso_family_end(f token_families, w workspaces, as_access boolean DEFAULT false) RETURNS timestamptz
LANGUAGE sql STABLE AS $$
  SELECT least(
    'infinity'::timestamptz,
    kelso_fixed_end(f, w),
    CASE WHEN f.refreshable AND f.parent_family_id IS NULL AND kelso_idle_s(f, w) IS NOT NULL THEN
      greatest(f.last_used_at + make_interval(secs => f.use_lag_s + kelso_idle_s(f, w)) + kelso_pause(f, w), f.not_before) END,
    CASE WHEN f.refreshable AND NOT as_access AND f.dpop_jkt IS NULL THEN f.renewed_at + interval '24 hours' END,
    CASE WHEN f.refreshable AND NOT as_access AND f.parent_family_id IS NOT NULL AND NOT f.with_access THEN
      f.renewed_at + make_interval(secs => kelso_idle_s(f, w)) END)
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_pause(token_families, workspaces) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_pause(token_families, workspaces) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
