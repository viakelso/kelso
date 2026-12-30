-- +goose Up
-- Access that ends wakes the event streams opened with it (23 Server-sent events), on every gateway instance. The payload
-- is "<workspace>:<id>" on the queue's channel, the id that of the token family, the user or the web session: ids only.
-- A notification may be lost, so a stream also checks at an interval.
-- +goose StatementBegin
CREATE FUNCTION kelso_access_ended_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('kelso_events', NEW.workspace_id || ':' || NEW.id);
  RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER token_families_ended_notify AFTER UPDATE OF revoked_at ON token_families
  FOR EACH ROW WHEN (OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL)
  EXECUTE FUNCTION kelso_access_ended_notify();
CREATE TRIGGER users_ended_notify AFTER UPDATE OF status ON users
  FOR EACH ROW WHEN (OLD.status = 'active' AND NEW.status <> 'active')
  EXECUTE FUNCTION kelso_access_ended_notify();

-- Ending a web session ends its grants, in the same statement or one by one; a grant names its workspace.
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('kelso.migrate_main_schema', current_schema(), true);
  PERFORM set_config('search_path', quote_ident(current_schema() || '_identity'), true);
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION kelso_grant_ended_notify() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('kelso_events', NEW.workspace_id || ':' || NEW.session_id);
  RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER session_grants_ended_notify AFTER UPDATE OF ended_at ON session_grants
  FOR EACH ROW WHEN (OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL)
  EXECUTE FUNCTION kelso_grant_ended_notify();
-- +goose StatementBegin
DO $$
BEGIN
  PERFORM set_config('search_path', quote_ident(current_setting('kelso.migrate_main_schema')), true);
END
$$;
-- +goose StatementEnd

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
