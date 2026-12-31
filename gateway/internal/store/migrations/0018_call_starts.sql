-- +goose Up
-- call_starts holds the calls whose requests may be on their way to a service (12 Before a call). A gateway commits the row
-- with the first grant, and each further grant, before the request leaves, and deletes it in the transaction of the call's
-- entry. A row whose gateway is gone becomes that entry, with outcome unknown.
--   id         the id the call's entry gets, so that a call never has two;
--   executor   the gateway process that runs the call, by its lease in gateway_leases;
--   kind       "upload" is a call that sends staged files;
--   grants     the ids of the grants the call may have sent, in order.
-- It holds no arguments and no hash of them, no path, no summary and no Idempotency-Key.
CREATE TABLE call_starts (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  id            text        NOT NULL CHECK (id LIKE 'aud\_%'),
  executor      text        NOT NULL,
  kind          text        NOT NULL CHECK (kind IN ('call', 'upload')),
  call_id       text        NOT NULL,
  connection_id text        NOT NULL,
  connector     text        NOT NULL,
  broker_id     text        NOT NULL,
  approval_id   text,
  session_id    text,
  client_id     text,
  chain         text[]      NOT NULL,
  op            text        NOT NULL,
  tier          text        NOT NULL,
  outcome       text        NOT NULL,
  rules         text[]      NOT NULL,
  grants        bytea[]     NOT NULL CHECK (cardinality(grants) > 0),
  started_at    timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, id)
);
SELECT kelso_workspace_table('call_starts');
-- The approvals a call_starts row will end are left to it.
CREATE INDEX call_starts_approval ON call_starts (workspace_id, approval_id) WHERE approval_id IS NOT NULL;

-- idempotency_keys.call_id is the call that runs for the key, from before its first request leaves: when the gateway is
-- gone, the call's end finds the key by it. NULL: the call hasn't sent anything, or the key is of an earlier release.
ALTER TABLE idempotency_keys ADD COLUMN call_id text;
CREATE INDEX idempotency_keys_call ON idempotency_keys (workspace_id, call_id) WHERE call_id IS NOT NULL;

-- kelso_call_recorded tells whether a call has its record, so that its end is still to come. It is VOLATILE to look anew each
-- time: a statement that waited for the key's row must see the record that was committed with it meanwhile.
CREATE FUNCTION kelso_call_recorded(wsp text, call text) RETURNS boolean
LANGUAGE sql VOLATILE AS $$
  SELECT EXISTS (SELECT 1 FROM call_starts s WHERE s.workspace_id = wsp AND s.call_id = call)
$$;
REVOKE ALL ON FUNCTION kelso_call_recorded(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_call_recorded(text, text) TO kelso_app;

-- kelso_open_starts returns who runs calls in the named workspaces, as kelso_open_executions does for approvals.
-- +goose StatementBegin
CREATE FUNCTION kelso_open_starts(workspaces text[]) RETURNS TABLE (workspace text, executor text)
LANGUAGE plpgsql AS $$
DECLARE
  w      text;
  before text := coalesce(current_setting('kelso.workspace', true), '');
BEGIN
  FOREACH w IN ARRAY workspaces LOOP
    PERFORM set_config('kelso.workspace', w, true);
    RETURN QUERY SELECT DISTINCT s.workspace_id, s.executor FROM call_starts s WHERE s.workspace_id = w;
  END LOOP;
  PERFORM set_config('kelso.workspace', before, true);
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_open_starts(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION kelso_open_starts(text[]) TO kelso_app;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
