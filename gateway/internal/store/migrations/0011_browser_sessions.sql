-- +goose Up
-- Browser sessions (docs/design/38-browser-sessions.md).

-- Machines that run browsers. events_stored is the highest sequence number of the host's events that is in the audit log;
-- connection rises with every connection of the host, and what an older one says counts for nothing, on any gateway.
CREATE TABLE browser_hosts (
  workspace_id  text        NOT NULL REFERENCES workspaces (workspace_id),
  id            text        NOT NULL CHECK (id LIKE 'brh\_%'),
  name          text        NOT NULL,
  status        text        NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'removed')),
  events_stored bigint      NOT NULL DEFAULT 0 CHECK (events_stored >= 0),
  connection    bigint      NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, name)
);
SELECT kelso_workspace_table('browser_hosts');

-- A connection names a broker group or a browser host. One with a browser host is a profile: the connector is always
-- "browser", and no broker can ever hold it.
ALTER TABLE connections
  ALTER COLUMN broker_group_id DROP NOT NULL,
  ADD COLUMN browser_host_id text,
  ADD CONSTRAINT connections_browser_host FOREIGN KEY (workspace_id, browser_host_id) REFERENCES browser_hosts (workspace_id, id),
  ADD CONSTRAINT connections_one_holder CHECK ((broker_group_id IS NULL) <> (browser_host_id IS NULL)),
  ADD CONSTRAINT connections_profile CHECK ((browser_host_id IS NOT NULL) = (connector = 'browser')
                                            AND (browser_host_id IS NULL OR broker_id IS NULL));
CREATE INDEX connections_browser_host ON connections (workspace_id, browser_host_id) WHERE browser_host_id IS NOT NULL;

-- One use of a profile.
--   state          asked: a person has to approve it, and it isn't in the queue. waiting: in the queue, or first and the
--                  host hasn't said yet that the browser runs. The others are those of the design;
--   place          the order of the queue;
--   family_id,     whose session it is. Two tokens of one agent can have different limits, so the agent alone doesn't say;
--   work_session_id
--   turn_at        when the browser first ran for it; active_at when the agent first connected;
--   person_since,  how long people had control, which doesn't count as the agent's time
--   person_ms
--   start_url      may hold what only the person and the agent should see: never in a log, an audit entry or an error.
CREATE TABLE browser_sessions (
  workspace_id    text        NOT NULL,
  id              text        NOT NULL CHECK (id LIKE 'brs\_%'),
  connection_id   text        NOT NULL,
  place           bigint      NOT NULL GENERATED ALWAYS AS IDENTITY,
  family_id       text        NOT NULL,
  work_session_id text        NOT NULL,
  approval_id     text,
  purpose         text        NOT NULL,
  start_url       text        NOT NULL,
  length_s        integer     NOT NULL CHECK (length_s > 0),
  state           text        NOT NULL CHECK (state IN ('asked', 'waiting', 'ready', 'active', 'person', 'ending', 'ended')),
  end_reason      text,
  created_at      timestamptz NOT NULL,
  queued_at       timestamptz,
  turn_at         timestamptz,
  active_at       timestamptz,
  person_since    timestamptz,
  person_ms       bigint      NOT NULL DEFAULT 0,
  ended_at        timestamptz,
  PRIMARY KEY (workspace_id, id),
  UNIQUE (workspace_id, approval_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, family_id) REFERENCES token_families (workspace_id, id),
  FOREIGN KEY (workspace_id, approval_id) REFERENCES approvals (workspace_id, id),
  CHECK ((state = 'ended') = (ended_at IS NOT NULL)),
  CHECK (state NOT IN ('ending', 'ended') OR end_reason IS NOT NULL)
);
SELECT kelso_workspace_table('browser_sessions');
CREATE INDEX browser_sessions_open ON browser_sessions (workspace_id, connection_id, place) WHERE state <> 'ended';

-- What a profile's browser may reach, and its wanted state (38 Wanted state).
--   number      of the wanted state. It rises with every change of want and never falls;
--   want        the Running message of link.proto as JSON; NULL: no browser;
--   session_id  the session whose turn it is. It has the profile until its browser is certainly gone;
--   lease_end   until when a browser may still run without another word of the host. Stored before the host gets an answer.
CREATE TABLE browser_profiles (
  workspace_id   text        NOT NULL,
  connection_id  text        NOT NULL,
  hosts          text[]      NOT NULL,
  max_file_bytes bigint      NOT NULL CHECK (max_file_bytes >= 0),
  number         bigint      NOT NULL DEFAULT 1 CHECK (number > 0),
  want           jsonb,
  session_id     text,
  lease_end      timestamptz,
  PRIMARY KEY (workspace_id, connection_id),
  FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id),
  FOREIGN KEY (workspace_id, session_id) REFERENCES browser_sessions (workspace_id, id),
  CHECK (want IS NULL OR session_id IS NOT NULL)
);
SELECT kelso_workspace_table('browser_profiles');

-- Two contents under one number would let the host go on with the wrong one.
-- +goose StatementBegin
CREATE FUNCTION kelso_browser_number() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.number < OLD.number OR (NEW.want IS DISTINCT FROM OLD.want AND NEW.number = OLD.number) THEN
    RAISE EXCEPTION 'a new wanted state needs a higher number' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_browser_number() FROM PUBLIC;
CREATE TRIGGER browser_profiles_number BEFORE UPDATE ON browser_profiles
  FOR EACH ROW EXECUTE FUNCTION kelso_browser_number();

-- A session that is ending can only end, and one that has ended never comes back.
-- +goose StatementBegin
CREATE FUNCTION kelso_browser_session_over() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'a browser session that is over stays over' USING ERRCODE = 'check_violation';
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION kelso_browser_session_over() FROM PUBLIC;
CREATE TRIGGER browser_sessions_over BEFORE UPDATE OF state ON browser_sessions
  FOR EACH ROW WHEN (OLD.state = 'ended' AND NEW.state <> 'ended' OR OLD.state = 'ending' AND NEW.state NOT IN ('ending', 'ended'))
  EXECUTE FUNCTION kelso_browser_session_over();

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
