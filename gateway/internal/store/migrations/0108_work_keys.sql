-- +goose Up
-- The higher of two taints, and of two confidentiality marks. Anything unknown counts as the highest.
CREATE FUNCTION kelso_taint_max(a text, b text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN a = 'none' AND b = 'none' THEN 'none' WHEN a IN ('none', 'base') AND b IN ('none', 'base') THEN 'base' ELSE 'high' END
$$;
CREATE FUNCTION kelso_conf_max(a text, b text) RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN a = 'public' AND b = 'public' THEN 'public' WHEN a IN ('public', 'org') AND b IN ('public', 'org') THEN 'org'
    WHEN a IN ('public', 'org', 'private') AND b IN ('public', 'org', 'private') THEN 'private' ELSE 'restricted' END
$$;

-- Work keys (37 Which work session a token has): what a piece of work has read is kept for each key of a user. A row is one
-- piece of work; the one with the empty key is the work without a key, whose own session is also the one that all own tokens of
-- an automated app share. It is never forgotten while the user is there.
--
--   work_key        SHA-256 over the workspace, the app, the user and the key. The key itself is stored nowhere;
--   own_session     where the user's own tokens with this key work, agents_session where all their agents do. NULL before the
--                   first, and again once the row of an ended one is deleted;
--   *_taint, *_conf what an ended session, whose row is gone, had read, or the taint that a key kelso couldn't know began with.
--                   While the session's row is there, that one counts too;
--   agents_begun    an agent's token was derived: the answer says continued from then on;
--   last_used_at    the last request known here, by the database's clock. While a session's row is there, its own time counts too.
ALTER TABLE managed_work RENAME TO managed_work_unkeyed;
CREATE TABLE managed_work (
  workspace_id   text        NOT NULL,
  user_id        text        NOT NULL,
  app_id         text        NOT NULL,
  work_key       bytea       NOT NULL CHECK (octet_length(work_key) = 32 OR work_key = ''),
  own_session    text,
  agents_session text,
  own_taint      text        NOT NULL DEFAULT 'none' CHECK (own_taint IN ('none', 'base', 'high')),
  agents_taint   text        NOT NULL DEFAULT 'none' CHECK (agents_taint IN ('none', 'base', 'high')),
  own_conf       text        NOT NULL DEFAULT 'public' CHECK (own_conf IN ('public', 'org', 'private', 'restricted')),
  agents_conf    text        NOT NULL DEFAULT 'public' CHECK (agents_conf IN ('public', 'org', 'private', 'restricted')),
  agents_begun   boolean     NOT NULL DEFAULT false,
  created_at     timestamptz NOT NULL DEFAULT clock_timestamp(),
  last_used_at   timestamptz NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT managed_work_key PRIMARY KEY (workspace_id, user_id, app_id, work_key),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, app_id) REFERENCES apps (workspace_id, id),
  FOREIGN KEY (workspace_id, own_session) REFERENCES work_sessions (workspace_id, id),
  FOREIGN KEY (workspace_id, agents_session) REFERENCES work_sessions (workspace_id, id)
);
SELECT kelso_workspace_table('managed_work');
CREATE INDEX managed_work_by_app ON managed_work (workspace_id, app_id);
CREATE INDEX managed_work_own ON managed_work (workspace_id, own_session) WHERE own_session IS NOT NULL;
CREATE INDEX managed_work_agents ON managed_work (workspace_id, agents_session) WHERE agents_session IS NOT NULL;

-- What the sweep forgets by its age: only keys whose sessions' rows are gone.
CREATE INDEX managed_work_kept ON managed_work (workspace_id, user_id, app_id, last_used_at)
  WHERE own_session IS NULL AND agents_session IS NULL AND octet_length(work_key) = 32;

-- One row for each user and app. Whoever finds, begins or forgets work of the user locks it first, so that no key is
-- forgotten while a token is made for it. While unknown_until is set, a key that kelso doesn't know begins at the taint high:
-- it may be one with taint that was forgotten over the limit.
CREATE TABLE managed_work_users (
  workspace_id  text NOT NULL,
  user_id       text NOT NULL,
  app_id        text NOT NULL,
  unknown_until timestamptz,
  PRIMARY KEY (workspace_id, user_id, app_id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, app_id) REFERENCES apps (workspace_id, id)
);
SELECT kelso_workspace_table('managed_work_users');
CREATE INDEX managed_work_users_app ON managed_work_users (workspace_id, app_id);

-- The work so far goes on as the work without a key. FORCE is lifted for the copy only: the owner is under row-level security too.
ALTER TABLE managed_work_unkeyed NO FORCE ROW LEVEL SECURITY;
ALTER TABLE managed_work NO FORCE ROW LEVEL SECURITY;
INSERT INTO managed_work (workspace_id, user_id, app_id, work_key, own_session, agents_session, agents_begun)
  SELECT workspace_id, user_id, app_id, ''::bytea, max(session_id) FILTER (WHERE kind = 'reader'),
         max(session_id) FILTER (WHERE kind = 'agents'), coalesce(bool_or(kind = 'agents'), false)
  FROM managed_work_unkeyed GROUP BY workspace_id, user_id, app_id;
ALTER TABLE managed_work FORCE ROW LEVEL SECURITY;
DROP TABLE managed_work_unkeyed;

-- The work a user's token was made for. What is derived from it finds the work at its root family.
ALTER TABLE token_families ADD COLUMN managed_work bytea CHECK (octet_length(managed_work) = 32);

-- The row of an ended session is deleted 7 days later in a managed workspace: what still names it must be found.
CREATE INDEX token_families_session ON token_families (workspace_id, wsid) WHERE wsid IS NOT NULL;
CREATE INDEX subscriptions_reader_session ON subscriptions (workspace_id, reader_session_id) WHERE reader_session_id IS NOT NULL;
CREATE INDEX withheld_items_session ON withheld_items (workspace_id, session_id) WHERE session_id IS NOT NULL;
CREATE INDEX work_sessions_last_active ON work_sessions (workspace_id, last_active_at);
CREATE INDEX work_sessions_root ON work_sessions (workspace_id, root_principal_id);

-- +goose Down
SELECT 1;
