-- +goose Up
-- A person's browser has no agent family or work session. Its login is held separately and checked on every lease.
ALTER TABLE browser_sessions
  ALTER COLUMN family_id DROP NOT NULL,
  ALTER COLUMN work_session_id DROP NOT NULL,
  ADD COLUMN person_id text,
  ADD CONSTRAINT browser_sessions_person FOREIGN KEY (workspace_id, person_id) REFERENCES users (workspace_id, id),
  ADD CONSTRAINT browser_sessions_holder CHECK (
    (person_id IS NULL AND family_id IS NOT NULL AND work_session_id IS NOT NULL) OR
    (person_id IS NOT NULL AND family_id IS NULL AND work_session_id IS NULL));

CREATE TABLE browser_person_sessions (
  workspace_id text NOT NULL,
  session_id text NOT NULL,
  user_id text NOT NULL,
  web_session text,
  login_family text,
  scopes text[] NOT NULL,
  clean boolean NOT NULL,
  ends_at timestamptz NOT NULL,
  saved_at timestamptz,
  PRIMARY KEY (workspace_id, session_id),
  FOREIGN KEY (workspace_id, session_id) REFERENCES browser_sessions (workspace_id, id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, login_family) REFERENCES token_families (workspace_id, id),
  CHECK ((web_session IS NULL) <> (login_family IS NULL))
);
SELECT kelso_workspace_table('browser_person_sessions');

-- A viewer is replaced rather than revived. Only the hash of its first-message secret is kept.
CREATE TABLE browser_viewers (
  workspace_id text NOT NULL,
  id text NOT NULL CHECK (id LIKE 'brv\_%'),
  session_id text NOT NULL,
  user_id text NOT NULL,
  control boolean NOT NULL,
  web_session text,
  login_family text,
  scopes text[] NOT NULL,
  constraints jsonb NOT NULL,
  login_ends_at timestamptz,
  client_address text NOT NULL DEFAULT '',
  secret_hash bytea NOT NULL CHECK (octet_length(secret_hash) = 32),
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  ended_at timestamptz,
  PRIMARY KEY (workspace_id, id),
  FOREIGN KEY (workspace_id, session_id) REFERENCES browser_sessions (workspace_id, id),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, login_family) REFERENCES token_families (workspace_id, id),
  CHECK ((web_session IS NULL) <> (login_family IS NULL))
);
SELECT kelso_workspace_table('browser_viewers');
CREATE INDEX browser_viewers_session ON browser_viewers (workspace_id, session_id) WHERE ended_at IS NULL;
