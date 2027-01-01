-- +goose Up
-- Unkeyed managed work keeps separate readers and agents. Only removing the user forgets its accumulated taint and mark.
CREATE TABLE managed_work (
  workspace_id text NOT NULL,
  user_id text NOT NULL,
  app_id text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('reader', 'agents')),
  session_id text,
  PRIMARY KEY (workspace_id, user_id, app_id, kind),
  FOREIGN KEY (workspace_id, user_id) REFERENCES users (workspace_id, id),
  FOREIGN KEY (workspace_id, app_id) REFERENCES apps (workspace_id, id),
  FOREIGN KEY (workspace_id, session_id) REFERENCES work_sessions (workspace_id, id)
);
SELECT kelso_workspace_table('managed_work');
CREATE INDEX managed_work_app ON managed_work (workspace_id, app_id);
CREATE INDEX managed_work_session ON managed_work (workspace_id, session_id);

-- +goose Down
SELECT 1;
