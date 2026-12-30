-- +goose Up
-- An app's work session that ended by time goes on in a new one of the same grant (05 Work sessions, ADR-0063).
-- continued_by, on the old row, names the new session: a taint raised on the old one later is raised on that one too,
-- and an access token minted for the old one acts in that one. A session is continued at most once.
ALTER TABLE work_sessions
  ADD COLUMN continued_by text,
  ADD CONSTRAINT work_sessions_continued_by_fkey
    FOREIGN KEY (workspace_id, continued_by) REFERENCES work_sessions (workspace_id, id),
  ADD CONSTRAINT work_sessions_continued_by_other CHECK (continued_by <> id);
CREATE UNIQUE INDEX work_sessions_continued_by ON work_sessions (workspace_id, continued_by) WHERE continued_by IS NOT NULL;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
