-- +goose Up
-- connections.credential_scopes: the scopes the service granted the default slot's sign-in, as the broker reported them
-- with a sign-in, a check or a renewal. NULL when they aren't known (a pasted token): then no op is held back for its
-- scopes. Empty when the service granted none. The broker and the service decide what a call may do; this only
-- keeps agents from being offered ops that would fail.
ALTER TABLE connections ADD COLUMN credential_scopes text[];
-- connections.scopes_run, scopes_revision: the run of the broker the scopes came from (brokers.runs then) and the
-- broker's revision of the credential they belong to (CredentialResult.revision); 0 when none was reported. Only a later
-- run, or a higher revision in the same one, replaces the scopes: a broker restored from a backup counts its revisions on
-- from the backup's. Both count within one broker: a statement that gives a connection another one sets them to 0.
ALTER TABLE connections ADD COLUMN scopes_run bigint NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN scopes_revision bigint NOT NULL DEFAULT 0;
-- brokers.runs: the number of the broker's newest run. broker_runs: the runs it named (Hello.run), each with the number its
-- first tunnel got. A run keeps it, also when it connects again after a newer one: two copies of one broker's store would
-- otherwise take turns at being the newest. Numbers are given under the lock on the broker's row, so that two gateways give
-- a run the same one. seen_at is when a tunnel of the run was last heard of; an old run is dropped only when it is silent.
ALTER TABLE brokers ADD COLUMN runs bigint NOT NULL DEFAULT 0;
CREATE TABLE broker_runs (
  workspace_id text        NOT NULL,
  broker_id    text        NOT NULL,
  run_id       text        NOT NULL,
  run          bigint      NOT NULL CHECK (run > 0),
  seen_at      timestamptz NOT NULL,
  PRIMARY KEY (workspace_id, broker_id, run_id),
  UNIQUE (workspace_id, broker_id, run),
  FOREIGN KEY (workspace_id, broker_id) REFERENCES brokers (workspace_id, id)
);
SELECT kelso_workspace_table('broker_runs');
