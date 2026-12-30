-- +goose Up
-- connections.record_run, record_revision: up to where the gateway knows the broker's records: the run of the broker
-- (broker_runs.run) and the count of its record store (StateReport.record_revision) of the last report that was stored. A
-- report from before that place changes nothing. 0 when the broker reports none. Both count within one broker: a statement
-- that gives a connection another one sets them to 0.
ALTER TABLE connections ADD COLUMN record_run bigint NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN record_revision bigint NOT NULL DEFAULT 0;
-- connections.record_ahead: the record is from after that place, but no report says from where: a change the broker applied,
-- whose report couldn't be stored. Until the broker's record is known again, a report doesn't replace it.
ALTER TABLE connections ADD COLUMN record_ahead boolean NOT NULL DEFAULT false;
-- connections.stops: how often the gateway disabled the connection. stops_confirmed: the last of them that its broker
-- confirmed; while that isn't the last one, nothing the broker reports enables the connection. stops_noted: the last of them
-- for which the audit log says that a change on the broker's host enabled nothing (connection.kept_disabled).
ALTER TABLE connections ADD COLUMN stops bigint NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN stops_confirmed bigint NOT NULL DEFAULT 0;
ALTER TABLE connections ADD COLUMN stops_noted bigint NOT NULL DEFAULT 0;
-- Whether the broker has the disabling of a connection disabled before this isn't known. It waits for the confirmation, which
-- follows the broker's next report. FORCE is lifted for the UPDATE only: the owner is under row-level security too.
ALTER TABLE connections NO FORCE ROW LEVEL SECURITY;
UPDATE connections SET stops = 1 WHERE status = 'disabled';
ALTER TABLE connections FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
