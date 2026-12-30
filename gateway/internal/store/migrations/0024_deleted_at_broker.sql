-- +goose Up
-- connections.absent_run, absent_revision: the place in the broker's order (as record_run, record_revision) at which it last
-- said that it has no such connection (ChangeOutcome connection_unknown, RecordAnswer.no_connection); 0 when it never did.
ALTER TABLE connections
  ADD COLUMN absent_run bigint NOT NULL DEFAULT 0,
  ADD COLUMN absent_revision bigint NOT NULL DEFAULT 0;
-- Whether that still holds: only while it is the place of what the gateway knows last. A record from a later place (a store
-- restored from a backup) ends it, also when a gateway that doesn't know of these columns stores that record.
-- store.Connection.DeletedAtBroker is the same in Go.
CREATE FUNCTION kelso_deleted_at_broker(absent_run bigint, absent_revision bigint, record_run bigint, record_revision bigint)
  RETURNS boolean LANGUAGE sql IMMUTABLE PARALLEL SAFE
  RETURN absent_run > 0 AND absent_run = record_run AND absent_revision = record_revision;
-- A gateway before 0016 told a broker of a removal only if it was connected just then. What it removed (end_stop 0) gets one
-- stop, which the broker is told of until it confirms. end_stop stays 0, so nothing holds that stop back. A creation the
-- broker refused is removed too, but no broker ever reported a record of it. A stop for a revoked broker's connection is
-- never sent (ConnectionsOwed). It isn't left out here, because that would lock brokers after connections: a gateway that
-- still runs locks them the other way round when it stores a broker's report.
-- FORCE is lifted for the UPDATE only: the owner is under row-level security too.
ALTER TABLE connections NO FORCE ROW LEVEL SECURITY;
UPDATE connections SET stops = stops + 1
WHERE status = 'removed' AND end_stop = 0 AND stops_confirmed = stops AND record_digest IS NOT NULL;
ALTER TABLE connections FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
