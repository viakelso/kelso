-- +goose Up
-- connections.confirmed_run, confirmed_revision: the place in the broker's order (as record_run, record_revision) of the
-- outcome that confirmed stop number confirmed_stop. A broker whose store starts before that place in a later run was
-- restored from a backup older than the stop, so the stop is made again (ConnectionsStopAgain). The place counts only while
-- confirmed_stop is stops_confirmed: a gateway that doesn't know of these columns confirms a later stop without a place.
ALTER TABLE connections
  ADD COLUMN confirmed_stop bigint NOT NULL DEFAULT 0,
  ADD COLUMN confirmed_run bigint NOT NULL DEFAULT 0,
  ADD COLUMN confirmed_revision bigint NOT NULL DEFAULT 0;
-- A stop confirmed before gets the place of the record known last: the same or a later one, which the store had reached too.
-- FORCE is lifted for the UPDATE only: the owner is under row-level security too.
ALTER TABLE connections NO FORCE ROW LEVEL SECURITY;
UPDATE connections SET confirmed_stop = stops, confirmed_run = record_run, confirmed_revision = record_revision
WHERE status IN ('disabled', 'removed') AND stops > 0 AND stops_confirmed = stops AND record_run > 0;
ALTER TABLE connections FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
