-- +goose Up
-- The number of stops of the managing app and the workspace that a watch was made or last resumed under (37 The ceiling and
-- the stop). An older watch gets no events and keeps no source, whether or not it was paused yet. 0 where no app runs the
-- workspace.
ALTER TABLE watches ADD COLUMN managed_epoch bigint NOT NULL DEFAULT 0 CHECK (managed_epoch >= 0);

-- +goose Down
-- Forward-only: migrations are never rolled back in production.
SELECT 1;
